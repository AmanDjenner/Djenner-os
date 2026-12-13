//! Capabilități: fiecare task are un spațiu propriu de handle-uri; un handle
//! desemnează un obiect al kernelului plus drepturile asupra lui.
//! Proiect: docs/kernel/SECURITY_MODEL.md.
//!
//! Reguli verificate aici:
//! * un handle este valid doar în spațiul task-ului care îl deține;
//! * drepturile pot doar scădea (`derive` cu mască), niciodată crește;
//! * transferul cere dreptul `GRANT` și mută capabilitatea (nu o copiază);
//! * fiecare capabilitate derivată ține minte părintele: `revoke` retrage tot
//!   arborele de dedesubt, din toate spațiile;
//! * capabilitățile ajunse la un proces cu mandat poartă mandatul: oprirea de
//!   urgență le retrage pe toate (`revoke_mandate`).
//!
//! Ordinea lacătelor: `ipc::ENDPOINTS` înaintea `SPACES`. Funcțiile de aici nu
//! apelează `ipc` cât timp țin `SPACES`.

use crate::scheduler::{self, TaskId};
use crate::sync::SpinLock;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use djenner_abi::cap::{Handle, ObjectKind, Rights};
use djenner_abi::error::ErrorCode;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cap {
    pub kind: ObjectKind,
    /// Identificatorul obiectului în tabelul subsistemului lui (ex. capătul de canal).
    pub object: u64,
    pub rights: Rights,
    /// Identitatea capabilității (0 = încă neînregistrată).
    pub id: u64,
    /// Capabilitatea din care a fost derivată (0 = rădăcină).
    pub parent: u64,
    /// Mandatul sub care a ajuns la un agent (0 = niciunul).
    pub mandate: u64,
}

impl Cap {
    /// O capabilitate rădăcină nouă.
    pub const fn new(kind: ObjectKind, object: u64, rights: Rights) -> Cap {
        Cap {
            kind,
            object,
            rights,
            id: 0,
            parent: 0,
            mandate: 0,
        }
    }
}

static SPACES: SpinLock<BTreeMap<TaskId, Vec<Option<Cap>>>> = SpinLock::new(BTreeMap::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Pune o capabilitate în spațiul task-ului `task`.
pub fn insert_for(task: TaskId, mut cap: Cap) -> Handle {
    if cap.id == 0 {
        cap.id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    }
    if cap.mandate == 0
        && let Some(m) = crate::process::mandate_of(task)
    {
        cap.mandate = m;
    }
    let mut spaces = SPACES.lock();
    let slots = spaces.entry(task).or_default();
    let idx = match slots.iter().position(Option::is_none) {
        Some(i) => {
            slots[i] = Some(cap);
            i
        }
        None => {
            slots.push(Some(cap));
            slots.len() - 1
        }
    };
    Handle::new(idx as u32 + 1).expect("indexul + 1 este nenul")
}

/// Pune o capabilitate în spațiul task-ului curent.
pub fn insert(cap: Cap) -> Handle {
    insert_for(scheduler::current_id(), cap)
}

fn with_slot<R>(
    task: TaskId,
    h: Handle,
    f: impl FnOnce(&mut Option<Cap>) -> R,
) -> Result<R, ErrorCode> {
    let mut spaces = SPACES.lock();
    let slot = spaces
        .get_mut(&task)
        .and_then(|s| s.get_mut(h.raw() as usize - 1))
        .filter(|s| s.is_some())
        .ok_or(ErrorCode::InvalidHandle)?;
    Ok(f(slot))
}

/// Capabilitatea desemnată de `h` în spațiul task-ului `task`.
pub fn get_in(task: TaskId, h: Handle) -> Result<Cap, ErrorCode> {
    with_slot(task, h, |s| s.expect("slot verificat"))
}

/// Capabilitatea desemnată de `h` în spațiul task-ului curent.
pub fn get(h: Handle) -> Result<Cap, ErrorCode> {
    get_in(scheduler::current_id(), h)
}

/// Ca [`get`], dar cere un anumit tip de obiect și anumite drepturi.
pub fn check(h: Handle, kind: ObjectKind, needed: Rights) -> Result<Cap, ErrorCode> {
    let cap = get(h)?;
    if cap.kind != kind {
        return Err(ErrorCode::InvalidHandle);
    }
    if !cap.rights.contains(needed) {
        return Err(ErrorCode::PermissionDenied);
    }
    Ok(cap)
}

/// Scoate capabilitatea din spațiul task-ului curent și o întoarce.
pub fn remove(h: Handle) -> Result<Cap, ErrorCode> {
    remove_in(scheduler::current_id(), h)
}

/// Ca [`remove`], în spațiul lui `task`.
pub fn remove_in(task: TaskId, h: Handle) -> Result<Cap, ErrorCode> {
    with_slot(task, h, |s| s.take().expect("slot verificat"))
}

/// Creează în spațiul lui `to` un handle nou către obiectul lui `h` (din spațiul
/// lui `owner`), cu drepturile restrânse la `mask`. Apelantul incrementează
/// referințele obiectului (vezi `ipc::derive`).
pub fn derive_between(
    owner: TaskId,
    h: Handle,
    mask: Rights,
    to: TaskId,
) -> Result<(Cap, Handle), ErrorCode> {
    let src = get_in(owner, h)?;
    let cap = Cap {
        rights: src.rights.restrict(mask),
        id: 0,
        parent: src.id,
        ..src
    };
    let nh = insert_for(to, cap);
    Ok((get_in(to, nh)?, nh))
}

/// Derivare în spațiul task-ului curent.
pub fn derive(h: Handle, mask: Rights) -> Result<(Cap, Handle), ErrorCode> {
    let me = scheduler::current_id();
    derive_between(me, h, mask, me)
}

/// Mută capabilitatea `h` din spațiul task-ului curent în spațiul lui `to`.
/// Cere dreptul `GRANT`.
pub fn transfer(h: Handle, to: TaskId) -> Result<Handle, ErrorCode> {
    let cap = get(h)?;
    if !cap.rights.can_transfer() {
        return Err(ErrorCode::PermissionDenied);
    }
    if scheduler::state(to).is_none() {
        return Err(ErrorCode::NotFound);
    }
    remove(h)?;
    Ok(insert_for(to, cap))
}

/// Elimină din toate spațiile capabilitățile care satisfac `root` și toți
/// descendenții lor; întoarce ce a eliminat (fără să elibereze obiectele).
fn remove_trees(mut root: impl FnMut(&Cap) -> bool, keep: u64) -> Vec<Cap> {
    let mut spaces = SPACES.lock();
    let mut doomed: BTreeSet<u64> = BTreeSet::new();
    for c in spaces.values().flatten().flatten() {
        if root(c) {
            doomed.insert(c.id);
        }
    }
    loop {
        let before = doomed.len();
        for c in spaces.values().flatten().flatten() {
            if doomed.contains(&c.parent) {
                doomed.insert(c.id);
            }
        }
        if doomed.len() == before {
            break;
        }
    }
    doomed.remove(&keep);
    let mut removed = Vec::new();
    for slots in spaces.values_mut() {
        for s in slots.iter_mut() {
            if s.is_some_and(|c| doomed.contains(&c.id)) {
                removed.push(s.take().expect("verificat"));
            }
        }
    }
    removed
}

fn release_all(caps: Vec<Cap>) -> usize {
    let n = caps.len();
    for c in caps {
        crate::ipc::release(&c);
    }
    n
}

/// Retrage toate capabilitățile derivate (direct sau indirect) din `h`, din
/// toate spațiile. `h` rămâne. Întoarce câte au fost retrase.
pub fn revoke(h: Handle) -> Result<usize, ErrorCode> {
    let root = get(h)?;
    let removed = remove_trees(|c| c.parent == root.id, root.id);
    Ok(release_all(removed))
}

/// Retrage toate capabilitățile care poartă mandatul `m`, plus descendenții lor.
pub fn revoke_mandate(m: u64) -> usize {
    let removed = remove_trees(|c| c.mandate == m, 0);
    release_all(removed)
}

/// Câte capabilități deține task-ul.
pub fn count_in(task: TaskId) -> usize {
    SPACES
        .lock()
        .get(&task)
        .map_or(0, |s| s.iter().flatten().count())
}

/// Câte capabilități (în toate spațiile) poartă mandatul `m`.
pub fn count_mandate(m: u64) -> usize {
    SPACES
        .lock()
        .values()
        .flat_map(|s| s.iter().flatten())
        .filter(|c| c.mandate == m)
        .count()
}

/// Golește spațiul unui task (la terminarea lui), eliberând obiectele.
pub fn destroy_space(task: TaskId) -> usize {
    let caps: Vec<Cap> = SPACES
        .lock()
        .remove(&task)
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect();
    release_all(caps)
}

/// Scoate mai multe capabilități din spațiul curent, atomic: ori toate, ori niciuna.
pub fn remove_many(handles: &[Handle]) -> Result<Vec<Cap>, ErrorCode> {
    let me = scheduler::current_id();
    let mut spaces = SPACES.lock();
    let slots = spaces.get_mut(&me).ok_or(ErrorCode::InvalidHandle)?;
    let mut seen = BTreeSet::new();
    for h in handles {
        let i = h.raw() as usize - 1;
        if !seen.insert(i) || !slots.get(i).is_some_and(Option::is_some) {
            return Err(ErrorCode::InvalidHandle);
        }
    }
    Ok(handles
        .iter()
        .map(|h| slots[h.raw() as usize - 1].take().expect("verificat"))
        .collect())
}
