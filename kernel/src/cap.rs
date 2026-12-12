//! Capabilități: fiecare task are un spațiu propriu de handle-uri; un handle
//! desemnează un obiect al kernelului plus drepturile asupra lui.
//! Proiect: docs/kernel/SECURITY_MODEL.md.
//!
//! Reguli verificate aici:
//! * un handle este valid doar în spațiul task-ului care îl deține;
//! * drepturile pot doar scădea (`derive` cu mască), niciodată crește;
//! * transferul cere dreptul `GRANT` și mută capabilitatea (nu o copiază).

use crate::scheduler::{self, TaskId};
use crate::sync::SpinLock;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use djenner_abi::cap::{Handle, ObjectKind, Rights};
use djenner_abi::error::ErrorCode;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cap {
    pub kind: ObjectKind,
    /// Identificatorul obiectului în tabelul subsistemului lui (ex. capătul de canal).
    pub object: u64,
    pub rights: Rights,
}

static SPACES: SpinLock<BTreeMap<TaskId, Vec<Option<Cap>>>> = SpinLock::new(BTreeMap::new());

/// Pune o capabilitate în spațiul task-ului `task`.
pub fn insert_for(task: TaskId, cap: Cap) -> Handle {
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

/// Capabilitatea desemnată de `h` în spațiul task-ului curent.
pub fn get(h: Handle) -> Result<Cap, ErrorCode> {
    with_slot(scheduler::current_id(), h, |s| s.expect("slot verificat"))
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
    with_slot(scheduler::current_id(), h, |s| {
        s.take().expect("slot verificat")
    })
}

/// Creează un handle nou către același obiect, cu drepturile restrânse la `mask`.
/// Apelantul trebuie să incrementeze referințele obiectului (vezi `ipc::derive`).
pub fn derive(h: Handle, mask: Rights) -> Result<(Cap, Handle), ErrorCode> {
    let mut cap = get(h)?;
    cap.rights = cap.rights.restrict(mask);
    Ok((cap, insert(cap)))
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
