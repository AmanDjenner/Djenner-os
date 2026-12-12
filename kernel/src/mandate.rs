//! Mandatele agenților, aplicate de kernel (ADR-0007, docs/AUTONOMY.md).
//!
//! Un mandat leagă un grup de procese (agentul și sub-agenții lui) de regulile
//! din `djenner_abi::mandate`. Kernelul:
//! * evaluează acțiunile mediate de syscall-uri (`check`) și jurnalizează fiecare
//!   decizie, cu explicație în română;
//! * impune limitele: acțiuni, durată, memorie, număr de procese;
//! * oferă administratorului oprirea de urgență: PAUSE, STOP (procese terminate,
//!   capabilități retrase), ROLLBACK (refuzat explicit: nu există încă instantanee).
//!
//! Agenții nu au niciun syscall care modifică mandatele sau oprirea de urgență;
//! comenzile sunt disponibile doar din consola de administrare (firul kernelului).

use crate::scheduler::{self, TaskId};
use crate::sync::SpinLock;
use crate::{cap, klog, process, time};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::error::ErrorCode;
use djenner_abi::mandate::{Action, Decision, Mandate, Mode, Refusal, Risk, Usage};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Active,
    Paused,
    Stopped,
}

impl State {
    pub fn label_ro(self) -> &'static str {
        match self {
            State::Active => "activ",
            State::Paused => "suspendat",
            State::Stopped => "oprit",
        }
    }
}

struct KMandate {
    task: String,
    rules: Mandate,
    parent: Option<u64>,
    started_ns: u64,
    actions: u32,
    pages: usize,
    members: BTreeSet<TaskId>,
    state: State,
}

static MANDATES: SpinLock<BTreeMap<u64, KMandate>> = SpinLock::new(BTreeMap::new());
static NEXT: SpinLock<u64> = SpinLock::new(1);

fn usage(k: &KMandate) -> Usage {
    Usage {
        actions: k.actions,
        elapsed_s: (time::uptime_ns() - k.started_ns) / 1_000_000_000,
        memory_mib: (k.pages * 4096).div_ceil(1 << 20) as u32,
        processes: k.members.len() as u32,
    }
}

fn risk_ro(r: Risk) -> &'static str {
    match r {
        Risk::Read => "citire",
        Risk::Reversible => "reversibil",
        Risk::Irreversible => "ireversibil",
    }
}

/// Creează un mandat (acordat de administrator sau delegat de un agent).
pub fn create(task: &str, rules: Mandate, parent: Option<u64>) -> Result<u64, Refusal> {
    rules.validate()?;
    let id = {
        let mut n = NEXT.lock();
        let id = *n;
        *n += 1;
        id
    };
    MANDATES.lock().insert(
        id,
        KMandate {
            task: String::from(task),
            rules,
            parent,
            started_ns: time::uptime_ns(),
            actions: 0,
            pages: 0,
            members: BTreeSet::new(),
            state: State::Active,
        },
    );
    let mode = if rules.mode == Mode::Autonomous {
        "autonom"
    } else {
        "standard"
    };
    klog!(
        Info,
        Services,
        "mandat {id} acordat: „{task}”, regim {mode}, {} acțiuni, {} s, {} MiB, {} procese",
        rules.limits.max_actions,
        rules.limits.max_duration_s,
        rules.limits.max_memory_mib,
        rules.limits.max_processes
    );
    Ok(id)
}

/// Un agent cu mandatul `parent` (sau un proces de sistem, dacă `None`)
/// deleagă sub-mandatul `child`. Regula: delegarea doar reduce.
pub fn delegate(parent: Option<u64>, pid: TaskId, child: Mandate) -> Result<u64, ErrorCode> {
    if let Some(p) = parent {
        let verdict = {
            let ms = MANDATES.lock();
            let k = ms.get(&p).ok_or(ErrorCode::NotFound)?;
            if k.state != State::Active {
                Err(Refusal::EmergencyStopped)
            } else {
                k.rules.can_delegate(&child, usage(k))
            }
        };
        if let Err(r) = verdict {
            klog!(
                Warn,
                Services,
                "mandat {p} · proces {pid}: delegare refuzată — {}",
                r.description_ro()
            );
            return Err(ErrorCode::PermissionDenied);
        }
    }
    let task = alloc::format!("sub-mandat delegat de procesul {pid}");
    create(&task, child, parent).map_err(|_| ErrorCode::InvalidArgument)
}

/// Adaugă procesul la grupul mandatului.
pub fn attach(id: u64, pid: TaskId) {
    if let Some(k) = MANDATES.lock().get_mut(&id) {
        k.members.insert(pid);
    }
}

/// Scoate procesul din grupul oricărui mandat (la terminare).
pub fn detach(pid: TaskId) {
    for k in MANDATES.lock().values_mut() {
        k.members.remove(&pid);
    }
}

/// Cota de memorie anonimă a unui proces din mandat.
pub fn memory_quota_pages(id: u64) -> Option<usize> {
    MANDATES
        .lock()
        .get(&id)
        .map(|k| k.rules.limits.max_memory_mib as usize * 256)
}

/// Evaluează o acțiune a procesului `pid` sub mandatul `id`.
pub fn check(id: u64, pid: TaskId, action: Action, what: &str) -> Result<(), ErrorCode> {
    let (decision, expired) = {
        let mut ms = MANDATES.lock();
        let k = ms.get_mut(&id).ok_or(ErrorCode::PermissionDenied)?;
        let d = k.rules.decide(action, usage(k), k.state != State::Active);
        if d == Decision::Execute && action.risk != Risk::Read {
            k.actions += 1;
        }
        (d, d == Decision::Refuse(Refusal::Expired))
    };
    let name = process::name_of(pid).unwrap_or("?");
    let dom = action.domain.name_ro();
    let risk = risk_ro(action.risk);
    match decision {
        Decision::Execute => {
            klog!(
                Info,
                Services,
                "mandat {id} · {name}#{pid}: {what} ({dom}, {risk}) → execută"
            );
            Ok(())
        }
        Decision::AskHuman => {
            klog!(
                Warn,
                Services,
                "mandat {id} · {name}#{pid}: {what} ({dom}, {risk}) → necesită aprobarea \
                administratorului; v0.2 nu are încă fluxul de aprobare, deci acțiunea este refuzată"
            );
            Err(ErrorCode::PermissionDenied)
        }
        Decision::Refuse(r) => {
            klog!(
                Warn,
                Services,
                "mandat {id} · {name}#{pid}: {what} ({dom}, {risk}) → refuzat: {}",
                r.description_ro()
            );
            if expired {
                stop(id, "mandatul a expirat");
            }
            Err(ErrorCode::PermissionDenied)
        }
    }
}

/// Apelat la fiecare syscall al unui proces cu mandat: oprește automat mandatul expirat.
pub fn on_syscall(id: u64) {
    let expired = MANDATES.lock().get(&id).is_some_and(|k| {
        k.state == State::Active && usage(k).elapsed_s >= k.rules.limits.max_duration_s
    });
    if expired {
        stop(id, "mandatul a expirat");
    }
}

/// Rezervă memorie din limita mandatului.
pub fn reserve_memory(id: u64, pages: usize) -> Result<(), ErrorCode> {
    let mut ms = MANDATES.lock();
    let k = ms.get_mut(&id).ok_or(ErrorCode::PermissionDenied)?;
    if k.pages + pages > k.rules.limits.max_memory_mib as usize * 256 {
        drop(ms);
        klog!(
            Warn,
            Services,
            "mandat {id}: alocare refuzată — depășește limita de memorie a mandatului"
        );
        return Err(ErrorCode::NoMemory);
    }
    k.pages += pages;
    Ok(())
}

/// Eliberează memorie rezervată.
pub fn release_memory(id: u64, pages: usize) {
    if let Some(k) = MANDATES.lock().get_mut(&id) {
        k.pages = k.pages.saturating_sub(pages);
    }
}

/// Verifică limita de procese a mandatului înaintea unui proces nou.
pub fn reserve_process(id: u64) -> Result<(), ErrorCode> {
    let ok = MANDATES
        .lock()
        .get(&id)
        .is_some_and(|k| (k.members.len() as u32) < k.rules.limits.max_processes);
    if ok {
        Ok(())
    } else {
        klog!(
            Warn,
            Services,
            "mandat {id}: proces nou refuzat — limita de procese (delegare) atinsă"
        );
        Err(ErrorCode::PermissionDenied)
    }
}

/// Mandatul codat + consumul, pentru `MandateQuery`.
pub fn query(id: u64) -> Option<Vec<u8>> {
    let ms = MANDATES.lock();
    let k = ms.get(&id)?;
    let u = usage(k);
    let mut v = k.rules.encode().to_vec();
    v.extend_from_slice(&u.actions.to_le_bytes());
    v.extend_from_slice(&u.elapsed_s.to_le_bytes());
    v.extend_from_slice(&u.memory_mib.to_le_bytes());
    v.extend_from_slice(&u.processes.to_le_bytes());
    v.extend_from_slice(&[0u8; 4]);
    Some(v)
}

fn subtree(id: u64) -> Vec<u64> {
    let ms = MANDATES.lock();
    let mut out = alloc::vec![id];
    let mut i = 0;
    while i < out.len() {
        let cur = out[i];
        out.extend(
            ms.iter()
                .filter(|(_, k)| k.parent == Some(cur))
                .map(|(c, _)| *c),
        );
        i += 1;
    }
    out
}

/// PAUSE: suspendă procesele mandatului și ale sub-mandatelor. Reversibil cu [`resume`].
pub fn pause(id: u64) -> Result<usize, ErrorCode> {
    let mut n = 0;
    for m in subtree(id) {
        let members: Vec<TaskId> = {
            let mut ms = MANDATES.lock();
            let k = ms.get_mut(&m).ok_or(ErrorCode::NotFound)?;
            if k.state == State::Stopped {
                continue;
            }
            k.state = State::Paused;
            k.members.iter().copied().collect()
        };
        for p in members {
            if scheduler::set_paused(p, true) {
                n += 1;
            }
        }
    }
    klog!(
        Warn,
        Services,
        "OPRIRE DE URGENȚĂ — PAUSE pe mandatul {id}: {n} procese suspendate"
    );
    scheduler::request_resched();
    Ok(n)
}

/// Reia un mandat suspendat.
pub fn resume(id: u64) -> Result<usize, ErrorCode> {
    let mut n = 0;
    for m in subtree(id) {
        let members: Vec<TaskId> = {
            let mut ms = MANDATES.lock();
            let k = ms.get_mut(&m).ok_or(ErrorCode::NotFound)?;
            if k.state != State::Paused {
                continue;
            }
            k.state = State::Active;
            k.members.iter().copied().collect()
        };
        for p in members {
            if scheduler::set_paused(p, false) {
                n += 1;
            }
        }
    }
    klog!(Info, Services, "mandatul {id} reluat: {n} procese");
    Ok(n)
}

/// STOP: termină procesele mandatului (și ale sub-mandatelor) și retrage toate
/// capabilitățile care poartă aceste mandate. Ireversibil.
pub fn stop(id: u64, reason: &str) -> (usize, usize) {
    let (mut procs, mut caps) = (0, 0);
    for m in subtree(id) {
        let members: Vec<TaskId> = {
            let mut ms = MANDATES.lock();
            let Some(k) = ms.get_mut(&m) else { continue };
            k.state = State::Stopped;
            k.members.iter().copied().collect()
        };
        // Întâi retragem drepturile (inclusiv cele date mai departe altor procese),
        // apoi oprim procesele.
        caps += cap::revoke_mandate(m);
        for p in members {
            process::terminate(
                p,
                process::Status::Killed(alloc::format!(
                    "oprire de urgență (mandat {id}): {reason}"
                )),
            );
            procs += 1;
        }
    }
    klog!(
        Warn,
        Services,
        "OPRIRE DE URGENȚĂ — STOP pe mandatul {id} ({reason}): {procs} procese oprite, {caps} capabilități retrase"
    );
    (procs, caps)
}

/// ROLLBACK: nu există încă instantanee, deci revenirea este refuzată explicit.
pub fn rollback(id: u64) -> Result<(), ErrorCode> {
    klog!(
        Warn,
        Services,
        "ROLLBACK cerut pentru mandatul {id}: indisponibil — v0.2 nu are încă instantanee \
        (snapshot) ale stării; nimic nu a fost modificat"
    );
    Err(ErrorCode::Unsupported)
}

/// Starea unui mandat.
pub fn state(id: u64) -> Option<State> {
    MANDATES.lock().get(&id).map(|k| k.state)
}

/// Lista mandatelor: (id, sarcina, stare, procese, acțiuni folosite / maxime).
pub fn list() -> Vec<(u64, String, State, usize, u32, u32)> {
    MANDATES
        .lock()
        .iter()
        .map(|(id, k)| {
            (
                *id,
                k.task.clone(),
                k.state,
                k.members.len(),
                k.actions,
                k.rules.limits.max_actions,
            )
        })
        .collect()
}
