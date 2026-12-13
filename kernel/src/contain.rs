//! Primitivele de izolare (ADR-0012 §5, ADR-0016 §5, docs/security/API.md §3).
//!
//! Doar acțiuni reversibile: observare (marcaj + eveniment) și carantină (procesul e suspendat
//! în scheduler până la eliberare sau expirare). Se pot cere din consolă (`carantina`,
//! `elibereaza`) sau, cu capabilitatea `Containment` (doar serviciul `aparare`), prin
//! syscall-urile 0x88/0x89.
//!
//! **Expirarea** (v0.5, P2): orice carantină are un termen ținut de kernel — implicit 10 minute.
//! `aparare` nu poate alege termenul și nu poate reînnoi carantina unui incident după ce a
//! expirat (doar administratorul). Expirarea o verifică firul `sec-paznic` ([`expire`]); testele
//! apelează [`expire`] cu un moment virtual (fără așteptări reale de 10 minute).
//!
//! **Identitatea**: fiecare intrare reține numele programului, momentul pornirii și mandatul.
//! Eliberarea (manuală sau la expirare) se face doar dacă procesul cu acel PID are aceeași
//! identitate; altfel intrarea e anulată fără a atinge procesul. PID-urile sunt monotone, deci
//! verificarea e apărare în profunzime. Un proces încheiat își pierde intrarea ([`forget`]).
//!
//! Kernelul refuză țintele protejate: firele kernelului, serviciile de sistem (procese fără
//! mandat), propriul proces. Oprirea de urgență nu depinde de acest modul.

use crate::scheduler::{self, TaskId};
use crate::sync::SpinLock;
use crate::{kannounce, mandate, process};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use djenner_abi::contain::Action;
use djenner_abi::error::ErrorCode;
use djenner_abi::secev::{EventKind, Severity};

/// Termenul implicit al carantinei.
pub const DEFAULT_NS: u64 = 600_000_000_000;
/// Termenul maxim cerut din consolă (24 h).
pub const MAX_NS: u64 = 86_400_000_000_000;

#[derive(Clone, Copy)]
struct Entry {
    incident: u64,
    by: TaskId,
    expires_ns: u64,
    name: &'static str,
    started_ns: u64,
    mandate: u64,
}

struct State {
    q: BTreeMap<TaskId, Entry>,
    /// (proces, incident) ale căror carantine cerute de `aparare` au expirat: nu se reînnoiesc
    /// automat.
    expired: BTreeSet<(TaskId, u64)>,
}

static S: SpinLock<State> = SpinLock::new(State {
    q: BTreeMap::new(),
    expired: BTreeSet::new(),
});

/// O carantină activă, pentru consolă.
pub struct Info {
    pub pid: TaskId,
    pub incident: u64,
    pub by: TaskId,
    pub expires_ns: u64,
}

/// `true` dacă procesul e în carantină.
pub fn is_quarantined(pid: TaskId) -> bool {
    S.lock().q.contains_key(&pid)
}

/// Carantinele active.
pub fn list() -> Vec<Info> {
    S.lock()
        .q
        .iter()
        .map(|(p, e)| Info {
            pid: *p,
            incident: e.incident,
            by: e.by,
            expires_ns: e.expires_ns,
        })
        .collect()
}

fn refuse(by: TaskId, target: u64, action: u64, why: &str, code: ErrorCode) -> ErrorCode {
    crate::secjournal::event(
        EventKind::ContainmentRefused,
        Severity::Medium,
        by,
        [action, target, u64::from(code.as_raw()), 0],
        why,
    );
    code
}

/// Ținta trebuie să fie un proces sub mandat care rulează (nu kernelul, nu un serviciu).
/// Comună carantinei și restricțiilor din `guard` (izolarea de rețea, limitele).
pub(crate) fn check_target(by: TaskId, target: u64, action: u64) -> Result<u64, ErrorCode> {
    if target == by {
        return Err(refuse(
            by,
            target,
            action,
            "ținta este chiar solicitantul",
            ErrorCode::PermissionDenied,
        ));
    }
    match process::status(target) {
        Some(process::Status::Running) => {}
        Some(_) => {
            return Err(refuse(
                by,
                target,
                action,
                "procesul nu mai rulează",
                ErrorCode::NotFound,
            ));
        }
        None => {
            return Err(refuse(
                by,
                target,
                action,
                "ținta nu este un proces (fir al kernelului sau inexistent)",
                ErrorCode::PermissionDenied,
            ));
        }
    }
    process::mandate_of(target).ok_or_else(|| {
        refuse(
            by,
            target,
            action,
            "ținta este un serviciu de sistem (protejat)",
            ErrorCode::PermissionDenied,
        )
    })
}

/// Pune procesul în carantină pentru `duration_ns` (doar consola alege; `aparare` primește
/// mereu termenul implicit).
pub fn quarantine_for(
    by: TaskId,
    target: u64,
    incident: u64,
    duration_ns: u64,
) -> Result<(), ErrorCode> {
    let m = check_target(by, target, Action::Quarantine as u64)?;
    let duration = if by == 0 {
        duration_ns.clamp(1, MAX_NS)
    } else {
        DEFAULT_NS
    };
    if by != 0 && incident != 0 && S.lock().expired.contains(&(target, incident)) {
        return Err(refuse(
            by,
            target,
            Action::Quarantine as u64,
            "carantina acestui incident a expirat; reînnoirea o decide administratorul",
            ErrorCode::PermissionDenied,
        ));
    }
    let info = process::info(target).ok_or(ErrorCode::NotFound)?;
    let now = crate::time::uptime_ns();
    {
        let mut s = S.lock();
        if let Some(e) = s.q.get_mut(&target) {
            // Deja în carantină: doar administratorul poate schimba termenul.
            if by == 0 {
                e.expires_ns = now.saturating_add(duration);
            }
            return Ok(());
        }
        s.q.insert(
            target,
            Entry {
                incident,
                by,
                expires_ns: now.saturating_add(duration),
                name: info.name,
                started_ns: info.started_ns,
                mandate: m,
            },
        );
    }
    scheduler::set_paused(target, true);
    crate::control::agent_state(target);
    scheduler::request_resched();
    let who = if by == 0 { "consola" } else { "aparare" };
    kannounce!(
        Warn,
        Security,
        "CARANTINĂ: procesul {target} „{}” (mandat {m}) suspendat de {who}{}; expiră în {} s",
        info.name,
        if incident != 0 {
            alloc::format!(", incidentul {incident}")
        } else {
            alloc::string::String::new()
        },
        duration / 1_000_000_000
    );
    crate::secjournal::event_m(
        EventKind::ContainmentAction,
        Severity::High,
        target,
        m,
        [Action::Quarantine as u64, target, incident, by],
        "carantină (reversibilă, cu termen)",
    );
    Ok(())
}

/// Carantină cu termenul implicit (10 minute).
pub fn quarantine(by: TaskId, target: u64, incident: u64) -> Result<(), ErrorCode> {
    quarantine_for(by, target, incident, DEFAULT_NS)
}

/// Identitatea curentă a procesului corespunde intrării?
fn same_identity(pid: TaskId, e: &Entry) -> bool {
    process::info(pid).is_some_and(|i| {
        i.status == process::Status::Running
            && i.name == e.name
            && i.started_ns == e.started_ns
            && i.mandate == Some(e.mandate)
    })
}

fn release_entry(by: TaskId, target: u64, e: Entry, why: &str) -> Result<(), ErrorCode> {
    if !same_identity(target, &e) {
        kannounce!(
            Warn,
            Security,
            "carantina procesului {target} anulată fără eliberare: identitatea procesului nu \
             mai corespunde („{}”, mandat {})",
            e.name,
            e.mandate
        );
        return Err(refuse(
            by,
            target,
            0,
            "eliberare refuzată: identitatea procesului nu corespunde",
            ErrorCode::PermissionDenied,
        ));
    }
    let active = mandate::state(e.mandate) == Some(mandate::State::Active);
    if active {
        scheduler::set_paused(target, false);
    }
    crate::control::agent_state(target);
    kannounce!(
        Info,
        Security,
        "procesul {target} eliberat din carantină ({why}){}",
        if active {
            ""
        } else {
            "; rămâne suspendat: mandatul nu este activ"
        }
    );
    crate::secjournal::event_m(
        EventKind::ContainmentAction,
        Severity::Info,
        target,
        e.mandate,
        [0, target, e.incident, by],
        why,
    );
    Ok(())
}

/// Eliberează procesul din carantină (consola sau `aparare`). Rămâne suspendat dacă mandatul
/// nu e activ.
pub fn release(by: TaskId, target: u64) -> Result<(), ErrorCode> {
    let e = S.lock().q.remove(&target).ok_or(ErrorCode::NotFound)?;
    release_entry(by, target, e, "eliberare din carantină")
}

/// Expiră carantinele cu termenul trecut la momentul `now_ns` (real, din `sec-paznic`, sau
/// virtual, din teste). Întoarce procesele eliberate.
pub fn expire(now_ns: u64) -> Vec<TaskId> {
    let due: Vec<(TaskId, Entry)> = {
        let mut s = S.lock();
        let due: Vec<(TaskId, Entry)> =
            s.q.iter()
                .filter(|(_, e)| e.expires_ns <= now_ns)
                .map(|(p, e)| (*p, *e))
                .collect();
        for (p, e) in &due {
            s.q.remove(p);
            if e.by != 0 && e.incident != 0 {
                s.expired.insert((*p, e.incident));
            }
        }
        due
    };
    due.into_iter()
        .filter_map(|(p, e)| {
            release_entry(0, p, e, "carantină expirată (termen atins)")
                .ok()
                .map(|()| p)
        })
        .collect()
}

/// Un proces încheiat nu mai are carantină (apelat de `process::terminate`).
pub fn forget(pid: TaskId) {
    let mut s = S.lock();
    s.q.remove(&pid);
    s.expired.retain(|(p, _)| *p != pid);
}

/// **Doar pentru teste**: schimbă identitatea reținută a unei intrări, ca și cum PID-ul ar fi
/// fost refolosit de alt proces (care nu poate apărea în mod normal: PID-urile sunt monotone).
pub fn test_forge_identity(pid: TaskId) -> bool {
    S.lock()
        .q
        .get_mut(&pid)
        .map(|e| e.started_ns ^= 1)
        .is_some()
}

/// Syscall-urile 0x88 (`Contain`) și 0x89 (`ContainRelease`); capabilitatea a fost verificată.
pub fn apply(
    by: TaskId,
    contain: bool,
    target: u64,
    action: u64,
    incident: u64,
) -> Result<u64, ErrorCode> {
    if !contain {
        if Action::from_raw(action) == Some(Action::IsolateNetwork) {
            return crate::guard::release_network(by, target).map(|()| 0);
        }
        return release(by, target).map(|()| 0);
    }
    match Action::from_raw(action) {
        Some(Action::Observe) => {
            let m = check_target(by, target, action)?;
            crate::secjournal::event_m(
                EventKind::ContainmentAction,
                Severity::Low,
                target,
                m,
                [action, target, incident, by],
                "observare",
            );
            Ok(0)
        }
        Some(Action::Quarantine) => quarantine(by, target, incident).map(|()| 0),
        Some(Action::IsolateNetwork) => {
            crate::guard::isolate(by, target, incident, DEFAULT_NS).map(|()| 0)
        }
        None => Err(refuse(
            by,
            target,
            action,
            "acțiune neimplementată (doar observare, carantină și izolare de rețea)",
            ErrorCode::Unsupported,
        )),
    }
}
