//! Primitivele de izolare — **pregătire** (ADR-0012 §5, ADR-0016 §5).
//!
//! Doar acțiuni reversibile: observare (marcaj + eveniment) și carantină (procesul e suspendat
//! în scheduler până la eliberare). Se pot cere din consolă (`carantina`, `elibereaza`) sau,
//! cu capabilitatea `Containment` (doar serviciul `aparare`), prin syscall-urile 0x88/0x89.
//!
//! Kernelul refuză țintele protejate: firele kernelului, serviciile de sistem (procese fără
//! mandat), propriul proces. Oprirea de urgență nu depinde de acest modul.

use crate::scheduler::{self, TaskId};
use crate::sync::SpinLock;
use crate::{kannounce, mandate, process};
use alloc::collections::BTreeMap;
use djenner_abi::contain::Action;
use djenner_abi::error::ErrorCode;
use djenner_abi::secev::{EventKind, Severity};

/// Procesele în carantină → incidentul care a cerut-o (0 = consola).
static QUARANTINED: SpinLock<BTreeMap<TaskId, u64>> = SpinLock::new(BTreeMap::new());

/// `true` dacă procesul e în carantină.
pub fn is_quarantined(pid: TaskId) -> bool {
    QUARANTINED.lock().contains_key(&pid)
}

/// Procesele în carantină: (PID, incident).
pub fn list() -> alloc::vec::Vec<(TaskId, u64)> {
    QUARANTINED.lock().iter().map(|(p, i)| (*p, *i)).collect()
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
fn check_target(by: TaskId, target: u64, action: u64) -> Result<u64, ErrorCode> {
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

/// Pune procesul în carantină (reversibil).
pub fn quarantine(by: TaskId, target: u64, incident: u64) -> Result<(), ErrorCode> {
    let m = check_target(by, target, Action::Quarantine as u64)?;
    QUARANTINED.lock().insert(target, incident);
    scheduler::set_paused(target, true);
    crate::control::agent_state(target);
    scheduler::request_resched();
    let who = if by == 0 { "consola" } else { "aparare" };
    kannounce!(
        Warn,
        Security,
        "CARANTINĂ: procesul {target} „{}” (mandat {m}) suspendat de {who}{}",
        process::name_of(target).unwrap_or("?"),
        if incident != 0 {
            alloc::format!(", incidentul {incident}")
        } else {
            alloc::string::String::new()
        }
    );
    crate::secjournal::event_m(
        EventKind::ContainmentAction,
        Severity::High,
        target,
        m,
        [Action::Quarantine as u64, target, incident, by],
        "carantină (reversibilă)",
    );
    Ok(())
}

/// Eliberează procesul din carantină. Rămâne suspendat dacă mandatul e în pauză.
pub fn release(by: TaskId, target: u64) -> Result<(), ErrorCode> {
    if QUARANTINED.lock().remove(&target).is_none() {
        return Err(ErrorCode::NotFound);
    }
    let m = process::mandate_of(target).unwrap_or(0);
    let active = mandate::state(m) == Some(mandate::State::Active);
    if active {
        scheduler::set_paused(target, false);
    }
    crate::control::agent_state(target);
    kannounce!(
        Info,
        Security,
        "procesul {target} eliberat din carantină{}",
        if active {
            ""
        } else {
            " (rămâne suspendat: mandatul e în pauză)"
        }
    );
    crate::secjournal::event_m(
        EventKind::ContainmentAction,
        Severity::Info,
        target,
        m,
        [0, target, 0, by],
        "eliberare din carantină",
    );
    Ok(())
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
        None => Err(refuse(
            by,
            target,
            action,
            "acțiune neimplementată (doar observare și carantină)",
            ErrorCode::Unsupported,
        )),
    }
}
