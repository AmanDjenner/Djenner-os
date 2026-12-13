//! Planul de control (ADR-0016 §1, §3): kernelul — sursa adevărului — comunică registrului
//! agenților (`registru`) pornirea, starea, consumul și oprirea fiecărui agent.
//!
//! Punctele de decizie (pornire, terminare, pauză, carantină) doar pun un eveniment în coadă,
//! fără să țină lacăte în timpul trimiterii; firul `sec-paznic` golește coada la 100 ms și
//! trimite mesajele cu expeditorul 0 (`ipc::post`, fără blocare). Dacă `registru` cade, kernelul
//! îl repornește și îi retrimite toți agenții care rulează: registrul e o vedere, nu o
//! autoritate — drepturile rămân în kernel.

use crate::cap::Cap;
use crate::scheduler::TaskId;
use crate::sync::SpinLock;
use crate::{contain, ipc, klog, mandate, process, services, storage, time};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::cap::{ObjectKind, Rights};
use djenner_abi::mandate::Domain;
use djenner_abi::registry::{self as reg, AgentRecord, AgentState};
use djenner_abi::secev::{EventKind, Severity};

enum Ev {
    Up(TaskId),
    Refresh(TaskId),
    Down(TaskId, String),
}

static QUEUE: SpinLock<VecDeque<Ev>> = SpinLock::new(VecDeque::new());
static LAST_USAGE: SpinLock<u64> = SpinLock::new(0);
static LAST_RESTART: SpinLock<u64> = SpinLock::new(0);
const QUEUE_MAX: usize = 1024;

fn push(e: Ev) {
    let mut q = QUEUE.lock();
    if q.len() < QUEUE_MAX {
        q.push_back(e);
    }
}

/// Un agent nou (proces cu mandat), încă nepornit: înregistrarea e trimisă imediat (fără
/// blocare), ca registrul s-o aibă înaintea oricărei cereri a agentului; dacă nu se poate,
/// rămâne în coadă pentru `sec-paznic`.
pub fn agent_up(pid: TaskId) {
    push(Ev::Up(pid));
    // Ordinea se păstrează: coada (cu evenimentele mai vechi) se golește acum, nu la 100 ms.
    if let Some(c) = services::client_cap("registru") {
        drain(c);
    }
}

/// Trimite evenimentele din coadă, în ordine, până la prima coadă plină a registrului.
fn drain(c: Cap) {
    for _ in 0..256 {
        let Some(ev) = QUEUE.lock().pop_front() else {
            break;
        };
        if !send(c, &ev) {
            QUEUE.lock().push_front(ev);
            break;
        }
    }
}

/// Starea unui agent s-a schimbat (pauză, reluare, carantină).
pub fn agent_state(pid: TaskId) {
    push(Ev::Refresh(pid));
}

/// Agentul s-a încheiat.
pub fn agent_down(pid: TaskId, why: &str) {
    push(Ev::Down(pid, String::from(why)));
}

/// Starea curentă, așa cum o vede kernelul.
pub fn state_of(pid: TaskId) -> AgentState {
    if process::status(pid) != Some(process::Status::Running) {
        AgentState::Stopped
    } else if contain::is_quarantined(pid) {
        AgentState::Quarantined
    } else if process::mandate_of(pid)
        .and_then(mandate::state)
        .is_some_and(|s| s != mandate::State::Active)
    {
        AgentState::Paused
    } else {
        AgentState::Running
    }
}

fn record_bytes(pid: TaskId) -> Option<Vec<u8>> {
    let p = process::info(pid)?;
    let m = p.mandate?;
    let mi = mandate::info(m)?;
    let ns = if storage::available() && mi.rules.scope.contains(Domain::Workspace) {
        storage::namespace_of(m)
    } else {
        String::new()
    };
    let r = AgentRecord {
        pid: pid as u32,
        parent: p.parent.unwrap_or(0) as u32,
        mandate: m,
        parent_mandate: mi.parent.unwrap_or(0),
        state: state_of(pid),
        node: 0,
        domains: mi.rules.scope.bits(),
        mem_pages: p.anon_pages as u32,
        cpu_ticks: crate::scheduler::runs_of(pid).unwrap_or(0),
        started_ns: p.started_ns,
        ai_requests: 0,
        ai_tokens: 0,
        program: p.name,
        mandate_name: &mi.name,
        namespace: &ns,
    };
    let mut out = alloc::vec![0u8; 512];
    let mut at = 0;
    r.encode(&mut out, &mut at).ok()?;
    out.truncate(at);
    Some(out)
}

fn send(c: Cap, ev: &Ev) -> bool {
    let r = match ev {
        Ev::Up(pid) => match record_bytes(*pid) {
            Some(b) => ipc::post(c, reg::AGENT_UP, &b),
            None => Ok(()),
        },
        Ev::Refresh(pid) => {
            let mut b = [0u8; 5];
            b[..4].copy_from_slice(&(*pid as u32).to_le_bytes());
            b[4] = state_of(*pid) as u8;
            ipc::post(c, reg::AGENT_STATE, &b)
        }
        Ev::Down(pid, why) => {
            let mut b = Vec::with_capacity(4 + why.len());
            b.extend_from_slice(&(*pid as u32).to_le_bytes());
            b.extend_from_slice(why.as_bytes());
            ipc::post(c, reg::AGENT_DOWN, &b)
        }
    };
    // Coadă plină: reîncercăm la următoarea trecere; alt motiv: mesajul se abandonează.
    r != Err(djenner_abi::error::ErrorCode::WouldBlock)
}

/// Agenții care rulează (procese cu mandat).
fn running_agents() -> Vec<TaskId> {
    process::running()
        .into_iter()
        .map(|(p, _)| p)
        .filter(|p| process::mandate_of(*p).is_some())
        .collect()
}

/// Pornește serviciul `registru`.
pub fn start_registry() -> Result<TaskId, djenner_abi::error::ErrorCode> {
    let audit = Cap::new(ObjectKind::AuditLog, 0, Rights::APPEND);
    let pid = services::register("registru", "registru", Domain::Agents, alloc::vec![audit])?;
    // Gateway-ul AI (serviciul `ai`) e singurul care raportează consumul AI.
    if let (Some(c), Some(gw)) = (services::client_cap("registru"), services::pid_of("ai")) {
        let _ = ipc::post(c, reg::CONFIG, &(gw as u32).to_le_bytes());
    }
    for p in running_agents() {
        push(Ev::Up(p));
    }
    Ok(pid)
}

/// Supraveghere: un `registru` căzut e repornit (o dată la 1 s cel mult).
fn supervise() {
    let Some(pid) = services::pid_of("registru") else {
        return;
    };
    if process::status(pid) == Some(process::Status::Running) {
        return;
    }
    {
        // Cel mult o repornire pe secundă (un serviciu care cade în buclă nu blochează kernelul).
        let mut last = LAST_RESTART.lock();
        let now = time::uptime_ns();
        if *last != 0 && now - *last < 1_000_000_000 {
            return;
        }
        *last = now;
    }
    crate::secjournal::event(
        EventKind::ServiceDown,
        Severity::High,
        pid,
        [0; 4],
        "registru",
    );
    klog!(
        Warn,
        Services,
        "serviciul registru (procesul {pid}) s-a oprit; kernelul îl repornește"
    );
    match start_registry() {
        Ok(new) => {
            crate::secjournal::event(
                EventKind::ServiceRestarted,
                Severity::Medium,
                new,
                [pid, 0, 0, 0],
                "registru",
            );
            klog!(
                Info,
                Services,
                "registru repornit (procesul {new}); agenții activi retrimiși de kernel"
            );
        }
        Err(e) => klog!(
            Error,
            Services,
            "registru nu a putut fi repornit: {}",
            e.description_ro()
        ),
    }
}

/// Un pas al planului de control (din `sec-paznic`).
pub fn tick() {
    supervise();
    let Some(c) = services::client_cap("registru") else {
        QUEUE.lock().clear();
        return;
    };
    drain(c);
    // Consumul măsurat de kernel, o dată pe secundă.
    let now = time::uptime_ns();
    {
        let mut last = LAST_USAGE.lock();
        if now - *last < 1_000_000_000 {
            return;
        }
        *last = now;
    }
    let mut b = Vec::new();
    for p in running_agents() {
        b.extend_from_slice(&(p as u32).to_le_bytes());
        b.extend_from_slice(&(process::anon_pages(p) as u32).to_le_bytes());
        b.extend_from_slice(&crate::scheduler::runs_of(p).unwrap_or(0).to_le_bytes());
        if b.len() + 16 > djenner_abi::ipc::PAYLOAD_MAX {
            break;
        }
    }
    if !b.is_empty() {
        let _ = ipc::post(c, reg::USAGE, &b);
    }
}
