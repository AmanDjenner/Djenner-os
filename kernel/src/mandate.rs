//! Mandatele agenților, aplicate de kernel (ADR-0007, ADR-0008, docs/AUTONOMY.md).
//!
//! Un mandat leagă un grup de procese (agentul și sub-agenții lui) de regulile
//! din `djenner_abi::mandate`. Kernelul:
//! * evaluează acțiunile mediate de syscall-uri (`check`) și jurnalizează fiecare
//!   decizie, cu explicație în română;
//! * în regim standard, oprește acțiunile ireversibile până la decizia
//!   administratorului (`aproba` / `respinge` în consolă);
//! * impune limitele: acțiuni, durată, memorie, număr de procese, delegare;
//! * generează capabilitățile proceselor pornite sub mandat (`caps_for`);
//! * oferă administratorului oprirea de urgență: PAUSE, STOP (procese terminate,
//!   capabilități retrase), ROLLBACK (refuzat explicit: nu există încă instantanee).
//!
//! Agenții nu au niciun syscall care modifică mandatele, cererile de aprobare sau
//! oprirea de urgență; acestea sunt accesibile doar din firul kernelului.

use crate::cap::Cap;
use crate::scheduler::{self, TaskId};
use crate::sync::SpinLock;
use crate::{cap, kannounce, klog, process, time};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::cap::{ObjectKind, Rights, service_object, task_object};
use djenner_abi::error::ErrorCode;
use djenner_abi::mandate::{
    Action, Decision, Domain, Limits, Mandate, Mode, Refusal, Risk, Scope, Usage,
};

/// Motivul opririi automate la expirare.
pub const EXPIRED: &str = "mandatul a expirat";

/// Cât așteaptă o cerere de aprobare înainte de a fi refuzată automat.
pub const APPROVAL_TIMEOUT_S: u64 = 120;

/// Limitele pe care administratorul le poate acorda din consolă.
pub const MAX_ACTIONS: u32 = 100_000;
pub const MAX_DURATION_S: u64 = 86_400;
pub const MAX_MEMORY_MIB: u32 = 128;
pub const MAX_PROCESSES: u32 = 16;

/// Limitele implicite propuse de consolă.
pub const DEFAULT_LIMITS: Limits = Limits {
    max_actions: 100,
    max_duration_s: 600,
    max_memory_mib: 16,
    max_processes: 2,
};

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
    name: String,
    task: String,
    rules: Mandate,
    delegation: bool,
    parent: Option<u64>,
    started_ns: u64,
    /// Momentul opririi (timpul mandatului nu mai curge după STOP).
    ended_ns: Option<u64>,
    actions: u32,
    pages: usize,
    members: BTreeSet<TaskId>,
    /// Toate procesele care au lucrat vreodată sub mandat (pentru `urmareste`).
    seen: BTreeSet<TaskId>,
    state: State,
    approvals_asked: u32,
}

static MANDATES: SpinLock<BTreeMap<u64, KMandate>> = SpinLock::new(BTreeMap::new());
static NEXT: SpinLock<u64> = SpinLock::new(1);

fn usage(k: &KMandate) -> Usage {
    Usage {
        actions: k.actions,
        elapsed_s: (k.ended_ns.unwrap_or_else(time::uptime_ns) - k.started_ns) / 1_000_000_000,
        memory_mib: (k.pages * 4096).div_ceil(1 << 20) as u32,
        processes: k.members.len() as u32,
    }
}

pub fn risk_ro(r: Risk) -> &'static str {
    match r {
        Risk::Read => "citire",
        Risk::Reversible => "reversibil",
        Risk::Irreversible => "ireversibil",
    }
}

pub fn mode_ro(m: Mode) -> &'static str {
    match m {
        Mode::Standard => "standard",
        Mode::Autonomous => "autonom",
    }
}

/// Verificările administratorului pentru un mandat nou, cu explicație în română.
pub fn validate_admin(rules: &Mandate) -> Result<(), &'static str> {
    match rules.validate() {
        Err(Refusal::Protected) => {
            return Err(
                "domeniile protejate (kernel, discuri, politici, audit, oprire de urgență) \
                        nu pot fi incluse în niciun mandat",
            );
        }
        Err(_) => {
            return Err(
                "domeniile cu acțiuni ireversibile trebuie să fie incluse în domeniul de acces",
            );
        }
        Ok(()) => {}
    }
    if rules.scope == Scope::EMPTY {
        return Err("mandatul trebuie să aibă cel puțin un domeniu de acces");
    }
    if rules.mode == Mode::Standard && rules.irreversible != Scope::EMPTY {
        return Err(
            "în regim standard nu există pre-autorizări: ireversibilul cere mereu aprobare",
        );
    }
    let l = rules.limits;
    if l.max_actions == 0 || l.max_actions > MAX_ACTIONS {
        return Err("limita de acțiuni trebuie să fie între 1 și 100000");
    }
    if l.max_duration_s == 0 || l.max_duration_s > MAX_DURATION_S {
        return Err("durata trebuie să fie între 1 s și 86400 s (24 de ore)");
    }
    if l.max_memory_mib == 0 || l.max_memory_mib > MAX_MEMORY_MIB {
        return Err("limita de memorie trebuie să fie între 1 și 128 MiB");
    }
    if l.max_processes == 0 || l.max_processes > MAX_PROCESSES {
        return Err("numărul maxim de procese trebuie să fie între 1 și 16");
    }
    Ok(())
}

/// Creează un mandat acordat de administrator. Delegarea (sub-agenți) cere și
/// domeniul „alți agenți”, pe care kernelul îl adaugă dacă lipsește.
pub fn grant(
    name: &str,
    task: &str,
    mut rules: Mandate,
    delegation: bool,
) -> Result<u64, &'static str> {
    if delegation {
        rules.scope = Scope::from_bits(rules.scope.bits() | Scope::of(&[Domain::Agents]).bits())
            .ok_or("domeniu invalid")?;
    }
    validate_admin(&rules)?;
    insert(name, task, rules, delegation, None).map_err(|r| r.description_ro())
}

/// Creează un mandat (folosit de teste și de `delegate`). Delegarea este permisă
/// dacă mandatul include domeniul „alți agenți”.
pub fn create(task: &str, rules: Mandate, parent: Option<u64>) -> Result<u64, Refusal> {
    let delegation = rules.scope.contains(Domain::Agents);
    insert("test", task, rules, delegation, parent)
}

/// Ca [`create`], dar cu numele dat (numele dă și spațiul de stocare al agenților, ADR-0013).
pub fn create_named(
    name: &str,
    task: &str,
    rules: Mandate,
    parent: Option<u64>,
) -> Result<u64, Refusal> {
    let delegation = rules.scope.contains(Domain::Agents);
    insert(name, task, rules, delegation, parent)
}

fn insert(
    name: &str,
    task: &str,
    rules: Mandate,
    delegation: bool,
    parent: Option<u64>,
) -> Result<u64, Refusal> {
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
            name: String::from(name),
            task: String::from(task),
            rules,
            delegation,
            parent,
            started_ns: time::uptime_ns(),
            ended_ns: None,
            actions: 0,
            pages: 0,
            members: BTreeSet::new(),
            seen: BTreeSet::new(),
            state: State::Active,
            approvals_asked: 0,
        },
    );
    klog!(
        Info,
        Services,
        "mandat {id} acordat: „{task}”, regim {}, {} acțiuni, {} s, {} MiB, {} procese, delegare {}",
        mode_ro(rules.mode),
        rules.limits.max_actions,
        rules.limits.max_duration_s,
        rules.limits.max_memory_mib,
        rules.limits.max_processes,
        if delegation { "da" } else { "nu" }
    );
    Ok(id)
}

/// Un agent cu mandatul `parent` (sau un proces de sistem, dacă `None`)
/// deleagă sub-mandatul `child`. Regula: delegarea doar reduce.
pub fn delegate(parent: Option<u64>, pid: TaskId, child: Mandate) -> Result<u64, ErrorCode> {
    let mut delegation = child.scope.contains(Domain::Agents);
    if let Some(p) = parent {
        let verdict = {
            let ms = MANDATES.lock();
            let k = ms.get(&p).ok_or(ErrorCode::NotFound)?;
            delegation &= k.delegation;
            if k.state != State::Active {
                Err(Refusal::EmergencyStopped)
            } else if !k.delegation {
                Err(Refusal::OutOfScope)
            } else {
                k.rules.can_delegate(&child, usage(k))
            }
        };
        if let Err(r) = verdict {
            let why = if r == Refusal::OutOfScope {
                "delegarea nu este permisă în acest mandat"
            } else {
                r.description_ro()
            };
            klog!(
                Warn,
                Services,
                "mandat {p} · proces {pid}: delegare refuzată — {why}"
            );
            crate::secjournal::event_m(
                djenner_abi::secev::EventKind::DelegationRefused,
                djenner_abi::secev::Severity::Low,
                pid,
                p,
                [0; 4],
                why,
            );
            return Err(ErrorCode::PermissionDenied);
        }
    }
    let task = alloc::format!("sub-mandat delegat de procesul {pid}");
    insert("sub-agent", &task, child, delegation, parent).map_err(|_| ErrorCode::InvalidArgument)
}

/// Adaugă procesul la grupul mandatului.
pub fn attach(id: u64, pid: TaskId) {
    if let Some(k) = MANDATES.lock().get_mut(&id) {
        k.members.insert(pid);
        k.seen.insert(pid);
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

/// `true` dacă administratorul a permis delegarea (sub-agenți) în mandat.
pub fn delegation_allowed(id: u64) -> bool {
    MANDATES.lock().get(&id).is_some_and(|k| k.delegation)
}

/// Capabilitățile generate de kernel pentru un proces pornit sub mandat, cu
/// descrierea lor. Nimic în plus față de ce permite mandatul.
pub fn caps_for(id: u64) -> Vec<(Cap, &'static str)> {
    let Some((scope, delegation)) = MANDATES
        .lock()
        .get(&id)
        .map(|k| (k.rules.scope, k.delegation))
    else {
        return Vec::new();
    };
    let mut v = alloc::vec![(
        Cap::new(ObjectKind::Service, service_object::DIRECTORY, Rights::READ),
        "directorul de servicii (conectare doar la serviciile din domeniul mandatului)",
    )];
    if delegation {
        v.push((
            Cap::new(ObjectKind::Task, task_object::FACTORY, Rights::MANAGE),
            "fabrica de procese (sub-agenți, în limita mandatului)",
        ));
    }
    if scope.contains(Domain::Services) {
        v.push((
            Cap::new(
                ObjectKind::Service,
                service_object::SYSTEM_INFO,
                Rights::READ,
            ),
            "statisticile sistemului (doar citire)",
        ));
    }
    v
}

/// Verifică dacă un proces nou poate fi pornit acum sub mandat.
pub fn admit(id: u64) -> Result<(), &'static str> {
    let ms = MANDATES.lock();
    let k = ms.get(&id).ok_or("mandatul nu există")?;
    match k.state {
        State::Stopped => return Err("mandatul este oprit"),
        State::Paused => return Err("mandatul este suspendat (folosiți „reia”)"),
        State::Active => {}
    }
    let u = usage(k);
    if u.elapsed_s >= k.rules.limits.max_duration_s {
        return Err("mandatul a expirat");
    }
    if u.processes >= k.rules.limits.max_processes {
        return Err("mandatul a atins numărul maxim de procese");
    }
    Ok(())
}

/// Evaluează o acțiune a procesului `pid` sub mandatul `id`. Apelat doar din
/// syscall-uri: în regim standard, o acțiune ireversibilă așteaptă aici decizia
/// administratorului.
pub fn check(id: u64, pid: TaskId, action: Action, what: &str) -> Result<(), ErrorCode> {
    let (decision, expired) = {
        let mut ms = MANDATES.lock();
        let k = ms.get_mut(&id).ok_or(ErrorCode::PermissionDenied)?;
        let d = k.rules.decide(action, usage(k), k.state != State::Active);
        if d == Decision::Execute && action.risk != Risk::Read {
            k.actions += 1;
        }
        if d == Decision::AskHuman {
            k.approvals_asked += 1;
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
            crate::secjournal::event_m(
                djenner_abi::secev::EventKind::ApprovalAsked,
                djenner_abi::secev::Severity::Info,
                pid,
                id,
                [action.domain as u64, action.risk as u64, 0, 0],
                what,
            );
            wait_for_approval(id, pid, action, what)
        }
        Decision::Refuse(r) => {
            klog!(
                Warn,
                Services,
                "mandat {id} · {name}#{pid}: {what} ({dom}, {risk}) → refuzat: {}",
                r.description_ro()
            );
            crate::secjournal::event_m(
                if expired {
                    djenner_abi::secev::EventKind::MandateExpired
                } else {
                    djenner_abi::secev::EventKind::MandateRefused
                },
                djenner_abi::secev::Severity::Low,
                pid,
                id,
                [action.domain as u64, action.risk as u64, 0, 0],
                r.description_ro(),
            );
            if expired {
                stop(id, EXPIRED);
            }
            Err(ErrorCode::PermissionDenied)
        }
    }
}

// ---------------------------------------------------------------------------
// Cererile de aprobare (regim standard)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReqState {
    Waiting,
    Approved,
    Rejected,
    TimedOut,
    Cancelled,
}

#[derive(Clone)]
pub struct Request {
    pub id: u64,
    pub mandate: u64,
    pub pid: TaskId,
    pub what: String,
    pub domain: Domain,
    pub state: ReqState,
    pub created_ns: u64,
}

static REQUESTS: SpinLock<Vec<Request>> = SpinLock::new(Vec::new());
static NEXT_REQ: SpinLock<u64> = SpinLock::new(1);

fn req_state(rid: u64) -> ReqState {
    REQUESTS
        .lock()
        .iter()
        .find(|r| r.id == rid)
        .map_or(ReqState::Cancelled, |r| r.state)
}

fn set_req(rid: u64, from: ReqState, to: ReqState) -> bool {
    let mut rs = REQUESTS.lock();
    match rs.iter_mut().find(|r| r.id == rid && r.state == from) {
        Some(r) => {
            r.state = to;
            true
        }
        None => false,
    }
}

fn wait_for_approval(id: u64, pid: TaskId, action: Action, what: &str) -> Result<(), ErrorCode> {
    let rid = {
        let mut n = NEXT_REQ.lock();
        let r = *n;
        *n += 1;
        r
    };
    let created = time::uptime_ns();
    REQUESTS.lock().push(Request {
        id: rid,
        mandate: id,
        pid,
        what: String::from(what),
        domain: action.domain,
        state: ReqState::Waiting,
        created_ns: created,
    });
    let name = process::name_of(pid).unwrap_or("?");
    kannounce!(
        Warn,
        Services,
        "CERERE DE APROBARE #{rid} — mandat {id} (regim standard) · {name}#{pid} vrea: {what} ({}, ireversibil). \
         Scrieți „aproba {rid}” sau „respinge {rid}” (expiră în {APPROVAL_TIMEOUT_S} s)",
        action.domain.name_ro()
    );
    let deadline = created + APPROVAL_TIMEOUT_S * 1_000_000_000;
    loop {
        match req_state(rid) {
            ReqState::Approved => {
                let counted = {
                    let mut ms = MANDATES.lock();
                    match ms.get_mut(&id) {
                        Some(k) if k.state != State::Stopped => {
                            k.actions += 1;
                            true
                        }
                        _ => false,
                    }
                };
                if !counted {
                    return Err(ErrorCode::PermissionDenied);
                }
                klog!(
                    Info,
                    Services,
                    "mandat {id} · {name}#{pid}: {what} → aprobat de administrator, execută"
                );
                return Ok(());
            }
            ReqState::Rejected => {
                klog!(
                    Warn,
                    Services,
                    "mandat {id} · {name}#{pid}: {what} → respins de administrator"
                );
                return Err(ErrorCode::PermissionDenied);
            }
            ReqState::TimedOut | ReqState::Cancelled => return Err(ErrorCode::PermissionDenied),
            ReqState::Waiting => {}
        }
        let st = state(id);
        let alive = matches!(st, Some(State::Active | State::Paused));
        if !alive || process::status(pid) != Some(process::Status::Running) {
            set_req(rid, ReqState::Waiting, ReqState::Cancelled);
            return Err(ErrorCode::PermissionDenied);
        }
        if time::uptime_ns() > deadline && set_req(rid, ReqState::Waiting, ReqState::TimedOut) {
            klog!(
                Warn,
                Services,
                "cererea de aprobare #{rid} a expirat fără răspuns: acțiunea „{what}” este refuzată"
            );
            return Err(ErrorCode::PermissionDenied);
        }
        // Agentul doarme (nu ocupă procesorul) și verifică din nou peste un tick.
        scheduler::sleep_until(time::uptime_ns() + 10_000_000);
    }
}

/// Cererile care așteaptă decizia administratorului.
pub fn requests() -> Vec<Request> {
    REQUESTS
        .lock()
        .iter()
        .filter(|r| r.state == ReqState::Waiting)
        .cloned()
        .collect()
}

/// Aprobă cererea `rid`.
pub fn approve(rid: u64) -> Result<(), &'static str> {
    if set_req(rid, ReqState::Waiting, ReqState::Approved) {
        klog!(Info, Services, "administratorul a aprobat cererea #{rid}");
        crate::secjournal::event_m(
            djenner_abi::secev::EventKind::ApprovalDecided,
            djenner_abi::secev::Severity::Info,
            0,
            0,
            [1, rid, 0, 0],
            "aprobat de administrator",
        );
        Ok(())
    } else {
        Err("nu există o cerere în așteptare cu acest număr (vezi comanda cereri)")
    }
}

/// Respinge cererea `rid`.
pub fn reject(rid: u64) -> Result<(), &'static str> {
    if set_req(rid, ReqState::Waiting, ReqState::Rejected) {
        klog!(Info, Services, "administratorul a respins cererea #{rid}");
        crate::secjournal::event_m(
            djenner_abi::secev::EventKind::ApprovalDecided,
            djenner_abi::secev::Severity::Info,
            0,
            0,
            [0, rid, 0, 0],
            "respins de administrator",
        );
        Ok(())
    } else {
        Err("nu există o cerere în așteptare cu acest număr (vezi comanda cereri)")
    }
}

// ---------------------------------------------------------------------------

/// Apelat la fiecare syscall al unui proces cu mandat: oprește automat mandatul expirat.
pub fn on_syscall(id: u64) {
    let expired = MANDATES.lock().get(&id).is_some_and(|k| {
        k.state == State::Active && usage(k).elapsed_s >= k.rules.limits.max_duration_s
    });
    if expired {
        stop(id, EXPIRED);
    }
}

/// Pornește „paznicul” mandatelor: un fir al kernelului care oprește mandatele
/// expirate chiar dacă agenții lor nu mai fac niciun syscall (ex. o buclă infinită).
pub fn start_watchdog() -> Result<TaskId, ErrorCode> {
    scheduler::spawn("paznic-mandate", watchdog)
}

fn watchdog() {
    loop {
        let expired: Vec<u64> = MANDATES
            .lock()
            .iter()
            .filter(|(_, k)| {
                k.state != State::Stopped && usage(k).elapsed_s >= k.rules.limits.max_duration_s
            })
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            stop(id, EXPIRED);
        }
        scheduler::sleep_until(time::uptime_ns() + 250_000_000);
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
        crate::secjournal::event_m(
            djenner_abi::secev::EventKind::QuotaHit,
            djenner_abi::secev::Severity::Low,
            crate::scheduler::current_id(),
            id,
            [1, pages as u64, 0, 0],
            "limita de memorie a mandatului",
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
            "mandat {id}: proces nou refuzat — limita de procese a mandatului este atinsă"
        );
        crate::secjournal::event_m(
            djenner_abi::secev::EventKind::QuotaHit,
            djenner_abi::secev::Severity::Low,
            crate::scheduler::current_id(),
            id,
            [2, 0, 0, 0],
            "limita de procese a mandatului",
        );
        Err(ErrorCode::PermissionDenied)
    }
}

/// Mandatul codat + consumul + indicatorii, pentru `MandateQuery` (`Mandate::QUERY_SIZE`).
pub fn query(id: u64) -> Option<Vec<u8>> {
    let ms = MANDATES.lock();
    let k = ms.get(&id)?;
    let u = usage(k);
    let mut v = k.rules.encode().to_vec();
    v.extend_from_slice(&u.actions.to_le_bytes());
    v.extend_from_slice(&u.elapsed_s.to_le_bytes());
    v.extend_from_slice(&u.memory_mib.to_le_bytes());
    v.extend_from_slice(&u.processes.to_le_bytes());
    let flags = if k.delegation {
        Mandate::FLAG_DELEGATION
    } else {
        0
    };
    v.extend_from_slice(&flags.to_le_bytes());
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
            crate::control::agent_state(p);
        }
    }
    kannounce!(
        Warn,
        Services,
        "OPRIRE DE URGENȚĂ — PAUSE pe mandatul {id}: {n} procese suspendate"
    );
    crate::secjournal::event_m(
        djenner_abi::secev::EventKind::EmergencyStop,
        djenner_abi::secev::Severity::Medium,
        0,
        id,
        [id, 1, n as u64, 0],
        "PAUSE din consolă",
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
            // Un proces în carantină rămâne suspendat până la `elibereaza` (ADR-0016 §5).
            crate::control::agent_state(p);
            if crate::contain::is_quarantined(p) {
                continue;
            }
            if scheduler::set_paused(p, false) {
                n += 1;
            }
        }
    }
    kannounce!(Info, Services, "mandatul {id} reluat: {n} procese");
    crate::secjournal::event_m(
        djenner_abi::secev::EventKind::EmergencyStop,
        djenner_abi::secev::Severity::Info,
        0,
        id,
        [id, 3, n as u64, 0],
        "RESUME din consolă",
    );
    Ok(n)
}

/// STOP: retrage toate capabilitățile care poartă mandatul (și sub-mandatele lui),
/// apoi termină procesele. Ireversibil.
pub fn stop(id: u64, reason: &str) -> (usize, usize) {
    let (mut procs, mut caps) = (0, 0);
    let all = subtree(id);
    for m in &all {
        let members: Vec<TaskId> = {
            let mut ms = MANDATES.lock();
            let Some(k) = ms.get_mut(m) else { continue };
            k.state = State::Stopped;
            k.ended_ns.get_or_insert_with(time::uptime_ns);
            k.members.iter().copied().collect()
        };
        // Întâi retragem drepturile (inclusiv cele date mai departe altor procese),
        // apoi oprim procesele.
        caps += cap::revoke_mandate(*m);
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
    for r in REQUESTS.lock().iter_mut() {
        if r.state == ReqState::Waiting && all.contains(&r.mandate) {
            r.state = ReqState::Cancelled;
        }
    }
    // Expirarea este o oprire automată, nu o urgență; pe ecran apare doar dacă
    // a oprit efectiv ceva.
    let title = if reason == EXPIRED {
        "OPRIRE AUTOMATĂ"
    } else {
        "OPRIRE DE URGENȚĂ"
    };
    crate::secjournal::event_m(
        if reason == EXPIRED {
            djenner_abi::secev::EventKind::MandateExpired
        } else {
            djenner_abi::secev::EventKind::EmergencyStop
        },
        djenner_abi::secev::Severity::Medium,
        0,
        id,
        [id, 2, procs as u64, caps as u64],
        reason,
    );
    if procs > 0 || caps > 0 {
        kannounce!(
            Warn,
            Services,
            "{title} — STOP pe mandatul {id} ({reason}): {procs} procese oprite, {caps} capabilități retrase"
        );
    } else {
        klog!(
            Info,
            Services,
            "{title} — mandatul {id} ({reason}): niciun proces activ"
        );
    }
    (procs, caps)
}

/// ROLLBACK: nu există încă instantanee, deci revenirea este refuzată explicit.
pub fn rollback(id: u64) -> Result<(), ErrorCode> {
    klog!(
        Warn,
        Services,
        "ROLLBACK cerut pentru mandatul {id}: indisponibil — nu există încă instantanee \
        (snapshot) ale stării; nimic nu a fost modificat"
    );
    Err(ErrorCode::Unsupported)
}

/// Starea unui mandat.
pub fn state(id: u64) -> Option<State> {
    MANDATES.lock().get(&id).map(|k| k.state)
}

/// Tot ce afișează consola despre un mandat.
pub struct Info {
    pub name: String,
    pub task: String,
    pub rules: Mandate,
    pub delegation: bool,
    pub parent: Option<u64>,
    pub usage: Usage,
    pub state: State,
    pub members: Vec<TaskId>,
    pub seen: Vec<TaskId>,
    pub approvals_asked: u32,
}

/// Detaliile unui mandat.
pub fn info(id: u64) -> Option<Info> {
    let ms = MANDATES.lock();
    let k = ms.get(&id)?;
    Some(Info {
        name: k.name.clone(),
        task: k.task.clone(),
        rules: k.rules,
        delegation: k.delegation,
        parent: k.parent,
        usage: usage(k),
        state: k.state,
        members: k.members.iter().copied().collect(),
        seen: k.seen.iter().copied().collect(),
        approvals_asked: k.approvals_asked,
    })
}

/// Identificatorii tuturor mandatelor.
pub fn ids() -> Vec<u64> {
    MANDATES.lock().keys().copied().collect()
}
