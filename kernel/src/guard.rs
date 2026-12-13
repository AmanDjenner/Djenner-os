//! Restricțiile reversibile per proces, aplicate de kernel (v0.5, P3-C și P3-D; ADR-0016 §5).
//!
//! **Izolarea de rețea** ([`isolate`]): kernelul refuză orice cerere IPC a procesului către
//! serviciile din domeniul „rețea locală” (`retea`, gateway-ul `ai`) — conexiuni noi, date,
//! cereri de inferență — și cere `retea` să închidă conexiunile deschise ale procesului
//! (`net::DROP_OWNER`). Restul procesului rulează normal. Ca la carantină: termen ținut de
//! kernel (implicit 10 minute; `aparare` nu alege termenul și nu reînnoiește după expirare),
//! identitatea verificată la eliberare, eveniment `ContainmentAction` în jurnal, ținte protejate
//! refuzate (firele kernelului — deci și consola —, serviciile de sistem, solicitantul).
//!
//! **Limitele de resurse** ([`set_limits`], doar consola): procesor (procent din planificări),
//! memorie (cota de pagini coborâtă), procese copil (în viață), conexiuni noi pe minut și cereri
//! AI pe minut. Primele trei le aplică direct mecanismele kernelului (planificatorul, `map_anon`,
//! `ProcessCreate`); ultimele două, controlul de pe drumul IPC ([`check_send`]), care vede
//! eticheta fiecărei cereri către `retea` și `ai`. Depășirea: cererea e refuzată și un
//! eveniment `QuotaHit` intră în jurnal.
//!
//! **Observarea** (pentru detecția comportamentală din `aparare`): tot pe drumul IPC, kernelul
//! scrie în jurnal fiecare conexiune nouă (`NetConnect`) și fiecare cerere AI (`AiRequest`) a
//! unui agent (proces sub mandat). Serviciile de sistem nu sunt observate și nu sunt limitate.

use crate::cap::Cap;
use crate::scheduler::{self, TaskId};
use crate::sync::SpinLock;
use crate::{contain, ipc, kannounce, process, secjournal, services};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use djenner_abi::cap::{Handle, ObjectKind};
use djenner_abi::contain::Action;
use djenner_abi::error::ErrorCode;
use djenner_abi::mandate::Domain;
use djenner_abi::secev::{EventKind, Severity};

/// Codul acțiunii „limite” în evenimentele `ContainmentAction` (nu e o acțiune a syscall-ului
/// `Contain`: limitele le stabilește doar consola).
pub const LIMITS_EVENT: u64 = 0x10;

const MINUTE_NS: u64 = 60_000_000_000;

/// Limitele unui proces (`None` = fără limită).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    /// Procentul din planificări (1–99).
    pub cpu_pct: Option<u8>,
    /// Memoria anonimă maximă (MiB).
    pub memory_mib: Option<u32>,
    /// Procese copil în viață.
    pub processes: Option<u32>,
    /// Conexiuni noi pe minut.
    pub conn_per_min: Option<u32>,
    /// Cereri AI pe minut.
    pub ai_per_min: Option<u32>,
}

impl Limits {
    /// Nicio limită.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Descrierea în română.
    pub fn describe(&self) -> String {
        let mut v: Vec<String> = Vec::new();
        if let Some(x) = self.cpu_pct {
            v.push(format!("procesor {x}%"));
        }
        if let Some(x) = self.memory_mib {
            v.push(format!("memorie {x} MiB"));
        }
        if let Some(x) = self.processes {
            v.push(format!("procese copil {x}"));
        }
        if let Some(x) = self.conn_per_min {
            v.push(format!("conexiuni noi {x}/min"));
        }
        if let Some(x) = self.ai_per_min {
            v.push(format!("cereri AI {x}/min"));
        }
        if v.is_empty() {
            String::from("fără limite")
        } else {
            v.join(", ")
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Rate {
    start_ns: u64,
    count: u32,
}

impl Rate {
    /// `true` dacă încă o cerere încape în minutul curent.
    fn take(&mut self, now: u64, limit: u32) -> bool {
        if now.saturating_sub(self.start_ns) >= MINUTE_NS {
            self.start_ns = now;
            self.count = 0;
        }
        if self.count >= limit {
            return false;
        }
        self.count += 1;
        true
    }
}

#[derive(Clone, Copy)]
struct NetIso {
    by: TaskId,
    incident: u64,
    expires_ns: u64,
}

#[derive(Clone, Copy)]
struct Entry {
    name: &'static str,
    started_ns: u64,
    mandate: u64,
    net: Option<NetIso>,
    limits: Limits,
    /// Cota de memorie dinaintea limitei (restabilită la ștergere).
    orig_quota: Option<usize>,
    conn: Rate,
    ai: Rate,
    blocked: u64,
}

struct State {
    e: BTreeMap<TaskId, Entry>,
    /// (proces, incident) ale căror izolări cerute de `aparare` au expirat.
    expired: BTreeSet<(TaskId, u64)>,
}

static S: SpinLock<State> = SpinLock::new(State {
    e: BTreeMap::new(),
    expired: BTreeSet::new(),
});
/// Există cel puțin o restricție (calea rapidă a [`check_send`]).
static ANY: AtomicBool = AtomicBool::new(false);

/// O restricție, pentru consolă.
pub struct Info {
    pub pid: TaskId,
    pub name: &'static str,
    /// (de cine, incident, expiră la) dacă procesul e izolat de rețea.
    pub net: Option<(TaskId, u64, u64)>,
    pub limits: Limits,
    pub blocked: u64,
}

/// Restricțiile active.
pub fn list() -> Vec<Info> {
    S.lock()
        .e
        .iter()
        .map(|(p, e)| Info {
            pid: *p,
            name: e.name,
            net: e.net.map(|n| (n.by, n.incident, n.expires_ns)),
            limits: e.limits,
            blocked: e.blocked,
        })
        .collect()
}

/// `true` dacă procesul e izolat de rețea.
pub fn is_isolated(pid: TaskId) -> bool {
    S.lock().e.get(&pid).is_some_and(|e| e.net.is_some())
}

fn update_any(s: &State) {
    ANY.store(!s.e.is_empty(), Ordering::Relaxed);
}

/// Intrarea procesului (creată la nevoie, cu identitatea curentă).
fn entry_for(target: TaskId, m: u64) -> Result<Entry, ErrorCode> {
    let info = process::info(target).ok_or(ErrorCode::NotFound)?;
    Ok(S.lock().e.get(&target).copied().unwrap_or(Entry {
        name: info.name,
        started_ns: info.started_ns,
        mandate: m,
        net: None,
        limits: Limits::default(),
        orig_quota: None,
        conn: Rate::default(),
        ai: Rate::default(),
        blocked: 0,
    }))
}

fn same_identity(pid: TaskId, e: &Entry) -> bool {
    process::info(pid).is_some_and(|i| {
        i.status == process::Status::Running
            && i.name == e.name
            && i.started_ns == e.started_ns
            && i.mandate == Some(e.mandate)
    })
}

fn refuse(by: TaskId, target: u64, action: u64, why: &str, code: ErrorCode) -> ErrorCode {
    secjournal::event(
        EventKind::ContainmentRefused,
        Severity::Medium,
        by,
        [action, target, u64::from(code.as_raw()), 0],
        why,
    );
    code
}

/// Cere `retea` să închidă conexiunile procesului (din orice fir: capătul client e al
/// task-ului 0).
fn drop_connections(pid: TaskId) {
    if let Some(c) = services::client_cap("retea") {
        let _ = ipc::post(c, djenner_abi::net::DROP_OWNER, &(pid as u32).to_le_bytes());
    }
}

/// Izolează procesul de rețea pentru `duration_ns` (doar consola alege; `aparare` primește
/// mereu termenul implicit al carantinei).
pub fn isolate(by: TaskId, target: u64, incident: u64, duration_ns: u64) -> Result<(), ErrorCode> {
    let code = Action::IsolateNetwork as u64;
    let m = contain::check_target(by, target, code)?;
    let duration = if by == 0 {
        duration_ns.clamp(1, contain::MAX_NS)
    } else {
        contain::DEFAULT_NS
    };
    if by != 0 && incident != 0 && S.lock().expired.contains(&(target, incident)) {
        return Err(refuse(
            by,
            target,
            code,
            "izolarea acestui incident a expirat; reînnoirea o decide administratorul",
            ErrorCode::PermissionDenied,
        ));
    }
    let mut e = entry_for(target, m)?;
    let now = crate::time::uptime_ns();
    if let Some(n) = e.net.as_mut() {
        // Deja izolat: doar administratorul poate schimba termenul.
        if by == 0 {
            n.expires_ns = now.saturating_add(duration);
            S.lock().e.insert(target, e);
        }
        return Ok(());
    }
    e.net = Some(NetIso {
        by,
        incident,
        expires_ns: now.saturating_add(duration),
    });
    {
        let mut s = S.lock();
        s.e.insert(target, e);
        update_any(&s);
    }
    drop_connections(target);
    let who = if by == 0 { "consola" } else { "aparare" };
    kannounce!(
        Warn,
        Security,
        "IZOLARE DE REȚEA: procesul {target} „{}” (mandat {m}) — cererile către rețea și AI \
         blocate de kernel, conexiunile închise; cerută de {who}{}; expiră în {} s",
        e.name,
        if incident != 0 {
            format!(", incidentul {incident}")
        } else {
            String::new()
        },
        duration / 1_000_000_000
    );
    secjournal::event_m(
        EventKind::ContainmentAction,
        Severity::High,
        target,
        m,
        [code, target, incident, by],
        "izolare de rețea (reversibilă, cu termen)",
    );
    Ok(())
}

/// Scoate intrarea dacă nu mai are nicio restricție.
fn tidy(s: &mut State, pid: TaskId) {
    if s.e
        .get(&pid)
        .is_some_and(|e| e.net.is_none() && e.limits.is_empty())
    {
        s.e.remove(&pid);
    }
    update_any(s);
}

fn release_net(by: TaskId, target: u64, e: Entry, n: NetIso, why: &str) -> Result<(), ErrorCode> {
    if !same_identity(target, &e) {
        kannounce!(
            Warn,
            Security,
            "izolarea de rețea a procesului {target} anulată fără eliberare: identitatea \
             procesului nu mai corespunde („{}”, mandat {})",
            e.name,
            e.mandate
        );
        return Err(refuse(
            by,
            target,
            Action::IsolateNetwork as u64,
            "eliberare refuzată: identitatea procesului nu corespunde",
            ErrorCode::PermissionDenied,
        ));
    }
    kannounce!(
        Info,
        Security,
        "procesul {target} eliberat din izolarea de rețea ({why}); {} cereri blocate cât a fost izolat",
        e.blocked
    );
    secjournal::event_m(
        EventKind::ContainmentAction,
        Severity::Info,
        target,
        e.mandate,
        [0, target, n.incident, by],
        why,
    );
    Ok(())
}

/// Eliberarea din izolarea de rețea (consola sau `aparare`).
pub fn release_network(by: TaskId, target: u64) -> Result<(), ErrorCode> {
    let (e, n) = {
        let mut s = S.lock();
        let e = s.e.get_mut(&target).ok_or(ErrorCode::NotFound)?;
        let n = e.net.take().ok_or(ErrorCode::NotFound)?;
        let copy = *e;
        tidy(&mut s, target);
        (copy, n)
    };
    release_net(by, target, e, n, "eliberare din izolarea de rețea")
}

/// Expiră izolările cu termenul trecut (real, din `sec-paznic`, sau virtual, din teste).
pub fn expire(now_ns: u64) -> Vec<TaskId> {
    let due: Vec<(TaskId, Entry, NetIso)> = {
        let mut s = S.lock();
        let due: Vec<(TaskId, Entry, NetIso)> =
            s.e.iter()
                .filter_map(|(p, e)| {
                    e.net
                        .filter(|n| n.expires_ns <= now_ns)
                        .map(|n| (*p, *e, n))
                })
                .collect();
        for (p, _, n) in &due {
            if let Some(e) = s.e.get_mut(p) {
                e.net = None;
            }
            if n.by != 0 && n.incident != 0 {
                s.expired.insert((*p, n.incident));
            }
            tidy(&mut s, *p);
        }
        due
    };
    due.into_iter()
        .filter_map(|(p, e, n)| {
            release_net(0, p, e, n, "izolare de rețea expirată (termen atins)")
                .ok()
                .map(|()| p)
        })
        .collect()
}

/// Limitele (doar consola). `Limits::default()` le șterge.
pub fn set_limits(target: u64, limits: Limits) -> Result<(), ErrorCode> {
    if limits.cpu_pct.is_some_and(|p| !(1..=99).contains(&p)) {
        return Err(ErrorCode::InvalidArgument);
    }
    let m = contain::check_target(0, target, LIMITS_EVENT)?;
    let mut e = entry_for(target, m)?;
    let info = process::info(target).ok_or(ErrorCode::NotFound)?;
    // Memoria: cota coborâtă (niciodată sub ce folosește deja procesul), restabilită la ștergere.
    let orig = e.orig_quota.unwrap_or(info.quota_pages);
    let quota = match limits.memory_mib {
        Some(mib) => (mib as usize * 256).max(info.anon_pages).min(orig),
        None => orig,
    };
    process::set_quota(target, quota);
    e.orig_quota = limits.memory_mib.map(|_| orig);
    scheduler::set_cpu_pct(target, limits.cpu_pct.unwrap_or(100));
    e.limits = limits;
    {
        let mut s = S.lock();
        s.e.insert(target, e);
        tidy(&mut s, target);
    }
    let text = limits.describe();
    kannounce!(
        Warn,
        Security,
        "LIMITE: procesul {target} „{}” (mandat {m}) — {text}",
        e.name
    );
    secjournal::event_m(
        EventKind::ContainmentAction,
        if limits.is_empty() {
            Severity::Info
        } else {
            Severity::Medium
        },
        target,
        m,
        [LIMITS_EVENT, target, 0, 0],
        &format!("limite de resurse: {text}"),
    );
    Ok(())
}

fn quota_hit(pid: TaskId, what: &str, limit: u32) {
    secjournal::event(
        EventKind::QuotaHit,
        Severity::Medium,
        pid,
        [u64::from(limit), 0, 0, 0],
        &format!("limita impusă de administrator: {what} ({limit})"),
    );
}

/// `ProcessCreate`: limita de procese copil.
pub fn may_spawn(parent: TaskId) -> Result<(), ErrorCode> {
    if !ANY.load(Ordering::Relaxed) {
        return Ok(());
    }
    let Some(limit) = S.lock().e.get(&parent).and_then(|e| e.limits.processes) else {
        return Ok(());
    };
    if process::live_children(parent) >= limit as usize {
        quota_hit(parent, "procese copil în viață", limit);
        return Err(ErrorCode::PermissionDenied);
    }
    Ok(())
}

/// Serviciul de rețea țintă al unei cereri IPC (doar agenții sunt observați și restricționați).
fn network_target(pid: TaskId, h: Handle) -> Option<&'static str> {
    process::mandate_of(pid)?;
    let c: Cap = crate::cap::get(h).ok()?;
    if c.kind != ObjectKind::Channel {
        return None;
    }
    let (name, domain) = services::by_object(c.object)?;
    (domain == Domain::LocalNetwork).then_some(name)
}

/// Controlul de pe drumul IPC (`ChannelSend`, `ChannelCall`, `ChannelCallStart`): izolarea de
/// rețea, limitele de conexiuni și de cereri AI, observarea pentru detecția comportamentală.
pub fn check_send(pid: TaskId, h: Handle, label: u32, payload: &[u8]) -> Result<(), ErrorCode> {
    let Some(service) = network_target(pid, h) else {
        return Ok(());
    };
    let connect = service == "retea" && label == djenner_abi::net::TCP_CONNECT;
    // Orice cerere către gateway în afară de starea lui (`STATUS`) e o cerere AI.
    let ai = service == "ai"
        && label != djenner_abi::ai::STATUS
        && label != djenner_abi::ipc::label::STATUS;
    enum Verdict {
        Allow,
        Isolated,
        Limit(&'static str, u32),
    }
    let verdict = if ANY.load(Ordering::Relaxed) {
        let now = crate::time::uptime_ns();
        let mut s = S.lock();
        match s.e.get_mut(&pid) {
            Some(e) if e.net.is_some() => {
                e.blocked += 1;
                Verdict::Isolated
            }
            Some(e) => match (e.limits.conn_per_min, e.limits.ai_per_min) {
                (Some(l), _) if connect && !e.conn.take(now, l) => {
                    Verdict::Limit("conexiuni noi pe minut", l)
                }
                (_, Some(l)) if ai && !e.ai.take(now, l) => Verdict::Limit("cereri AI pe minut", l),
                _ => Verdict::Allow,
            },
            None => Verdict::Allow,
        }
    } else {
        Verdict::Allow
    };
    match verdict {
        Verdict::Isolated => {
            secjournal::event(
                EventKind::NetBlocked,
                Severity::Medium,
                pid,
                [0, 0, u64::from(label), 0],
                &format!("proces izolat de rețea de kernel: cererea către {service} refuzată"),
            );
            return Err(ErrorCode::PermissionDenied);
        }
        Verdict::Limit(what, l) => {
            quota_hit(pid, what, l);
            return Err(ErrorCode::WouldBlock);
        }
        Verdict::Allow => {}
    }
    if connect && payload.len() >= 6 {
        let ip = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let port = u16::from_le_bytes([payload[4], payload[5]]);
        secjournal::event(
            EventKind::NetConnect,
            Severity::Info,
            pid,
            [u64::from(ip), u64::from(port), 0, 0],
            &format!(
                "conexiune nouă cerută: {}.{}.{}.{}:{port}",
                payload[0], payload[1], payload[2], payload[3]
            ),
        );
    } else if ai {
        secjournal::event(
            EventKind::AiRequest,
            Severity::Info,
            pid,
            [u64::from(label), 0, 0, 0],
            "cerere către gateway-ul AI",
        );
    }
    Ok(())
}

/// Un proces încheiat nu mai are restricții (apelat de `process::terminate`).
pub fn forget(pid: TaskId) {
    let mut s = S.lock();
    s.e.remove(&pid);
    s.expired.retain(|(p, _)| *p != pid);
    update_any(&s);
}

/// **Doar pentru teste**: schimbă identitatea reținută (ca la un PID refolosit).
pub fn test_forge_identity(pid: TaskId) -> bool {
    S.lock()
        .e
        .get_mut(&pid)
        .map(|e| e.started_ns ^= 1)
        .is_some()
}
