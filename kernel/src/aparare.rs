//! Supravegherea serviciului `aparare` (ADR-0012 §3 și §8, ADR-0016 §5).
//!
//! * Kernelul pornește `aparare` cu `AuditLog` (`READ` | `APPEND`) și `Containment`; domeniul
//!   de acces este „audit” (protejat), deci niciun agent nu se poate conecta la el.
//! * Firul `sec-paznic` verifică la 100 ms că procesul rulează. Dacă s-a oprit, kernelul scrie
//!   `ServiceDown` și îl repornește (`ServiceRestarted`), cel mult [`MAX_RESTARTS`] ori în
//!   60 s; după aceea renunță și anunță administratorul.
//! * Politica de răspuns (`aparare auto da|nu`) o păstrează kernelul și o retrimite după
//!   fiecare repornire. Implicit: dezactivată (doar recomandări).
//! * Administratorul poate opri și reporni CDE (`aparare opreste|porneste`). Oprirea de urgență,
//!   pauza și carantina din consolă nu trec prin acest modul și nu depind de `aparare`.
//! * Cererile consolei către `aparare` au termen (2 s): un serviciu blocat sau inundat nu
//!   poate bloca firul consolei (care execută și oprirea de urgență).

use crate::cap::Cap;
use crate::process::{self, Status};
use crate::scheduler::TaskId;
use crate::sync::SpinLock;
use crate::{ipc, klog, secjournal, services, time};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::cap::{ObjectKind, Rights};
use djenner_abi::error::ErrorCode;
use djenner_abi::ipc::{MessageFlags, PAYLOAD_MAX};
use djenner_abi::mandate::Domain;
use djenner_abi::secev::{EventKind, Severity, aparare as proto};

/// Reporniri automate permise într-o fereastră de 60 s.
pub const MAX_RESTARTS: usize = 5;
const WINDOW_NS: u64 = 60_000_000_000;
/// Termenul cererilor consolei către `aparare`.
const CALL_TIMEOUT_NS: u64 = 2_000_000_000;

struct Supervisor {
    /// Supravegherea e activă (administratorul nu a oprit CDE).
    enabled: bool,
    /// S-a renunțat după prea multe căderi.
    gave_up: bool,
    /// Politica: carantina automată (implicit nu).
    auto: bool,
    /// Pragurile detecției comportamentale stabilite din consolă (`None` = implicite).
    thresholds: Option<[u8; 32]>,
    pid: TaskId,
    restarts: u64,
    recent: Vec<u64>,
}

static S: SpinLock<Supervisor> = SpinLock::new(Supervisor {
    enabled: false,
    gave_up: false,
    auto: false,
    thresholds: None,
    pid: 0,
    restarts: 0,
    recent: Vec::new(),
});

fn caps() -> Vec<Cap> {
    let mut v = alloc::vec![
        Cap::new(ObjectKind::AuditLog, 0, Rights::READ | Rights::APPEND),
        Cap::new(ObjectKind::Containment, 0, Rights::MANAGE),
    ];
    // Handle 4: clientul serviciului `stocare` (registrul incidentelor, P1). Spațiul de nume îl
    // leagă kernelul de PID-ul acestui proces (`storage::bind_service`), nu serviciul însuși.
    if let Some(c) = services::client_cap("stocare") {
        ipc::retain(&c);
        v.push(c);
    }
    v
}

fn spawn() -> Result<TaskId, ErrorCode> {
    let pid = services::register("aparare", "aparare", Domain::AuditLog, caps())?;
    // Identitatea pentru stocare: doar acest PID (dat de kernel) scrie registrul incidentelor;
    // legarea revocă procesul anterior al serviciului.
    crate::storage::bind_service(pid, djenner_abi::store::APARARE_NS);
    let (auto, thresholds) = {
        let mut s = S.lock();
        s.pid = pid;
        (s.auto, s.thresholds)
    };
    if let Some(t) = thresholds {
        let sent = services::client_cap("aparare")
            .ok_or(ErrorCode::NotFound)
            .and_then(|c| ipc::post(c, proto::THRESHOLDS, &t));
        if let Err(e) = sent {
            klog!(
                Error,
                Security,
                "pragurile detecției nu au putut fi retrimise serviciului aparare: {}",
                e.description_ro()
            );
        }
    }
    if auto {
        // Rămâne în coadă până când serviciul termină reconstrucția. Capătul client stă în
        // spațiul task-ului 0, oricare ar fi firul apelant (consola sau `sec-paznic`).
        let sent = services::client_cap("aparare")
            .ok_or(ErrorCode::NotFound)
            .and_then(|c| ipc::post(c, proto::POLICY, &[1]));
        if let Err(e) = sent {
            klog!(
                Error,
                Security,
                "politica de răspuns nu a putut fi retrimisă serviciului aparare: {}",
                e.description_ro()
            );
        }
    }
    Ok(pid)
}

/// Pornirea la boot (și din consolă).
pub fn start() -> Result<TaskId, ErrorCode> {
    let pid = spawn()?;
    let mut s = S.lock();
    s.enabled = true;
    s.gave_up = false;
    s.recent.clear();
    Ok(pid)
}

/// Procesul curent al serviciului și dacă rulează.
pub fn pid() -> (TaskId, bool) {
    let pid = S.lock().pid;
    (
        pid,
        pid != 0 && process::status(pid) == Some(Status::Running),
    )
}

fn down_reason(st: Option<Status>) -> String {
    match st {
        Some(Status::Exited(c)) => format!("s-a încheiat cu codul {c}"),
        Some(Status::Faulted(w)) => format!("oprit de kernel: {w}"),
        Some(Status::Killed(w)) => format!("oprit: {w}"),
        Some(Status::Running) => String::from("rulează"),
        None => String::from("procesul nu mai există"),
    }
}

/// Lucrul periodic (firul `sec-paznic`).
pub fn tick() {
    let (enabled, gave_up, old) = {
        let s = S.lock();
        (s.enabled, s.gave_up, s.pid)
    };
    if !enabled || gave_up || old == 0 {
        return;
    }
    let st = process::status(old);
    if st == Some(Status::Running) {
        return;
    }
    let why = down_reason(st);
    secjournal::event(
        EventKind::ServiceDown,
        Severity::High,
        old,
        [old, 0, 0, 0],
        &format!("aparare căzut: {why}"),
    );
    let now = time::uptime_ns();
    let give_up = {
        let mut s = S.lock();
        s.recent.retain(|t| now.saturating_sub(*t) < WINDOW_NS);
        if s.recent.len() >= MAX_RESTARTS {
            s.gave_up = true;
            true
        } else {
            s.recent.push(now);
            s.restarts += 1;
            false
        }
    };
    if give_up {
        klog!(
            Error,
            Security,
            "aparare ({old}) a căzut ({why}) de {} ori în 60 s; nu mai este repornit automat \
             (comanda „aparare porneste”). Oprirea de urgență și carantina din consolă \
             funcționează în continuare.",
            MAX_RESTARTS + 1
        );
        return;
    }
    match spawn() {
        Ok(new) => {
            secjournal::event(
                EventKind::ServiceRestarted,
                Severity::Medium,
                new,
                [old, new, 0, 0],
                "aparare repornit de kernel",
            );
            klog!(
                Warn,
                Security,
                "aparare ({old}) {why}; repornit de kernel ca procesul {new}"
            );
        }
        Err(e) => klog!(
            Error,
            Security,
            "aparare nu a putut fi repornit: {}",
            e.description_ro()
        ),
    }
}

/// `aparare opreste`: administratorul oprește CDE (fără repornire automată).
pub fn stop_service() -> Result<String, String> {
    let (pid, running) = pid();
    S.lock().enabled = false;
    if !running {
        return Ok(String::from(
            "aparare nu rulează; supravegherea a fost dezactivată",
        ));
    }
    process::terminate(pid, Status::Killed(String::from("oprit de administrator")));
    secjournal::event(
        EventKind::ServiceDown,
        Severity::Medium,
        pid,
        [pid, 1, 0, 0],
        "aparare oprit de administrator",
    );
    Ok(format!(
        "aparare (procesul {pid}) oprit de administrator; nu va fi repornit automat. Oprirea de \
         urgență și carantina din consolă funcționează în continuare."
    ))
}

/// `aparare porneste`.
pub fn start_service() -> Result<String, String> {
    if pid().1 {
        return Err(String::from("aparare rulează deja"));
    }
    let pid = start().map_err(|e| String::from(e.description_ro()))?;
    Ok(format!(
        "aparare pornit ca procesul {pid}; incidentele se reconstruiesc din jurnal"
    ))
}

/// Cerere cu termen, cu expeditorul 0 (kernelul): `Err` dacă serviciul nu rulează, nu
/// răspunde în 2 s sau răspunde cu o eroare.
pub fn call(lbl: u32, payload: &[u8]) -> Result<String, String> {
    if !pid().1 {
        return Err(String::from(
            "aparare nu rulează (comanda „aparare porneste”)",
        ));
    }
    let c = services::client_cap("aparare").ok_or("aparare nu este înregistrat")?;
    let mut buf = alloc::vec![0u8; PAYLOAD_MAX];
    let h = ipc::call_kernel(c, lbl, payload, &mut buf, CALL_TIMEOUT_NS).map_err(|e| match e {
        ErrorCode::Timeout => String::from("aparare nu a răspuns în 2 s"),
        ErrorCode::WouldBlock => String::from("coada serviciului aparare este plină"),
        e => String::from(e.description_ro()),
    })?;
    buf.truncate(h.payload_len as usize);
    let text = String::from_utf8_lossy(&buf).into_owned();
    if h.flags.contains(MessageFlags::ERROR) {
        Err(text)
    } else {
        Ok(text)
    }
}

/// `aparare auto da|nu`: politica e păstrată de kernel (retrimisă după repornire).
/// Pragurile curente reținute de kernel (implicite dacă nu au fost schimbate).
pub fn thresholds() -> djenner_sec::profile::Thresholds {
    S.lock()
        .thresholds
        .and_then(|b| djenner_sec::profile::Thresholds::decode(&b))
        .unwrap_or_default()
}

/// Pragurile detecției comportamentale (`None` = cele implicite), reținute de kernel.
pub fn set_thresholds(t: Option<djenner_sec::profile::Thresholds>) -> Result<String, String> {
    let t = t.unwrap_or_default();
    let b = t.encode();
    S.lock().thresholds = Some(b);
    if !pid().1 {
        return Ok(String::from(
            "pragurile au fost reținute; se aplică la pornirea serviciului aparare",
        ));
    }
    call(proto::THRESHOLDS, &b)
}

pub fn set_auto(on: bool) -> Result<String, String> {
    S.lock().auto = on;
    if !pid().1 {
        return Ok(String::from(
            "politica a fost reținută; se aplică la pornirea serviciului aparare",
        ));
    }
    call(proto::POLICY, &[u8::from(on)])
}

/// Rândul de supraveghere pentru `aparare` în consolă.
pub fn supervision() -> String {
    let (a, _) = secjournal::analysis();
    let s = S.lock();
    let running = s.pid != 0 && process::status(s.pid) == Some(Status::Running);
    let analysis = format!(
        "analiza jurnalului (kernel): citit până la seq {}; pierdute înainte de analiză: {} în {} \
         intervale; prioritare păstrate acum {} (în total {}), prioritare pierdute: {}",
        a.cursor, a.lost, a.intervals, a.retained_now, a.retained_total, a.lost_critical
    );
    let sup = format!(
        "supravegherea kernelului: {}; procesul {} ({}); reporniri automate: {}; răspuns automat \
         (reținut de kernel): {}",
        if !s.enabled {
            "oprită de administrator"
        } else if s.gave_up {
            "suspendată după prea multe căderi"
        } else {
            "activă (sec-paznic, 100 ms)"
        },
        s.pid,
        if running { "rulează" } else { "oprit" },
        s.restarts,
        if s.auto {
            "carantină automată"
        } else {
            "doar recomandări"
        }
    );
    format!("{sup}\n{analysis}")
}
