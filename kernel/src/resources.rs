//! Admisia agenților prin managerul de resurse (`resurse`, ADR-0016 §4).
//!
//! La pornirea unui agent (proces cu mandat), înainte de prima lui instrucțiune, kernelul cere
//! `PLACE`: RAM-ul limitei din mandat și o unitate de CPU pe un nod de agenți. Un refuz oprește
//! pornirea, cu motivul exact. La încheiere, `RELEASE`. Dacă `resurse` nu răspunde, kernelul
//! aplică doar cotele mandatului și avertizează (nu blochează sistemul din cauza unui serviciu).
//!
//! Capacitățile nodului local sunt cele măsurate: memoria liberă după pornirea serviciilor
//! (minus o rezervă pentru kernel și servicii), mărimea discului raportată de `stocare`, un
//! singur nucleu (kernelul folosește doar procesorul de pornire). GPU/NPU: niciunul.

use crate::cap::Cap;
use crate::scheduler::TaskId;
use crate::sync::SpinLock;
use crate::{ipc, kannounce, klog, mandate, memory, services, storage};
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::cap::{ObjectKind, Rights};
use djenner_abi::error::ErrorCode;
use djenner_abi::ipc::MessageFlags;
use djenner_abi::mandate::Domain;
use djenner_abi::resource as res;
use djenner_abi::secev::{EventKind, Severity};

/// Memoria păstrată pentru kernel și servicii (MiB), scăzută din memoria liberă măsurată.
const RESERVE_MIB: u32 = 32;
/// Cât așteaptă kernelul răspunsul la `PLACE`.
const PLACE_TIMEOUT_NS: u64 = 2_000_000_000;

static WARNED: SpinLock<bool> = SpinLock::new(false);

fn client() -> Option<Cap> {
    services::client_cap("resurse")
}

/// Mărimea discului de date (MiB), din starea raportată de `stocare`.
fn storage_mib() -> u32 {
    let Ok(s) = storage::call(djenner_abi::store::STATUS, &[]) else {
        return 0;
    };
    let s = String::from_utf8_lossy(&s);
    s.split(" blocuri de 4 KiB")
        .next()
        .and_then(|a| a.rsplit('/').next())
        .and_then(|n| n.trim().parse::<u32>().ok())
        .map_or(0, |blocks| blocks / 256)
}

/// Pornește serviciul și îi comunică nodul local (măsurat) și nodul de inferență configurat.
pub fn start() -> Result<TaskId, ErrorCode> {
    let audit = Cap::new(ObjectKind::AuditLog, 0, Rights::APPEND);
    // Domeniu protejat: niciun mandat nu îl poate conține, deci niciun agent nu se conectează.
    let pid = services::register(
        "resurse",
        "resurse",
        Domain::SecurityPolicy,
        alloc::vec![audit],
    )?;
    configure();
    Ok(pid)
}

fn configure() {
    let Some(c) = client() else { return };
    let (free, _) = memory::frame_stats();
    let ram = ((free * 4096) >> 20) as u32;
    let mut p = Vec::with_capacity(14);
    let gw = services::pid_of("ai").unwrap_or(0) as u32;
    p.extend_from_slice(&gw.to_le_bytes());
    p.extend_from_slice(&ram.saturating_sub(RESERVE_MIB).to_le_bytes());
    p.extend_from_slice(&storage_mib().to_le_bytes());
    p.extend_from_slice(&1u16.to_le_bytes());
    let _ = ipc::post(c, res::CONFIG, &p);
    // Nodul de inferență al gateway-ului: punctul configurat în `ai` (`ai model`, implicit
    // llm:8080, CPU; serverul are 4 sloturi). Starea lui reală se află doar din cereri.
    if services::pid_of("ai").is_some() {
        let _ = add_node(res::role::INFERENCE, 1, 4, 0, "", "model-ai");
    }
    push_guard();
}

/// Adresa modelului configurată în `ai` (`ai model`); implicit `llm:8080`.
static AI_ENDPOINT: SpinLock<Option<(String, u16)>> = SpinLock::new(None);

/// Punctele de inferență fixe ale laboratorului: serverul `llm` și redirecționarea lui
/// (guestfwd, 10.0.2.100:8080).
const LAB_ENDPOINTS: [(&str, u16); 2] = [("llm", 8080), ("10.0.2.100", 8080)];

/// `ai model <gazdă> <port>`: noua adresă a modelului, apoi paza actualizată.
pub fn set_ai_endpoint(host: &str, port: u16) -> Result<(), ErrorCode> {
    let mut p = Vec::from(port.to_le_bytes());
    p.extend_from_slice(host.as_bytes());
    services::post("ai", djenner_abi::ai::CONFIG, &p)?;
    *AI_ENDPOINT.lock() = Some((String::from(host), port));
    push_guard();
    Ok(())
}

/// Trimite serviciului `retea` paza punctelor de inferență (ADR-0016 §2): doar gateway-ul
/// (`ai`) se conectează la ele. Punctele: adresa configurată în `ai`, cele ale laboratorului
/// și nodurile de inferență din `resurse`. Fără gateway nu există pază (nimic de protejat).
pub fn push_guard() {
    let Some(gw) = services::pid_of("ai") else {
        return;
    };
    let mut list: Vec<(String, u16)> = Vec::new();
    let mut add = |h: &str, port: u16| {
        if !h.is_empty() && port != 0 && !list.iter().any(|(x, p)| x == h && *p == port) {
            list.push((String::from(h), port));
        }
    };
    let cfg = AI_ENDPOINT.lock().clone();
    if let Some((h, port)) = &cfg {
        add(h, *port);
    }
    for (h, port) in LAB_ENDPOINTS {
        add(h, port);
    }
    if let Ok(Ok(b)) = call_raw(res::ENDPOINTS, &[]) {
        let n = usize::from(b.first().copied().unwrap_or(0));
        let mut at = 1;
        for _ in 0..n {
            let (Some(lo), Some(hi), Some(&hl)) = (b.get(at), b.get(at + 1), b.get(at + 2)) else {
                break;
            };
            let Some(h) = b.get(at + 3..at + 3 + usize::from(hl)) else {
                break;
            };
            add(&String::from_utf8_lossy(h), u16::from_le_bytes([*lo, *hi]));
            at += 3 + usize::from(hl);
        }
    }
    let mut p = Vec::from((gw as u32).to_le_bytes());
    let list: Vec<_> = list.into_iter().take(32).collect();
    p.push(list.len() as u8);
    for (h, port) in &list {
        p.extend_from_slice(&port.to_le_bytes());
        p.push(h.len() as u8);
        p.extend_from_slice(h.as_bytes());
    }
    if services::post("retea", djenner_abi::net::GUARD, &p).is_ok() {
        klog!(
            Info,
            Services,
            "paza punctelor de inferență: {} puncte, doar gateway-ul AI (procesul {gw}) se conectează",
            list.len()
        );
    }
}

/// Un nod nou (din consolă): întoarce id-ul sau motivul refuzului.
pub fn add_node(
    roles: u8,
    backend: u8,
    slots: u16,
    port: u16,
    host: &str,
    name: &str,
) -> Result<u16, String> {
    if host.len() > 64 || name.len() > 32 {
        return Err("gazdă sau nume prea lung".into());
    }
    let mut p = Vec::new();
    p.push(roles);
    p.push(backend);
    p.extend_from_slice(&slots.to_le_bytes());
    p.extend_from_slice(&port.to_le_bytes());
    p.push(host.len() as u8);
    p.extend_from_slice(host.as_bytes());
    p.push(name.len() as u8);
    p.extend_from_slice(name.as_bytes());
    let b = call(res::NODE_ADD, &p)?;
    push_guard();
    Ok(u16::from_le_bytes([
        b.first().copied().unwrap_or(0),
        b.get(1).copied().unwrap_or(0),
    ]))
}

/// Elimină nodul `id`.
pub fn remove_node(id: u16) -> Result<(), String> {
    call(res::NODE_REMOVE, &id.to_le_bytes())?;
    push_guard();
    Ok(())
}

/// Tabelul nodurilor (text).
pub fn nodes() -> Result<String, String> {
    call(res::NODES, &[]).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Cerere cu expeditorul 0 și termen, din orice fir al kernelului.
fn call(lbl: u32, p: &[u8]) -> Result<Vec<u8>, String> {
    match call_raw(lbl, p) {
        Ok(r) => r,
        Err(e) => Err(String::from(e.description_ro())),
    }
}

/// `Err` = serviciul nu a putut fi întrebat (lipsește, coadă plină, termen depășit);
/// `Ok(Err)` = serviciul a răspuns cu un refuz.
fn call_raw(lbl: u32, p: &[u8]) -> Result<Result<Vec<u8>, String>, ErrorCode> {
    let c = client().ok_or(ErrorCode::NotFound)?;
    let mut buf = alloc::vec![0u8; djenner_abi::ipc::PAYLOAD_MAX];
    let h = ipc::call_kernel(c, lbl, p, &mut buf, PLACE_TIMEOUT_NS)?;
    buf.truncate(h.payload_len as usize);
    if h.flags.contains(MessageFlags::ERROR) {
        return Ok(Err(String::from_utf8_lossy(&buf).into_owned()));
    }
    Ok(Ok(buf))
}

/// Admisia agentului `pid` (mandatul `m`), înainte să ruleze.
pub fn admit(pid: TaskId, m: u64) -> Result<u16, String> {
    let ram = mandate::info(m).map_or(0, |i| i.rules.limits.max_memory_mib);
    let mut p = Vec::with_capacity(18);
    p.extend_from_slice(&(pid as u32).to_le_bytes());
    p.extend_from_slice(&m.to_le_bytes());
    p.extend_from_slice(&ram.to_le_bytes());
    p.extend_from_slice(&1u16.to_le_bytes());
    match call_raw(res::PLACE, &p) {
        Ok(Ok(b)) if b.len() >= 2 => Ok(u16::from_le_bytes([b[0], b[1]])),
        Ok(Ok(_)) => Ok(0),
        Ok(Err(why)) => {
            kannounce!(
                Warn,
                Services,
                "agentul {pid} (mandat {m}) NU a fost pornit: {why}"
            );
            crate::secjournal::event_m(
                EventKind::QuotaHit,
                Severity::Medium,
                pid,
                m,
                [u64::from(ram), 0, 0, 0],
                "resurse: admisie refuzată",
            );
            Err(why)
        }
        Err(e) => {
            let why = e.description_ro();
            let mut w = WARNED.lock();
            if !*w {
                *w = true;
                klog!(
                    Warn,
                    Services,
                    "managerul de resurse nu răspunde ({why}); agenții pornesc doar cu cotele mandatului"
                );
            }
            Ok(0)
        }
    }
}

/// Eliberarea rezervării (fără răspuns).
pub fn release(pid: TaskId) {
    if let Some(c) = client() {
        let _ = ipc::post(c, res::RELEASE, &(pid as u32).to_le_bytes());
    }
}
