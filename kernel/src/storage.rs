//! Legătura kernelului cu serviciul `stocare` (ADR-0013): identitatea de stocare a agenților
//! (`BIND`) și firul `jurnal-disc`, care trimite liniile jurnalului către discul persistent.
//!
//! Kernelul nu citește și nu scrie discul: o face serviciul din inelul 3. Mesajele de aici
//! au expeditorul 0 — singurul pe care `stocare` îl acceptă pentru aceste etichete.

use crate::{klog, log, mandate, scheduler, services, time};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use djenner_abi::ipc::PAYLOAD_MAX;
use djenner_abi::store;

/// Capătul de trimitere către `stocare`, rezolvat la pornire (firul `jurnal-disc` nu are
/// handle-urile kernelului în spațiul lui de capabilități).
static CLIENT: crate::sync::SpinLock<Option<crate::cap::Cap>> = crate::sync::SpinLock::new(None);

/// Ultima linie a jurnalului predată serviciului.
static SENT: AtomicU64 = AtomicU64::new(0);
/// Linii pierdute (inel depășit înainte de predare).
static LOST: AtomicU64 = AtomicU64::new(0);
const PERIOD_NS: u64 = 2_000_000_000;
const TEXT_MAX: usize = 1000;

/// `true` dacă serviciul `stocare` este înregistrat.
pub fn available() -> bool {
    services::pid_of("stocare").is_some()
}

/// Apel către `stocare` (expeditor 0).
pub fn call(lbl: u32, payload: &[u8]) -> Result<Vec<u8>, String> {
    services::call_bytes("stocare", lbl, payload)
}

/// Leagă procesul `pid` de spațiul de stocare al mandatului `mandate_id`.
pub fn bind(pid: scheduler::TaskId, mandate_id: u64) {
    if !available() {
        return;
    }
    let name = mandate::info(mandate_id)
        .map(|i| i.name)
        .unwrap_or_default();
    let mut ns = [0u8; 32];
    let n = store::agent_namespace(&name, mandate_id, &mut ns);
    let mut p = Vec::with_capacity(4 + n);
    p.extend_from_slice(&(pid as u32).to_le_bytes());
    p.extend_from_slice(&ns[..n]);
    if services::post("stocare", store::BIND, &p).is_err() {
        klog!(Warn, Services, "stocare: legarea procesului {pid} a eșuat");
    }
}

/// Spațiul de stocare al unui mandat (pentru mesajele consolei).
pub fn namespace_of(mandate_id: u64) -> String {
    let name = mandate::info(mandate_id)
        .map(|i| i.name)
        .unwrap_or_default();
    let mut ns = [0u8; 32];
    let n = store::agent_namespace(&name, mandate_id, &mut ns);
    String::from_utf8_lossy(&ns[..n]).into_owned()
}

fn push_line(out: &mut Vec<u8>, seq: u64, time_ns: u64, level: u8, text: &str) {
    let mut end = text.len().min(TEXT_MAX);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&time_ns.to_le_bytes());
    out.push(level);
    out.extend_from_slice(&(end as u16).to_le_bytes());
    out.extend_from_slice(&text.as_bytes()[..end]);
}

/// Predă serviciului toate liniile noi (în loturi). Întoarce câte linii au fost predate.
pub fn flush() -> usize {
    let mut total = 0;
    for _ in 0..64 {
        match flush_once() {
            0 => break,
            n => total += n,
        }
    }
    total
}

/// Un lot de cel mult `PAYLOAD_MAX` octeți.
fn flush_once() -> usize {
    if !available() {
        return 0;
    }
    let sent = SENT.load(Ordering::Relaxed);
    let lines = log::since(sent);
    let Some(first) = lines.first() else { return 0 };
    let mut batch = Vec::new();
    let mut last = sent;
    let mut done = 0;
    if first.0 > sent + 1 {
        let lost = first.0 - sent - 1;
        LOST.fetch_add(lost, Ordering::Relaxed);
        let text = alloc::format!(
            "{lost} linii pierdute înainte de predare (nr. {}–{})",
            sent + 1,
            first.0 - 1
        );
        push_line(
            &mut batch,
            first.0 - 1,
            time::uptime_ns(),
            store::GAP,
            &text,
        );
    }
    for (seq, t, level, text) in &lines {
        let before = batch.len();
        push_line(&mut batch, *seq, *t, *level as u8, text);
        if batch.len() > PAYLOAD_MAX {
            batch.truncate(before);
            break;
        }
        last = *seq;
        done += 1;
    }
    let Some(cap) = *CLIENT.lock() else { return 0 };
    match crate::ipc::post(cap, store::JOURNAL, &batch) {
        Ok(()) => {
            SENT.store(last, Ordering::Relaxed);
            done
        }
        // Coada plină: reîncercăm la următoarea trecere (liniile rămân în inel).
        Err(_) => 0,
    }
}

/// Liniile pierdute până acum (inelul s-a umplut înainte de predare).
pub fn lost() -> u64 {
    LOST.load(Ordering::Relaxed)
}

fn journal_thread() {
    loop {
        flush();
        scheduler::sleep_until(time::uptime_ns() + PERIOD_NS);
    }
}

/// Așteaptă ca serviciul să termine montarea discului (răspunde după `start()`): testele
/// și agenții pornesc cu stocarea gata, iar formatarea nu se suprapune cu testele de timer.
pub fn wait_ready() {
    if available() {
        let _ = call(store::STATUS, &[]);
    }
}

/// Pornește firul `jurnal-disc` (doar dacă există serviciul `stocare`).
pub fn start() {
    if !available() {
        return;
    }
    *CLIENT.lock() = services::client_cap("stocare");
    if let Err(e) = scheduler::spawn("jurnal-disc", journal_thread) {
        klog!(
            Error,
            Services,
            "firul jurnal-disc nu a pornit: {}",
            e.description_ro()
        );
    }
}
