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

/// Leagă un serviciu de sistem de spațiul lui (`serviciu/<nume>`). Trimis imediat după
/// pornirea serviciului; până la sosire, `stocare` îi refuză cererile (serviciul reîncearcă).
pub fn bind_service(pid: scheduler::TaskId, ns: &str) {
    if !available() {
        return;
    }
    let mut p = Vec::with_capacity(4 + ns.len());
    p.extend_from_slice(&(pid as u32).to_le_bytes());
    p.extend_from_slice(ns.as_bytes());
    let sent = services::client_cap("stocare")
        .ok_or(djenner_abi::error::ErrorCode::NotFound)
        .and_then(|c| crate::ipc::post(c, store::BIND, &p));
    if sent.is_err() {
        klog!(
            Warn,
            Services,
            "stocare: legarea serviciului {pid} de {ns} a eșuat"
        );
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
        flush_security();
        scheduler::sleep_until(time::uptime_ns() + PERIOD_NS);
    }
}

/// Predă serviciului `stocare` înregistrările noi ale jurnalului de securitate (loturi de 25,
/// cu confirmare: `stocare` le acceptă doar dacă continuă lanțul de pe disc).
pub fn flush_security() -> usize {
    let Some(cap) = *CLIENT.lock() else { return 0 };
    // Un singur expeditor odată (firul `jurnal-disc` și oprirea): altfel același lot ar fi
    // trimis de două ori, iar al doilea ar fi refuzat (pe drept) de `stocare`.
    let end = time::uptime_ns() + 10_000_000_000;
    while SEC_BUSY
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        if time::uptime_ns() > end {
            return 0;
        }
        scheduler::sleep_until(time::uptime_ns() + 5_000_000);
    }
    let n = flush_security_locked(cap);
    SEC_BUSY.store(false, Ordering::Release);
    n
}

static SEC_BUSY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn flush_security_locked(cap: crate::cap::Cap) -> usize {
    let mut total = 0;
    for _ in 0..64 {
        let Some((batch, last)) = crate::secjournal::disk_batch(25) else {
            break;
        };
        let mut reply = [0u8; 256];
        match crate::ipc::call_kernel(cap, store::SEC_APPEND, &batch, &mut reply, 5_000_000_000) {
            Ok(h) if h.flags.contains(djenner_abi::ipc::MessageFlags::ERROR) => {
                let n = (h.payload_len as usize).min(reply.len());
                crate::secjournal::disk_failed(&String::from_utf8_lossy(&reply[..n]));
                break;
            }
            Ok(_) => {
                crate::secjournal::persisted(last);
                total += batch.len() / djenner_abi::secev::RECORD_SIZE;
            }
            // Răspuns pierdut: lotul poate fi deja pe disc. Ne resincronizăm cu capătul
            // copiei înainte de a retrimite.
            Err(djenner_abi::error::ErrorCode::Timeout) => {
                if let Ok(b) = call(store::SEC_HEAD, &[])
                    && b.len() >= 48
                {
                    let mut h = [0u8; 32];
                    h.copy_from_slice(&b[16..48]);
                    let u = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]));
                    crate::secjournal::resync(u(0), u(8), &h);
                }
                break;
            }
            // Coadă plină: reîncercăm la următoarea trecere.
            Err(_) => break,
        }
    }
    total
}

/// La oprire: jurnalele ajung pe disc, apoi sigiliul final „oprire” (martorul extern de pe
/// serial) e scris după ce înregistrarea sigilată a fost persistată. O copie de pe disc
/// trunchiată după aceea nu mai conține înregistrarea sigilată (`scripts/djfs-sec.py`).
pub fn shutdown_flush() {
    if !available() {
        return;
    }
    flush();
    // După o inundare copia poate fi în urmă cu mii de înregistrări (o trecere = cel mult 1600):
    // se golește până la capăt, cât timp avansează (cel mult 30 s).
    let end = time::uptime_ns() + 30_000_000_000;
    loop {
        let sent = flush_security();
        let (_, seq, _) = crate::secjournal::checkpoint();
        if crate::secjournal::stats().3 >= seq || sent == 0 || time::uptime_ns() > end {
            break;
        }
    }
    let (_, seq, _) = crate::secjournal::checkpoint();
    if crate::secjournal::stats().3 >= seq {
        crate::secjournal::seal("oprire");
        // Înregistrarea „sigiliu” a sigiliului final ajunge și ea pe disc.
        flush_security();
    }
}

/// Pornește jurnalul de securitate, legat de capătul copiei de pe disc (`SEC_HEAD`); fără
/// disc, lanțul începe de la zero și trăiește doar în memorie (și în sigiliile de pe serial).
pub fn security_init() {
    if available()
        && let Ok(b) = call(store::SEC_HEAD, &[])
        && b.len() >= 57
    {
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]));
        let mut head = [0u8; 32];
        head.copy_from_slice(&b[16..48]);
        let broken = (b[56] == 1).then(|| String::from_utf8_lossy(&b[57..]).into_owned());
        crate::secjournal::init(u64_at(0), head, u64_at(8), true, broken.as_deref());
        return;
    }
    crate::secjournal::init(0, [0; 32], 0, false, None);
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
