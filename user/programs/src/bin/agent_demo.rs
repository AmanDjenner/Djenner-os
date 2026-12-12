//! Agent demonstrativ de durată, pentru testarea manuală a pauzei, reluării și
//! opririi. Lucrează în cicluri de 3 s până când mandatul se termină: la fiecare
//! ciclu alocă și eliberează memorie (o acțiune a mandatului) și raportează.
//! Pornire: `porneste agent_demo --mandat <ID>`.
//!
//! Răspunde la `spune <PID> <mesaj>` din consolă. **Nu are model AI:** recunoaște
//! câteva întrebări fixe, iar fiecare răspuns începe cu „[programat]”.
#![no_std]
#![no_main]

use core::fmt::Write;
use djenner_rt::abi::error::ErrorCode;
use djenner_rt::abi::ipc::{MESSAGE_MAX, label};

djenner_rt::entry!(main);

const LOG_WRITE: u32 = label::SERVICE_BASE + 1;
const CHUNK: u64 = 256 << 10;

fn main() -> i64 {
    let Ok(info) = djenner_rt::mandate_query() else {
        djenner_rt::log("agent demo: pornesc doar sub un mandat");
        return 1;
    };
    let caps = djenner_rt::agent_caps(&info);
    djenner_rt::logf!(
        "agent demo: pornesc — lucrez în cicluri de 3 s (mandat: {} acțiuni, {} s)",
        info.mandate.limits.max_actions,
        info.mandate.limits.max_duration_s
    );
    if let Some(f) = caps.factory {
        match djenner_rt::process_create(f, "agent_ajutor", &[], None) {
            Ok(_) => djenner_rt::log("agent demo: am pornit un sub-agent (agent_ajutor)"),
            Err(e) => djenner_rt::logf!("agent demo: fără sub-agent — {}", e.description_ro()),
        }
    }
    let sub_agent = caps.factory.is_some();
    let mut chat = Some(caps.chat);
    let log = djenner_rt::service_connect(caps.directory, "log").ok();
    let mut reply = [0u8; MESSAGE_MAX];
    let mut cycle: u64 = 0;
    loop {
        cycle += 1;
        match djenner_rt::memory_map(0, CHUNK, true) {
            Ok(a) => {
                // SAFETY: memoria tocmai a fost mapată scriptibilă pentru acest proces.
                unsafe { core::ptr::write_volatile(a as *mut u64, cycle) };
                let _ = djenner_rt::memory_unmap(a, CHUNK);
            }
            Err(ErrorCode::PermissionDenied) => {
                let mut r = djenner_rt::Text::<256>::new();
                let _ = write!(
                    r,
                    "RAPORT DE BLOCAJ (agent demo): la ciclul {cycle} kernelul a refuzat o acțiune \
                     a mandatului (buget de acțiuni epuizat sau mandat oprit). Ce ar rezolva: un \
                     mandat nou de la administrator."
                );
                if let Some(l) = log {
                    let _ = djenner_rt::call(l, LOG_WRITE, r.as_str().as_bytes(), &mut reply);
                } else {
                    djenner_rt::log(r.as_str());
                }
                return 0;
            }
            Err(ErrorCode::NoMemory) => {
                djenner_rt::logf!("ciclul {cycle}: memorie insuficientă în mandat; continui fără");
            }
            Err(_) => return 2,
        }
        if let Ok(q) = djenner_rt::mandate_query() {
            djenner_rt::logf!(
                "ciclul {cycle}: lucrez — acțiuni {}/{}, timp {}/{} s",
                q.usage.actions,
                q.mandate.limits.max_actions,
                q.usage.elapsed_s,
                q.mandate.limits.max_duration_s
            );
        }
        if cycle.is_multiple_of(5)
            && let Some(l) = log
        {
            let mut r = djenner_rt::Text::<64>::new();
            let _ = write!(r, "agent demo: raport periodic, ciclul {cycle}");
            let _ = djenner_rt::call(l, LOG_WRITE, r.as_str().as_bytes(), &mut reply);
        }
        // 3 s de pauză, verificând la 100 ms dacă administratorul a scris ceva.
        for _ in 0..30 {
            if let Some(h) = chat {
                match djenner_rt::chat_poll(h) {
                    Ok(Some(m)) => {
                        let mut r = djenner_rt::Text::<512>::new();
                        answer(&mut r, m.text(), cycle, sub_agent);
                        let _ = m.answer(r.as_str());
                    }
                    Ok(None) => {}
                    Err(_) => chat = None, // fără canal de conversație
                }
            }
            djenner_rt::sleep_ns(100_000_000);
        }
    }
}

/// Răspunsul programat la un mesaj al administratorului.
fn answer(r: &mut djenner_rt::Text<512>, msg: &str, cycle: u64, sub_agent: bool) {
    let mut low = djenner_rt::Text::<256>::new();
    for c in msg.chars() {
        let c = match c {
            'ă' | 'â' | 'Ă' | 'Â' => 'a',
            'î' | 'Î' => 'i',
            'ș' | 'ş' | 'Ș' | 'Ş' => 's',
            'ț' | 'ţ' | 'Ț' | 'Ţ' => 't',
            c => c.to_ascii_lowercase(),
        };
        let _ = low.write_char(c);
    }
    let q = low.as_str();
    let _ = r.write_str("[programat] ");
    let has = |w: &[&str]| w.iter().any(|x| q.contains(x));
    if has(&["ajutor", "help"]) {
        let _ = r.write_str(
            "Înțeleg doar câteva întrebări fixe: „ce faci”, „stare”, „sub-agent”, \
             „cine ești”, „salut”.",
        );
    } else if has(&["cine es", "esti ai", "ai esti"]) {
        let _ = r.write_str(
            "Sunt agent_demo, un program demonstrativ fără model AI. Răspund doar la câteva \
             întrebări fixe; un agent cu model real vine în v0.3.",
        );
    } else if has(&["ce faci", "lucrezi"]) {
        let _ = write!(
            r,
            "Sunt la ciclul {cycle}: la fiecare 3 s aloc și eliberez 256 KiB de memorie, \
             în limita mandatului."
        );
    } else if has(&["stare", "mandat", "cat", "limit"]) {
        match djenner_rt::mandate_query() {
            Ok(q) => {
                let _ = write!(
                    r,
                    "Mandat: {}/{} acțiuni, {}/{} s, {} MiB din {}, {} procese din {}.",
                    q.usage.actions,
                    q.mandate.limits.max_actions,
                    q.usage.elapsed_s,
                    q.mandate.limits.max_duration_s,
                    q.usage.memory_mib,
                    q.mandate.limits.max_memory_mib,
                    q.usage.processes,
                    q.mandate.limits.max_processes
                );
            }
            Err(e) => {
                let _ = write!(r, "Nu pot citi mandatul: {}.", e.description_ro());
            }
        }
    } else if has(&["sub"]) {
        let _ = r.write_str(if sub_agent {
            "Am pornit un sub-agent (agent_ajutor), cu drepturi cel mult egale cu ale mele."
        } else {
            "Nu am sub-agent: mandatul meu nu permite delegarea."
        });
    } else if has(&["salut", "buna", "hello", "noroc"]) {
        let _ = r.write_str("Bună! Sunt agent_demo. Scrieți „ajutor” ca să vedeți ce înțeleg.");
    } else {
        let _ = r.write_str(
            "Nu înțeleg mesajul: nu am model AI. Întrebări cunoscute: ce faci, stare, \
             sub-agent, cine ești, ajutor.",
        );
    }
}
