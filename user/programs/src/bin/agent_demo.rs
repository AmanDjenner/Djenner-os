//! Agent demonstrativ de durată, pentru testarea manuală a pauzei, reluării și
//! opririi. Lucrează în cicluri de 3 s până când mandatul se termină: la fiecare
//! ciclu alocă și eliberează memorie (o acțiune a mandatului) și raportează.
//! Pornire: `porneste agent_demo --mandat <ID>`.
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
        djenner_rt::sleep_ns(3_000_000_000);
    }
}
