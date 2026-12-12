//! Agent demonstrativ în **regim standard**: acțiunile reversibile se execută,
//! cele ireversibile așteaptă confirmarea administratorului, cele interzise sunt
//! refuzate. Acțiunea ireversibilă este reală: oprirea unui sub-agent.
//! Pornire: `porneste agent_standard --mandat <ID>` (mandat standard, domenii
//! `lucru`, delegare `da`, cel puțin 3 procese).
#![no_std]
#![no_main]

use djenner_rt::abi::error::ErrorCode;
use djenner_rt::abi::ipc::{MESSAGE_MAX, label};
use djenner_rt::abi::mandate::Mode;

djenner_rt::entry!(main);

const LOG_WRITE: u32 = label::SERVICE_BASE + 1;

fn main() -> i64 {
    let Ok(info) = djenner_rt::mandate_query() else {
        djenner_rt::log("agent standard: nu lucrez sub niciun mandat; mă opresc");
        return 1;
    };
    if info.mandate.mode != Mode::Standard {
        djenner_rt::log("agent standard: mandatul nu este în regim standard; mă opresc");
        return 1;
    }
    let caps = djenner_rt::agent_caps(&info);
    djenner_rt::log("agent standard: încep sarcina (regim standard)");

    // 1. Acțiune reversibilă permisă: alocare de memorie în spațiul de lucru.
    let Ok(a) = djenner_rt::memory_map(0, 1 << 20, true) else {
        return 2;
    };
    // SAFETY: pagina tocmai a fost mapată scriptibilă pentru acest proces.
    unsafe { core::ptr::write_volatile(a as *mut u64, 42) };
    if djenner_rt::memory_unmap(a, 1 << 20).is_err() {
        return 2;
    }
    djenner_rt::log("pas 1: am alocat și eliberat 1 MiB (reversibil) — executat fără aprobare");

    // 2. Raport prin serviciul log (spațiul de lucru).
    let Ok(log) = djenner_rt::service_connect(caps.directory, "log") else {
        return 3;
    };
    let mut reply = [0u8; MESSAGE_MAX];
    let msg = "agent standard: pasul 1 încheiat";
    if djenner_rt::call(log, LOG_WRITE, msg.as_bytes(), &mut reply).is_err() {
        return 3;
    }

    // 3. Acțiune interzisă: serviciul monitor (domeniul „servicii”) nu e în mandat.
    match djenner_rt::service_connect(caps.directory, "monitor") {
        Err(ErrorCode::PermissionDenied) => {
            djenner_rt::log(
                "pas 3: monitorul este în afara mandatului — refuzat de kernel, corect",
            );
        }
        _ => return 4,
    }

    // 4. Acțiune ireversibilă permisă: oprirea unui sub-agent. În regim standard
    //    kernelul o ține în așteptare până decide administratorul.
    let Some(factory) = caps.factory else {
        djenner_rt::log("pas 4: delegarea nu e permisă; nu pot demonstra acțiunea ireversibilă");
        return 5;
    };
    for round in 1..=2 {
        let Ok(child) = djenner_rt::process_create(factory, "agent_spin", &[], None) else {
            return 6;
        };
        djenner_rt::logf!(
            "pas 4.{round}: am pornit un sub-agent; vreau să-l opresc (ireversibil) — aștept aprobarea"
        );
        match djenner_rt::process_terminate(child) {
            Ok(()) => djenner_rt::logf!("pas 4.{round}: aprobat — sub-agentul a fost oprit"),
            Err(ErrorCode::PermissionDenied) => djenner_rt::logf!(
                "pas 4.{round}: respins — nu opresc sub-agentul; administratorul decide ce face cu el"
            ),
            Err(_) => return 7,
        }
    }
    djenner_rt::log("agent standard: sarcina s-a încheiat");
    0
}
