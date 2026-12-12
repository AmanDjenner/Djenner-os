//! Agent demonstrativ în **regim autonom**: execută acțiunile permise fără să
//! ceară aprobări, caută alternative când întâlnește o restricție și raportează
//! blocajul în română când nu găsește niciuna.
//! Pornire: `porneste agent_autonom --mandat <ID>` (mandat autonom, domenii
//! `lucru`, ireversibil permis în `agenti`, delegare `da`, memorie 4 MiB).
#![no_std]
#![no_main]

use core::fmt::Write;
use djenner_rt::abi::error::ErrorCode;
use djenner_rt::abi::ipc::{MESSAGE_MAX, label};
use djenner_rt::abi::mandate::Mode;

djenner_rt::entry!(main);

const LOG_WRITE: u32 = label::SERVICE_BASE + 1;

fn main() -> i64 {
    let Ok(info) = djenner_rt::mandate_query() else {
        return 1;
    };
    if info.mandate.mode != Mode::Autonomous {
        djenner_rt::log("agent autonom: mandatul nu este în regim autonom; mă opresc");
        return 1;
    }
    let caps = djenner_rt::agent_caps(&info);
    djenner_rt::log("agent autonom: încep sarcina fără aprobări intermediare");

    // 1. Acțiune ireversibilă pre-autorizată: pornesc și opresc un sub-agent.
    if let Some(f) = caps.factory {
        let Ok(child) = djenner_rt::process_create(f, "agent_spin", &[], None) else {
            return 2;
        };
        if djenner_rt::process_terminate(child).is_err() {
            return 2;
        }
        djenner_rt::log(
            "pas 1: am oprit un sub-agent (ireversibil, pre-autorizat) — fără să aștept pe nimeni",
        );
    }

    // 2. Restricție cu alternativă: vreau 8 MiB; dacă mandatul nu permite, încerc mai puțin.
    let mut size: u64 = 8 << 20;
    let addr = loop {
        match djenner_rt::memory_map(0, size, true) {
            Ok(a) => break a,
            Err(ErrorCode::NoMemory) if size > 256 << 10 => {
                djenner_rt::logf!(
                    "pas 2: restricție — {} KiB depășesc limita mandatului; încerc o alternativă mai mică",
                    size >> 10
                );
                size /= 2;
            }
            Err(_) => return 3,
        }
    };
    djenner_rt::logf!("pas 2: alternativă găsită — lucrez cu {} KiB", size >> 10);
    let _ = djenner_rt::memory_unmap(addr, size);

    // 3. Restricție fără alternativă: am nevoie de starea sistemului.
    let Ok(log) = djenner_rt::service_connect(caps.directory, "log") else {
        return 4;
    };
    let mut reply = [0u8; MESSAGE_MAX];
    match djenner_rt::service_connect(caps.directory, "monitor") {
        Ok(_) => djenner_rt::log("pas 3: monitorul este în mandat; citesc starea direct"),
        Err(ErrorCode::PermissionDenied) => {
            // Alternativa: capabilitatea de statistici — există doar cu domeniul „servicii”.
            let alt = caps.sysinfo.and_then(|h| djenner_rt::system_info(h).ok());
            if alt.is_none() {
                let mut r = djenner_rt::Text::<480>::new();
                let _ = write!(
                    r,
                    "RAPORT DE BLOCAJ (agent autonom). Am încercat: să citesc starea sistemului de la \
                     serviciul monitor. M-a oprit: domeniul „servicii” nu face parte din mandat. \
                     Alternative încercate: capabilitatea de statistici (lipsește). Ce ar rezolva: \
                     extinderea mandatului cu domeniul „servicii” (doar citire). Risc: agentul ar \
                     vedea starea serviciilor, fără să le poată modifica."
                );
                if djenner_rt::call(log, LOG_WRITE, r.as_str().as_bytes(), &mut reply).is_err() {
                    return 5;
                }
                djenner_rt::log(
                    "pas 3: nu am găsit alternativă — am raportat blocajul și mă opresc",
                );
            }
        }
        Err(_) => return 6,
    }
    0
}
