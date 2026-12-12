//! Agent de test care lucrează sub mandat (Mod Autonom). Handle 1 = directorul
//! de servicii, handle 2 = fabrica de procese. Verifică faptul că kernelul
//! aplică mandatul: ce e în mandat se execută, ce nu e — se refuză.
//! Codul de ieșire = numărul primului pas greșit (0 = toate corecte).
#![no_std]
#![no_main]

use djenner_rt::abi::error::ErrorCode;
use djenner_rt::abi::ipc::{MESSAGE_MAX, label};
use djenner_rt::abi::mandate::{Domain, Limits, Mandate, Mode, Scope};

djenner_rt::entry!(main);

const LOG_WRITE: u32 = label::SERVICE_BASE + 1;

fn main() -> i64 {
    let Ok(djenner_rt::MandateInfo {
        mandate: m,
        usage: u,
        ..
    }) = djenner_rt::mandate_query()
    else {
        return 1;
    };
    djenner_rt::logf!(
        "agent: lucrez sub mandat — regim {:?}, {} acțiuni maxime, {} MiB, {} procese; folosit: {} acțiuni",
        m.mode,
        m.limits.max_actions,
        m.limits.max_memory_mib,
        m.limits.max_processes,
        u.actions
    );
    // 2. Serviciul log este în domeniul mandatului (spațiul de lucru).
    let Ok(log) = djenner_rt::service_connect(1, "log") else {
        return 2;
    };
    let mut reply = [0u8; MESSAGE_MAX];
    if djenner_rt::call(
        log,
        LOG_WRITE,
        "agentul raportează: sarcina a început".as_bytes(),
        &mut reply,
    )
    .is_err()
    {
        return 3;
    }
    // 4. Serviciul monitor (domeniul „servicii”) NU este în mandat.
    if djenner_rt::service_connect(1, "monitor").err() != Some(ErrorCode::PermissionDenied) {
        return 4;
    }
    // 5. Memorie în limita mandatului (4 MiB): 1 MiB merge, încă 8 MiB nu.
    let Ok(_) = djenner_rt::memory_map(0, 1 << 20, true) else {
        return 5;
    };
    if djenner_rt::memory_map(0, 8 << 20, true).err() != Some(ErrorCode::NoMemory) {
        return 6;
    }
    // 7. Un sub-agent (proces copil) — limita este 2 procese: agentul + unul.
    let Ok(_) = djenner_rt::process_create(2, "hello", &[], None) else {
        return 7;
    };
    // Copilul `hello` se termină repede; așteptăm ca locul să se elibereze.
    djenner_rt::sleep_ns(50_000_000);
    // 8. Delegarea unui sub-mandat mai mare decât al meu este refuzată.
    let too_big = Mandate {
        mode: Mode::Autonomous,
        scope: Scope::of(&[Domain::Workspace, Domain::Internet]),
        irreversible: Scope::EMPTY,
        limits: Limits {
            max_actions: 2,
            max_duration_s: 10,
            max_memory_mib: 1,
            max_processes: 1,
        },
    };
    if djenner_rt::process_create(2, "hello", &[], Some(&too_big)).err()
        != Some(ErrorCode::PermissionDenied)
    {
        return 8;
    }
    // 9. Un sub-mandat mai mic este acceptat.
    let smaller = Mandate {
        scope: Scope::of(&[Domain::Workspace]),
        ..too_big
    };
    if djenner_rt::process_create(2, "hello", &[], Some(&smaller)).is_err() {
        return 9;
    }
    // 10. Domeniile protejate nu pot fi cerute nici măcar într-un sub-mandat.
    let mut enc = smaller.encode();
    enc[6] = 0x04; // bitul 18: politici de securitate și mandate
    if Mandate::decode(&enc).is_ok() {
        return 10;
    }
    djenner_rt::log("agent: toate verificările mandatului au trecut");
    0
}
