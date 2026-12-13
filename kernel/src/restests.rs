//! Testele v0.5 ale managerului de resurse (T3, ADR-0016 §4): admisia agenților după RAM-ul
//! real, eliberarea, mai mulți agenți pe un nod, nodurile adăugate/eliminate fără kernel,
//! cererile neautorizate.

use crate::process::{self, Status};
use crate::tests::Test;
use crate::usertests::{sleep_ms, wait_reaped};
use crate::{log, mandate, resources, secjournal, services, shell, time};
use alloc::format;
use alloc::vec::Vec;
use djenner_abi::mandate::{Domain, Limits, Mandate, Mode, Scope};
use djenner_abi::secev::{EventKind, SecRecord};

fn rules(mib: u32) -> Mandate {
    Mandate {
        mode: Mode::Autonomous,
        scope: Scope::of(&[Domain::Workspace]),
        irreversible: Scope::EMPTY,
        limits: Limits {
            max_actions: 100,
            max_duration_s: 120,
            max_memory_mib: mib,
            max_processes: 1,
        },
    }
}

fn stop(m: u64) {
    let members = mandate::info(m).map(|i| i.members).unwrap_or_default();
    mandate::stop(m, "sfârșitul testului");
    for p in members {
        wait_reaped(p);
    }
}

/// Așteaptă (max. `ms`) ca tabelul nodurilor să (nu) conțină `needle`.
fn nodes_has(needle: &str, want: bool, ms: u64) -> bool {
    let end = time::uptime_ns() + ms * 1_000_000;
    loop {
        if resources::nodes().is_ok_and(|t| t.contains(needle)) == want {
            return true;
        }
        if time::uptime_ns() > end {
            return false;
        }
        sleep_ms(50);
    }
}

pub static TESTS: &[Test] = &[
    Test {
        id: "RES-01",
        name: "resurse: admisia agenților după RAM-ul real — refuz explicit peste capacitate, mai mulți agenți pe un nod, eliberare la oprire",
        run: |_| {
            let table = resources::nodes().map_err(|_| "managerul de resurse nu răspunde")?;
            crate::klog!(
                Info,
                Services,
                "RES-01: {}",
                table.lines().nth(1).unwrap_or("")
            );
            if !table.contains("GPU/NPU") && !table.contains("local") {
                return Err("nodul local lipsește");
            }
            // 1. Un mandat care cere mai mult RAM decât are mașina: pornirea e refuzată.
            let big = mandate::create_named("res-mare", "prea mare", rules(4096), None)
                .map_err(|r| r.description_ro())?;
            let from_log = log::last_seq();
            let from_sec = secjournal::checkpoint().1;
            if process::spawn("agent_spin", Vec::new(), Some(big)).is_ok() {
                stop(big);
                return Err("un agent peste capacitatea RAM a fost pornit");
            }
            match shell::admin::start(&format!("agent_spin --mandat {big}")) {
                Err(e) if e.contains("pornirea a eșuat") => {}
                _ => {
                    stop(big);
                    return Err("consola nu a raportat refuzul");
                }
            }
            stop(big);
            if !log::since(from_log).iter().any(|l| {
                l.3.contains("NU a fost pornit: RAM insuficient: mandatul cere 4096 MiB")
            }) {
                return Err("motivul refuzului (cu cifrele reale) lipsește din jurnal");
            }
            let mut sec_ok = false;
            let mut cur = from_sec;
            loop {
                let b = secjournal::read(cur, 256);
                if b.is_empty() {
                    break;
                }
                for r in b.iter().filter_map(|x| SecRecord::decode(x).ok()) {
                    cur = r.seq;
                    sec_ok |= r.kind == EventKind::QuotaHit && r.mandate == big;
                }
            }
            if !sec_ok {
                return Err("refuzul de admisie nu apare în jurnalul de securitate");
            }
            // 2. Trei agenți pe același nod, fiecare cu RAM-ul mandatului rezervat.
            let mut ms = Vec::new();
            let mut pids = Vec::new();
            for i in 0..3 {
                let m = mandate::create_named(&format!("res-{i}"), "mic", rules(8), None)
                    .map_err(|r| r.description_ro())?;
                let p = process::spawn("agent_spin", Vec::new(), Some(m))
                    .map_err(|e| e.description_ro())?;
                ms.push(m);
                pids.push(p);
            }
            let all = pids.iter().zip(&ms).all(|(p, m)| {
                nodes_has(&format!("agent {p}: mandat {m}, nod 0, 8 MiB"), true, 1000)
            });
            for m in &ms {
                stop(*m);
            }
            if !all {
                return Err("rezervările agenților nu apar pe nodul local");
            }
            // 3. Eliberarea la oprire.
            if !pids
                .iter()
                .all(|p| nodes_has(&format!("agent {p}:"), false, 1500))
            {
                return Err("rezervarea nu a fost eliberată la oprirea agentului");
            }
            if pids
                .iter()
                .any(|p| process::status(*p) == Some(Status::Running))
            {
                return Err("un agent a rămas pornit");
            }
            Ok(())
        },
    },
    Test {
        id: "RES-02",
        name: "resurse: noduri de inferență adăugate și eliminate fără kernel, neverificate; nodul local protejat; doar noduri de inferență în v0.5",
        run: |_| {
            if !shell::execute("noduri adauga gpu-test 10.0.2.103 9000 gpu 2") {
                return Err("comanda noduri adauga a fost respinsă");
            }
            if !nodes_has("gpu-test", true, 500) {
                return Err("nodul adăugat nu apare");
            }
            let t = resources::nodes().unwrap_or_default();
            let line = t
                .lines()
                .find(|l| l.contains("gpu-test"))
                .ok_or("linia nodului lipsește")?;
            if !line.contains("NEVERIFICAT") || !line.contains("GPU 0/2") {
                return Err("nodul adăugat apare de încredere sau cu alte capacități");
            }
            let id: u16 = line
                .split_whitespace()
                .next()
                .and_then(|n| n.parse().ok())
                .ok_or("id-ul nodului")?;
            if resources::add_node(
                djenner_abi::resource::role::INFERENCE,
                1,
                1,
                1,
                "x",
                "gpu-test",
            )
            .is_ok()
            {
                return Err("un nume duplicat a fost acceptat");
            }
            if resources::add_node(
                djenner_abi::resource::role::AGENT,
                1,
                1,
                1,
                "x",
                "agent-dist",
            )
            .is_ok()
            {
                return Err(
                    "un nod de agenți la distanță a fost acceptat fără identitate verificată",
                );
            }
            if resources::remove_node(0).is_ok() {
                return Err("nodul local a fost eliminat");
            }
            resources::remove_node(id).map_err(|_| "eliminarea a eșuat")?;
            if !nodes_has("gpu-test", false, 500) || resources::remove_node(id).is_ok() {
                return Err("nodul eliminat a rămas");
            }
            Ok(())
        },
    },
    Test {
        id: "RES-03",
        name: "resurse: niciun agent nu se poate conecta; tichetele de inferență sunt doar pentru gateway (nici kernelul nu le primește)",
        run: |_| {
            if services::domain_of("resurse") != Some(Domain::SecurityPolicy) {
                return Err("serviciul nu e într-un domeniu protejat");
            }
            // Un mandat cu domeniul protejat nu se poate crea: niciun agent nu ajunge la `resurse`.
            let mut r = rules(1);
            r.scope = Scope::of(&[Domain::Workspace, Domain::SecurityPolicy]);
            if mandate::create("acces la resurse", r, None).is_ok() {
                return Err("un mandat cu domeniul protejat a fost acceptat");
            }
            match services::call_bytes("resurse", djenner_abi::resource::ACQUIRE, &[0, 0, 0]) {
                Err(e) if e.contains("doar gateway-ul") => {}
                _ => return Err("un tichet de inferență a fost dat altcuiva decât gateway-ului"),
            }
            Ok(())
        },
    },
];
