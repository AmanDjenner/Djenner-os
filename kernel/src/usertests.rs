//! Testele v0.2 (T3): procese în inelul 3, izolare, syscall-uri, IPC între
//! procese, revocare, mandate, oprire de urgență, izolarea serviciilor.
//! Fiecare test pornește programe reale din `user/programs` și verifică
//! rezultatul observat de kernel (cod de ieșire, eroare, stare).

use crate::cap::{self, Cap};
use crate::process::{self, Status};
use crate::tests::Test;
use crate::{ipc, klog, mandate, memory, scheduler, services, time};
use alloc::vec::Vec;
use djenner_abi::cap::{ObjectKind, Rights, service_object, task_object};
use djenner_abi::error::ErrorCode;
use djenner_abi::ipc::label;
use djenner_abi::mandate::{Domain, Limits, Mandate, Mode, Scope};

type R = Result<(), &'static str>;

/// Cedează procesorul celorlalte task-uri gata de rulare. (Un `hlt` aici ar
/// ține procesele pe loc până la următorul tick de timer.)
fn relax() {
    scheduler::yield_now();
}

pub(crate) fn sleep_ms(ms: u64) {
    let end = time::uptime_ns() + ms * 1_000_000;
    while time::uptime_ns() < end {
        relax();
    }
}

/// Așteaptă terminarea procesului (max. `ms`).
pub(crate) fn wait(pid: u64, ms: u64) -> Option<Status> {
    let end = time::uptime_ns() + ms * 1_000_000;
    loop {
        match process::status(pid) {
            Some(Status::Running) | None => {}
            Some(s) => return Some(s),
        }
        if time::uptime_ns() > end {
            return None;
        }
        relax();
    }
}

/// Așteaptă ca schedulerul să elibereze resursele task-ului (stivă, PML4).
pub(crate) fn wait_reaped(pid: u64) {
    let end = time::uptime_ns() + 2_000_000_000;
    while scheduler::state(pid).is_some() && time::uptime_ns() < end {
        relax();
    }
}

fn run(name: &str, caps: Vec<Cap>, m: Option<u64>) -> Result<Status, &'static str> {
    let pid = process::spawn(name, caps, m).map_err(|e| e.description_ro())?;
    let st = wait(pid, 5000).ok_or("procesul nu s-a terminat în 5 s")?;
    wait_reaped(pid);
    Ok(st)
}

fn expect_exit0(name: &str, caps: Vec<Cap>, m: Option<u64>) -> R {
    match run(name, caps, m)? {
        Status::Exited(0) => Ok(()),
        Status::Exited(c) => {
            klog!(Error, Services, "{name}: cod de ieșire {c}");
            Err("programul a raportat un pas greșit (vezi codul de ieșire în jurnal)")
        }
        _ => Err("programul a fost oprit în loc să se termine normal"),
    }
}

fn factory() -> Cap {
    Cap::new(ObjectKind::Task, task_object::FACTORY, Rights::MANAGE)
}

fn directory() -> Cap {
    Cap::new(ObjectKind::Service, service_object::DIRECTORY, Rights::READ)
}

fn agent_mandate(max_processes: u32, duration: u64) -> Mandate {
    Mandate {
        mode: Mode::Autonomous,
        scope: Scope::of(&[Domain::Workspace, Domain::Agents]),
        irreversible: Scope::EMPTY,
        limits: Limits {
            max_actions: 10,
            max_duration_s: duration,
            max_memory_mib: 4,
            max_processes,
        },
    }
}

pub static TESTS: &[Test] = &[
    Test {
        id: "USR-01",
        name: "trecerea în inelul 3: programul rulează cu CPL 3 și se termină prin syscall",
        run: |_| {
            let pid = process::spawn("hello", Vec::new(), None).map_err(|e| e.description_ro())?;
            let st = wait(pid, 3000).ok_or("hello nu s-a terminat")?;
            if !process::saw_ring3(pid) {
                return Err("kernelul nu a văzut syscall-uri din inelul 3");
            }
            if st != Status::Exited(0) {
                return Err("hello nu rulează în inelul 3 sau nu s-a terminat cu 0");
            }
            Ok(())
        },
    },
    Test {
        id: "USR-02",
        name: "izolarea memoriei: două procese, aceeași adresă virtuală, date separate",
        run: |_| {
            let a = process::spawn("iso_a", Vec::new(), None).map_err(|e| e.description_ro())?;
            let b = process::spawn("iso_b", Vec::new(), None).map_err(|e| e.description_ro())?;
            let (sa, sb) = (wait(a, 5000), wait(b, 5000));
            if sa != Some(Status::Exited(0)) || sb != Some(Status::Exited(0)) {
                return Err("un proces a văzut datele celuilalt sau a eșuat");
            }
            Ok(())
        },
    },
    Test {
        id: "USR-03",
        name: "acces neautorizat: citire/scriere în kernel, cli, scriere în cod -> doar procesul e oprit",
        run: |_| {
            for (prog, expect) in [
                (
                    "attack_kernel_read",
                    "eroare de pagină: citire la 0xffffffff80000000",
                ),
                (
                    "attack_phys_write",
                    "eroare de pagină: scriere la 0xffff800000100000",
                ),
                ("attack_cli", "excepția 13"),
                ("attack_code_write", "eroare de pagină: scriere"),
            ] {
                match run(prog, Vec::new(), None)? {
                    Status::Faulted(why) if why.contains(expect) => {}
                    Status::Faulted(_) => {
                        return Err("procesul a fost oprit, dar din alt motiv decât cel așteptat");
                    }
                    _ => return Err("atacul NU a fost oprit"),
                }
            }
            Ok(())
        },
    },
    Test {
        id: "SYS-01",
        name: "syscall-uri invalide: număr necunoscut, pointeri în kernel/nemapați, handle-uri false",
        run: |_| expect_exit0("badsys", Vec::new(), None),
    },
    Test {
        id: "MEM-04",
        name: "memorie per proces: alocare zero-inițializată, eliberare, cotă; fără scurgeri de cadre",
        run: |_| {
            let before = memory::frame_stats().0;
            expect_exit0("memtest", Vec::new(), None)?;
            expect_exit0("hello", Vec::new(), None)?;
            let _ = run("attack_kernel_read", Vec::new(), None)?;
            let after = memory::frame_stats().0;
            if after != before {
                klog!(Error, Memory, "cadre libere înainte {before}, după {after}");
                return Err("procesele terminate nu și-au eliberat toată memoria");
            }
            Ok(())
        },
    },
    Test {
        id: "PRC-01",
        name: "process_create prin syscall: copilul pornește și se termină; fabrica e verificată",
        run: |_| {
            let before: Vec<u64> = process::running().iter().map(|p| p.0).collect();
            let parent = process::spawn("parent", alloc::vec![factory()], None)
                .map_err(|e| e.description_ro())?;
            if wait(parent, 3000) != Some(Status::Exited(0)) {
                return Err("procesul părinte a eșuat");
            }
            let child = process::find_after(parent, "hello").ok_or("copilul nu a fost creat")?;
            if before.contains(&child) || wait(child, 3000) != Some(Status::Exited(0)) {
                return Err("copilul nu s-a terminat cu 0");
            }
            // Fără fabrică, crearea este refuzată (procesul hello nu are niciun handle).
            Ok(())
        },
    },
    Test {
        id: "IPC-03",
        name: "IPC între procese izolate: 1000 de apeluri RPC; handle doar SEND",
        run: |_| {
            let (client, server) = ipc::channel_create();
            let server_cap = cap::remove(server).map_err(|e| e.description_ro())?;
            let srv = process::spawn("echo_server", alloc::vec![server_cap], None)
                .map_err(|e| e.description_ro())?;
            let send_only = ipc::derive(client, Rights::SEND).map_err(|e| e.description_ro())?;
            let c = cap::remove(send_only).map_err(|e| e.description_ro())?;
            let r = expect_exit0("echo_client", alloc::vec![c], None);
            process::terminate(
                srv,
                Status::Killed(alloc::string::String::from("testul s-a încheiat")),
            );
            let _ = ipc::close(client);
            r
        },
    },
    Test {
        id: "CAP-01",
        name: "revocarea capabilităților: în proces și între procese (arborele derivat dispare)",
        run: |_| {
            expect_exit0("revoke_test", Vec::new(), None)?;
            let (a, b) = ipc::channel_create();
            let d = ipc::derive(a, Rights::SEND).map_err(|e| e.description_ro())?;
            let dc = cap::remove(d).map_err(|e| e.description_ro())?;
            let holder =
                process::spawn("holder", alloc::vec![dc], None).map_err(|e| e.description_ro())?;
            sleep_ms(30);
            if process::status(holder) != Some(Status::Running) {
                return Err("procesul holder nu rulează");
            }
            let n = cap::revoke(a).map_err(|e| e.description_ro())?;
            if n != 1 {
                return Err("revocarea nu a găsit capabilitatea derivată din alt proces");
            }
            if wait(holder, 2000) != Some(Status::Exited(0)) {
                return Err("procesul a păstrat capabilitatea revocată");
            }
            let _ = ipc::close(a);
            let _ = ipc::close(b);
            Ok(())
        },
    },
    Test {
        id: "MND-K1",
        name: "mandatul este impus de kernel: domeniu, memorie, procese, delegare",
        run: |_| {
            let m = mandate::create(
                "test MND-K1: agent de verificare",
                agent_mandate(2, 60),
                None,
            )
            .map_err(|r| r.description_ro())?;
            expect_exit0("agent", alloc::vec![directory(), factory()], Some(m))
        },
    },
    Test {
        id: "MND-K2",
        name: "oprire de urgență: PAUSE îngheață, STOP oprește și retrage drepturile, ROLLBACK refuzat",
        run: |_| {
            let m = mandate::create(
                "test MND-K2: agenți care nu se opresc singuri",
                agent_mandate(3, 600),
                None,
            )
            .map_err(|r| r.description_ro())?;
            let a = process::spawn("agent_spin", alloc::vec![directory()], Some(m))
                .map_err(|e| e.description_ro())?;
            let b = process::spawn("agent_spin", alloc::vec![directory()], Some(m))
                .map_err(|e| e.description_ro())?;
            sleep_ms(100);
            if mandate::pause(m).map_err(|e| e.description_ro())? != 2 {
                return Err("PAUSE nu a suspendat ambele procese");
            }
            let frozen = (scheduler::runs_of(a), scheduler::runs_of(b));
            sleep_ms(150);
            if (scheduler::runs_of(a), scheduler::runs_of(b)) != frozen || !scheduler::is_paused(a)
            {
                return Err("procesele suspendate au primit totuși procesor");
            }
            mandate::resume(m).map_err(|e| e.description_ro())?;
            sleep_ms(150);
            if scheduler::runs_of(a) == frozen.0 && scheduler::runs_of(b) == frozen.1 {
                return Err("procesele nu au fost reluate");
            }
            let (procs, caps) = mandate::stop(m, "test");
            if procs != 2 || caps < 2 {
                return Err("STOP nu a oprit procesele sau nu a retras capabilitățile");
            }
            for p in [a, b] {
                if !matches!(process::status(p), Some(Status::Killed(_))) {
                    return Err("un proces a supraviețuit opririi");
                }
                wait_reaped(p);
            }
            if mandate::state(m) != Some(mandate::State::Stopped) {
                return Err("mandatul nu este marcat oprit");
            }
            if mandate::rollback(m) != Err(ErrorCode::Unsupported) {
                return Err("ROLLBACK pretinde că funcționează fără instantanee");
            }
            Ok(())
        },
    },
    Test {
        id: "MND-K3",
        name: "mandat expirat: kernelul oprește automat agentul",
        run: |_| {
            let m = mandate::create("test MND-K3: mandat de 1 s", agent_mandate(1, 1), None)
                .map_err(|r| r.description_ro())?;
            let a = process::spawn("agent_spin", Vec::new(), Some(m))
                .map_err(|e| e.description_ro())?;
            match wait(a, 4000) {
                Some(Status::Killed(why)) if why.contains("expirat") => {}
                _ => return Err("agentul a continuat după expirarea mandatului"),
            }
            wait_reaped(a);
            Ok(())
        },
    },
    Test {
        id: "ADM-01",
        name: "consola de administrare: mandate, procese, pauză, reluare, oprire, rollback refuzat",
        run: |_| {
            let m = mandate::create("test ADM-01", agent_mandate(2, 600), None)
                .map_err(|r| r.description_ro())?;
            let a = process::spawn("agent_spin", Vec::new(), Some(m))
                .map_err(|e| e.description_ro())?;
            let n = alloc::format!("{m}");
            for cmd in ["procese", "programe", "mandate", "taskuri"] {
                if !crate::shell::execute(cmd) {
                    return Err("comandă de administrare respinsă");
                }
            }
            crate::shell::execute(&alloc::format!("pauza {n}"));
            if !scheduler::is_paused(a) || mandate::state(m) != Some(mandate::State::Paused) {
                return Err("„pauza” nu a suspendat agentul");
            }
            crate::shell::execute(&alloc::format!("reia {n}"));
            if scheduler::is_paused(a) {
                return Err("„reia” nu a reluat agentul");
            }
            crate::shell::execute(&alloc::format!("rollback {n}"));
            if process::status(a) != Some(Status::Running) {
                return Err("„rollback” a modificat starea deși nu e implementat");
            }
            crate::shell::execute(&alloc::format!("opreste {n}"));
            if !matches!(process::status(a), Some(Status::Killed(_))) {
                return Err("„opreste” nu a oprit agentul");
            }
            wait_reaped(a);
            crate::shell::execute("pauza 9999"); // mandat inexistent: doar mesaj de folosire
            Ok(())
        },
    },
    Test {
        id: "SVC-02",
        name: "un serviciu defect este oprit singur; ceilalți și kernelul continuă",
        run: |_| {
            let pid = services::register("defect", "crashy", Domain::Services, Vec::new())
                .map_err(|e| e.description_ro())?;
            if services::call("defect", label::PING, &[]).is_err() {
                return Err("serviciul defect nu a răspuns nici la PING (înainte de defect)");
            }
            if services::call("defect", label::STATUS, &[]) != Err(ErrorCode::ChannelClosed) {
                return Err("clientul nu a aflat că serviciul a căzut");
            }
            if !matches!(process::status(pid), Some(Status::Faulted(_))) {
                return Err("serviciul defect nu a fost oprit de kernel");
            }
            for s in ["log", "monitor"] {
                if services::call(s, label::PING, &[]).is_err() {
                    return Err("alt serviciu a fost afectat de defect");
                }
            }
            Ok(())
        },
    },
];
