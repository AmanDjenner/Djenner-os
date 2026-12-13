//! Testele v0.5 ale registrului agenților (T3, ADR-0016 §3): identitatea stabilită de kernel,
//! sub-agenții, starea și consumul, scrierile neautorizate, repornirea serviciului.

use crate::process::{self, Status};
use crate::tests::Test;
use crate::usertests::{sleep_ms, wait, wait_reaped};
use crate::{contain, klog, log, mandate, secjournal, services, time};
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::mandate::{Domain, Limits, Mandate, Mode, Scope};
use djenner_abi::registry::{self as reg, AgentRecord, AgentState};
use djenner_abi::secev::{EventKind, SecRecord, Source};

/// Înregistrarea unui agent, copiată din răspunsul registrului.
struct Rec {
    pid: u32,
    parent: u32,
    mandate: u64,
    parent_mandate: u64,
    state: AgentState,
    domains: u32,
    mem_pages: u32,
    cpu_ticks: u64,
    program: String,
    mandate_name: String,
    namespace: String,
}

fn get(pid: u64) -> Option<Rec> {
    let b = services::call_bytes("registru", reg::GET, &(pid as u32).to_le_bytes()).ok()?;
    let mut at = 0;
    let r = AgentRecord::decode(&b, &mut at).ok()?;
    Some(Rec {
        pid: r.pid,
        parent: r.parent,
        mandate: r.mandate,
        parent_mandate: r.parent_mandate,
        state: r.state,
        domains: r.domains,
        mem_pages: r.mem_pages,
        cpu_ticks: r.cpu_ticks,
        program: r.program.into(),
        mandate_name: r.mandate_name.into(),
        namespace: r.namespace.into(),
    })
}

/// Așteaptă (max. `ms`) ca registrul să arate starea `st` pentru `pid`.
fn wait_state(pid: u64, st: AgentState, ms: u64) -> Option<Rec> {
    let end = time::uptime_ns() + ms * 1_000_000;
    loop {
        if let Some(r) = get(pid)
            && r.state == st
        {
            return Some(r);
        }
        if time::uptime_ns() > end {
            return None;
        }
        sleep_ms(50);
    }
}

fn rules(domains: &[Domain], procs: u32) -> Mandate {
    Mandate {
        mode: Mode::Autonomous,
        scope: Scope::of(domains),
        irreversible: Scope::EMPTY,
        limits: Limits {
            max_actions: 100,
            max_duration_s: 120,
            max_memory_mib: 8,
            max_processes: procs,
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

/// Pornește programul intern `name` ca un agent pornit din consolă: exact capabilitățile
/// generate de mandat (`caps_for`), nimic în plus.
fn start_agent(name: &str, m: u64) -> Result<u64, &'static str> {
    let caps = mandate::caps_for(m).into_iter().map(|(c, _)| c).collect();
    process::spawn(name, caps, Some(m)).map_err(|e| e.description_ro())
}

fn sec_after(after: u64) -> Vec<SecRecord> {
    let mut out = Vec::new();
    let mut cur = after;
    loop {
        let batch = secjournal::read(cur, 256);
        if batch.is_empty() {
            return out;
        }
        for b in &batch {
            if let Ok(r) = SecRecord::decode(b) {
                cur = r.seq;
                out.push(r);
            }
        }
    }
}

/// Copilul lui `parent` cu programul `name`.
fn child_of(parent: u64, name: &str) -> Option<u64> {
    let end = time::uptime_ns() + 2_000_000_000;
    loop {
        if let Some(c) = process::running()
            .into_iter()
            .map(|(p, _)| p)
            .find(|p| process::info(*p).is_some_and(|i| i.name == name && i.parent == Some(parent)))
        {
            return Some(c);
        }
        // Copilul poate fi deja oprit: căutăm și printre procesele încheiate.
        if let Some(c) = process::find_after(parent, name)
            && process::info(c).is_some_and(|i| i.parent == Some(parent))
        {
            return Some(c);
        }
        if time::uptime_ns() > end {
            return None;
        }
        sleep_ms(20);
    }
}

pub static TESTS: &[Test] = &[
    Test {
        id: "REG-01",
        name: "registru: identitatea stabilită de kernel, sub-agent cu mandat delegat, 9 scrieri neautorizate refuzate și raportate",
        run: |_| {
            let rpid = services::pid_of("registru").ok_or("serviciul registru nu rulează")?;
            let m = mandate::create_named(
                "reg-01",
                "testul registrului",
                rules(&[Domain::Workspace, Domain::Agents], 2),
                None,
            )
            .map_err(|r| r.description_ro())?;
            let from_sec = secjournal::checkpoint().1;
            let from_log = log::last_seq();
            let pid = start_agent("reg_test", m)?;
            let st = wait(pid, 10_000);
            if st != Some(Status::Exited(0)) {
                klog!(Error, Services, "REG-01: reg_test → {:?}", st);
                stop(m);
                return Err("reg_test a raportat o problemă (vezi codul de ieșire)");
            }
            let me = wait_state(pid, AgentState::Stopped, 2000)
                .ok_or("registrul nu a marcat agentul încheiat")?;
            let expect_ns = crate::storage::namespace_of(m);
            if me.pid as u64 != pid
                || me.mandate != m
                || me.program != "reg_test"
                || me.mandate_name != "reg-01"
                || me.parent != 0
                || me.domains != Scope::of(&[Domain::Workspace, Domain::Agents]).bits()
                || (crate::storage::available() && me.namespace != expect_ns)
            {
                stop(m);
                return Err("identitatea din registru nu corespunde celei din kernel");
            }
            let child = child_of(pid, "agent_spin").ok_or("sub-agentul lipsește")?;
            let c = wait_state(child, AgentState::Running, 2000)
                .or_else(|| get(child))
                .ok_or("sub-agentul nu apare în registru")?;
            if c.parent as u64 != pid || c.parent_mandate != m || c.mandate == m {
                stop(m);
                return Err("relația părinte/sub-agent din registru e greșită");
            }
            stop(m);
            if wait_state(child, AgentState::Stopped, 2000).is_none() {
                return Err("oprirea sub-agentului nu a ajuns în registru");
            }
            let lines = log::since(from_log)
                .iter()
                .filter(|l| {
                    l.3.contains(&alloc::format!(
                        "registru: cerere refuzată — procesul {pid},"
                    ))
                })
                .count();
            let ev = sec_after(from_sec)
                .into_iter()
                .filter(|r| {
                    r.kind == EventKind::RegistryRefused
                        && r.source == Source::Service
                        && u64::from(r.pid) == pid
                        && r.args[3] == rpid
                })
                .count();
            klog!(
                Info,
                Services,
                "REG-01: agent {pid} (mandat {m}), sub-agent {child} (mandat {}); {lines} refuzuri în jurnal, {ev} în jurnalul de securitate",
                c.mandate
            );
            if lines < 9 || ev < 9 {
                return Err("refuzurile registrului nu apar în jurnale (cu autorul pus de kernel)");
            }
            Ok(())
        },
    },
    Test {
        id: "REG-02",
        name: "registru: starea (pauză, carantină, oprire) și consumul măsurat de kernel ajung în registru",
        run: |_| {
            let m = mandate::create_named("reg-02", "consum", rules(&[Domain::Workspace], 1), None)
                .map_err(|r| r.description_ro())?;
            let pid = process::spawn("agent_spin", Vec::new(), Some(m))
                .map_err(|e| e.description_ro())?;
            sleep_ms(1500);
            let r = get(pid).ok_or("agentul nu apare în registru")?;
            if r.cpu_ticks == 0 || r.mem_pages == 0 && process::anon_pages(pid) > 0 {
                stop(m);
                return Err("consumul măsurat de kernel nu a ajuns în registru");
            }
            let _ = mandate::pause(m);
            let ok_pause = wait_state(pid, AgentState::Paused, 1500).is_some();
            let _ = mandate::resume(m);
            let ok_resume = wait_state(pid, AgentState::Running, 1500).is_some();
            let _ = contain::quarantine(0, pid, 0);
            let ok_q = wait_state(pid, AgentState::Quarantined, 1500).is_some();
            let _ = contain::release(0, pid);
            let ok_rel = wait_state(pid, AgentState::Running, 1500).is_some();
            stop(m);
            let ok_stop = wait_state(pid, AgentState::Stopped, 1500).is_some();
            if !(ok_pause && ok_resume && ok_q && ok_rel && ok_stop) {
                klog!(
                    Error,
                    Services,
                    "REG-02: pauză {ok_pause}, reluare {ok_resume}, carantină {ok_q}, eliberare {ok_rel}, oprire {ok_stop}"
                );
                return Err("o schimbare de stare nu a ajuns în registru");
            }
            Ok(())
        },
    },
    Test {
        id: "REG-03",
        name: "registru: un agent fără domeniul „agenți” nu se conectează; registrul căzut e repornit de kernel și reprimește agenții",
        run: |_| {
            let m = mandate::create_named(
                "reg-03",
                "fără agenți",
                rules(&[Domain::Workspace], 1),
                None,
            )
            .map_err(|r| r.description_ro())?;
            let pid = start_agent("reg_test", m)?;
            let st = wait(pid, 5000);
            wait_reaped(pid);
            stop(m);
            if st != Some(Status::Exited(100)) {
                return Err("un agent fără domeniul „agenți” a ajuns la registru");
            }
            // Un agent care rulează, apoi registrul oprit forțat.
            let m = mandate::create_named(
                "reg-03b",
                "supraviețuire",
                rules(&[Domain::Workspace], 1),
                None,
            )
            .map_err(|r| r.description_ro())?;
            let agent = process::spawn("agent_spin", Vec::new(), Some(m))
                .map_err(|e| e.description_ro())?;
            wait_state(agent, AgentState::Running, 1500).ok_or("agentul nu apare în registru")?;
            let old = services::pid_of("registru").ok_or("registru lipsește")?;
            let from = secjournal::checkpoint().1;
            process::terminate(old, Status::Killed(String::from("testul REG-03")));
            wait_reaped(old);
            let end = time::uptime_ns() + 3_000_000_000;
            while services::pid_of("registru") == Some(old) && time::uptime_ns() < end {
                sleep_ms(50);
            }
            let new = services::pid_of("registru").filter(|p| *p != old);
            let Some(new) = new else {
                stop(m);
                return Err("registrul nu a fost repornit");
            };
            let back = wait_state(agent, AgentState::Running, 2000).is_some();
            stop(m);
            if !back {
                return Err("agentul activ nu a fost retrimis registrului repornit");
            }
            let ev = sec_after(from);
            if !ev
                .iter()
                .any(|r| r.kind == EventKind::ServiceDown && u64::from(r.pid) == old)
                || !ev
                    .iter()
                    .any(|r| r.kind == EventKind::ServiceRestarted && u64::from(r.pid) == new)
            {
                return Err("căderea și repornirea registrului nu apar în jurnalul de securitate");
            }
            klog!(
                Info,
                Services,
                "REG-03: registrul {old} oprit forțat, repornit ca {new}; agentul {agent} retrimis"
            );
            Ok(())
        },
    },
];
