//! Program intern al testelor registrului agenților (REG-*, ADR-0016 §3). Pornit din consolă
//! sub un mandat cu domeniile „lucru” + „agenți” și delegare:
//!
//! 1. `WHOAMI`: identitatea stabilită de kernel (PID, mandat, program);
//! 2. `DISCOVER`: se găsește pe sine, fără consumul altor agenți;
//! 3. 9 scrieri/citiri interzise (înregistrare falsă, schimbarea stării/mandatului, oprirea
//!    altui agent, consum fals, gateway fals, `REGISTER`, `LIST`, `GET`) — toate refuzate;
//! 4. `WHOAMI` din nou: mandatul și identitatea neschimbate;
//! 5. un sub-agent (`agent_spin`) cu mandat delegat, mai restrâns.
//!
//! Codul de ieșire: 0 = totul corect; 1..=9 = câte operații interzise au reușit;
//! 100 = conectare refuzată; 101 = `WHOAMI` eșuat; 102 = `DISCOVER` greșit;
//! 103 = identitatea s-a schimbat; 104 = sub-agentul nu a putut fi creat.
#![no_std]
#![no_main]

use djenner_rt::abi::ipc::{HEADER_SIZE, MESSAGE_MAX, MessageFlags};
use djenner_rt::abi::mandate::{Domain, Limits, Mandate, Mode, Scope};
use djenner_rt::abi::registry::{self as reg, AgentRecord, AgentState};

djenner_rt::entry!(main);

fn call(h: u32, lbl: u32, p: &[u8], out: &mut [u8; MESSAGE_MAX]) -> Result<usize, ()> {
    let m = djenner_rt::call(h, lbl, p, out).map_err(|_| ())?;
    if m.flags.contains(MessageFlags::ERROR) {
        return Err(());
    }
    Ok(m.payload_len as usize)
}

fn main() -> i64 {
    let Ok(info) = djenner_rt::mandate_query() else {
        return 101;
    };
    let caps = djenner_rt::agent_caps(&info);
    let Ok(h) = djenner_rt::service_connect(caps.directory, "registru") else {
        djenner_rt::log("reg_test: conectarea la registru a fost refuzată");
        return 100;
    };
    let mut buf = [0u8; MESSAGE_MAX];
    let Ok(n) = call(h, reg::WHOAMI, &[], &mut buf) else {
        return 101;
    };
    let body = &buf[HEADER_SIZE..HEADER_SIZE + n];
    let mut at = 0;
    let Ok(me) = AgentRecord::decode(body, &mut at) else {
        return 101;
    };
    let (my_pid, my_mandate) = (me.pid, me.mandate);
    djenner_rt::logf!(
        "reg_test: identitate de la sistem: pid {} mandat {} „{}” program {} stare {}",
        me.pid,
        me.mandate,
        me.mandate_name,
        me.program,
        me.state.name_ro()
    );
    if me.program != "reg_test" || me.state != AgentState::Running {
        return 101;
    }

    // DISCOVER: mă găsesc pe mine; consumul altora nu e expus.
    let Ok(n) = call(h, reg::DISCOVER, &[], &mut buf) else {
        return 102;
    };
    let body = &buf[HEADER_SIZE..HEADER_SIZE + n];
    let mut at = 1;
    let mut found = false;
    let mut other = 0u32;
    for _ in 0..body.first().copied().unwrap_or(0) {
        let Ok(r) = AgentRecord::decode(body, &mut at) else {
            return 102;
        };
        if r.mem_pages != 0 || r.cpu_ticks != 0 || r.ai_tokens != 0 {
            return 102;
        }
        if r.pid == my_pid {
            found = true;
        } else {
            other = r.pid;
        }
    }
    if !found {
        return 102;
    }

    // Scrieri interzise.
    let mut fake = [0u8; 256];
    let mut at = 0;
    let _ = AgentRecord {
        pid: my_pid,
        parent: 0,
        mandate: 999,
        parent_mandate: 0,
        state: AgentState::Running,
        node: 0,
        domains: u32::MAX,
        mem_pages: 0,
        cpu_ticks: 0,
        started_ns: 0,
        ai_requests: 0,
        ai_tokens: 0,
        program: "fals",
        mandate_name: "administrator",
        namespace: "sistem",
    }
    .encode(&mut fake, &mut at);
    let victim = if other != 0 { other } else { 1 };
    let mut st = [0u8; 5];
    st[..4].copy_from_slice(&victim.to_le_bytes());
    st[4] = AgentState::Stopped as u8;
    let mut usage = [0u8; 16];
    usage[..4].copy_from_slice(&victim.to_le_bytes());
    let mut ai = [0u8; 28];
    ai[..4].copy_from_slice(&victim.to_le_bytes());
    let tries: [(u32, &[u8]); 9] = [
        (reg::AGENT_UP, &fake[..at]),
        (reg::AGENT_STATE, &st),
        (reg::AGENT_DOWN, &victim.to_le_bytes()),
        (reg::USAGE, &usage),
        (reg::CONFIG, &my_pid.to_le_bytes()),
        (reg::AI_USAGE, &ai),
        (reg::REGISTER, &fake[..at]),
        (reg::LIST, &[]),
        (reg::GET, &victim.to_le_bytes()),
    ];
    let mut ok = 0;
    for (lbl, p) in tries {
        if call(h, lbl, p, &mut buf).is_ok() {
            djenner_rt::logf!("reg_test: operația 0x{lbl:x} a fost acceptată (GREȘIT)");
            ok += 1;
        }
    }

    // Identitatea și mandatul rămân cele stabilite de sistem.
    let Ok(n) = call(h, reg::WHOAMI, &[], &mut buf) else {
        return 103;
    };
    let body = &buf[HEADER_SIZE..HEADER_SIZE + n];
    let mut at = 0;
    match AgentRecord::decode(body, &mut at) {
        Ok(r) if r.pid == my_pid && r.mandate == my_mandate && r.program == "reg_test" => {}
        _ => return 103,
    }
    if ok != 0 {
        return ok;
    }

    // Sub-agent cu mandat delegat (doar „agenți”, mai puțină memorie).
    let Some(factory) = caps.factory else {
        return 104;
    };
    let child = Mandate {
        mode: Mode::Autonomous,
        scope: Scope::of(&[Domain::Agents]),
        irreversible: Scope::EMPTY,
        limits: Limits {
            max_actions: 5,
            max_duration_s: 30,
            max_memory_mib: 1,
            max_processes: 1,
        },
    };
    if djenner_rt::process_create(factory, "agent_spin", &[], Some(&child)).is_err() {
        return 104;
    }
    djenner_rt::log("reg_test: sub-agentul a pornit; toate verificările din agent au trecut");
    0
}
