//! Testele v0.5 ale gateway-ului AI (T3, ADR-0016 §2), cu modelul real din laborator:
//! mai mulți agenți simultan pe același server, fluxul și proprietarul lui, limita pe proces,
//! nodul care nu răspunde (o reîncercare pe alt nod, cădere pe CPU), GPU obligatoriu,
//! termenul depășit și revenirea, ocolirea gateway-ului blocată și raportată.

use crate::process::{self, Status};
use crate::tests::Test;
use crate::usertests::{sleep_ms, wait, wait_reaped};
use crate::{klog, log, mandate, resources, secjournal, services, shell, time};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::compute::{
    AIResponse, BackendKind, INFER, INFER_POLL, INFER_START, Mode as AiMode, Outcome, Params, Role,
    SET_TIMEOUT, USAGE, encode_request, stream,
};
use djenner_abi::mandate::{Domain, Limits, Mandate, Mode, Scope};
use djenner_abi::registry::{self as reg, AgentRecord};
use djenner_abi::secev::{EventKind, SecRecord, Source};

fn rules() -> Mandate {
    Mandate {
        mode: Mode::Autonomous,
        scope: Scope::of(&[Domain::LocalNetwork]),
        irreversible: Scope::EMPTY,
        limits: Limits {
            max_actions: 100,
            max_duration_s: 300,
            max_memory_mib: 8,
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

/// Pornește programul intern `name` ca agent, cu exact capabilitățile mandatului.
fn start_agent(name: &str, label: &str) -> Result<(u64, u64), &'static str> {
    let m = mandate::create_named(label, "testul gateway-ului AI", rules(), None)
        .map_err(|r| r.description_ro())?;
    let caps = mandate::caps_for(m).into_iter().map(|(c, _)| c).collect();
    match process::spawn(name, caps, Some(m)) {
        Ok(p) => Ok((m, p)),
        Err(e) => {
            stop(m);
            Err(e.description_ro())
        }
    }
}

fn request(prefer: Option<BackendKind>, required: bool, max_tokens: u16, q: &str) -> Vec<u8> {
    request_with(
        "Răspunzi în limba română, cu un singur cuvânt, fără punctuație.",
        prefer,
        required,
        max_tokens,
        q,
    )
}

fn request_with(
    system: &str,
    prefer: Option<BackendKind>,
    required: bool,
    max_tokens: u16,
    q: &str,
) -> Vec<u8> {
    let p = Params {
        mode: AiMode::Text,
        prefer,
        required,
        max_tokens,
        temperature_milli: 0,
        deadline_ms: 0,
    };
    let msgs = [(Role::System, system), (Role::User, q)];
    let mut b = [0u8; 512];
    let n = encode_request(&p, &msgs, &mut b).unwrap_or(0);
    b[..n].to_vec()
}

/// `INFER`: (rezultat, backend, cădere, nod, text).
pub(crate) fn infer(
    prefer: Option<BackendKind>,
    required: bool,
    max_tokens: u16,
    q: &str,
) -> Result<(Outcome, BackendKind, bool, String, String), String> {
    let r = services::call_bytes("ai", INFER, &request(prefer, required, max_tokens, q))?;
    let d = AIResponse::decode(&r).map_err(|_| String::from("AIResponse invalid"))?;
    Ok((
        d.outcome,
        d.backend,
        d.fallback,
        d.node.into(),
        d.text.into(),
    ))
}

fn usage() -> String {
    services::call("ai", USAGE, &[])
        .map(|(_, t)| t)
        .unwrap_or_default()
}

/// Numărul de după `key` în textul `USAGE` (ex. „vârf ”).
fn number_after(t: &str, key: &str) -> u64 {
    t.split(key)
        .nth(1)
        .and_then(|r| {
            r.split(|c: char| !c.is_ascii_digit())
                .find(|s| !s.is_empty())
        })
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// Numărul care precede `key` (ex. „ reîncercări”).
fn number_before(t: &str, key: &str) -> u64 {
    t.split(key)
        .next()
        .and_then(|l| {
            l.rsplit(|c: char| !c.is_ascii_digit())
                .find(|s| !s.is_empty())
        })
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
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

/// Citește un flux până la capăt: (bucăți cu text, text) sau eroarea.
fn drain_stream(id: u32, ms: u64) -> Result<(u32, String), String> {
    let end = time::uptime_ns() + ms * 1_000_000;
    let mut text = String::new();
    let mut pieces = 0;
    loop {
        let b = services::call_bytes("ai", INFER_POLL, &id.to_le_bytes())?;
        let (&st, piece) = b.split_first().ok_or("răspuns gol")?;
        if st == stream::FAILED {
            return Err(String::from_utf8_lossy(piece).into_owned());
        }
        if !piece.is_empty() {
            pieces += 1;
            text.push_str(&String::from_utf8_lossy(piece));
        }
        if st == stream::DONE {
            return Ok((pieces, text));
        }
        if time::uptime_ns() > end {
            return Err("fluxul nu s-a încheiat la timp".into());
        }
        sleep_ms(100);
    }
}

fn stream_start(max_tokens: u16, q: &str) -> Result<u32, String> {
    let b = services::call_bytes("ai", INFER_START, &request(None, false, max_tokens, q))?;
    Ok(u32::from_le_bytes([
        b.first().copied().unwrap_or(0),
        b.get(1).copied().unwrap_or(0),
        b.get(2).copied().unwrap_or(0),
        b.get(3).copied().unwrap_or(0),
    ]))
}

pub static TESTS: &[Test] = &[
    Test {
        id: "GW-01",
        name: "gateway AI: trei agenți simultan pe același server de model, răspunsuri reale, consumul pe proces în registru",
        run: |_| {
            if services::pid_of("ai").is_none() {
                return Err("serviciul ai nu rulează");
            }
            let before = number_after(&usage(), "vârf ");
            let mut agents = Vec::new();
            for i in 0..3 {
                match start_agent("gw_infer", &format!("gw-01-{i}")) {
                    Ok(a) => agents.push(a),
                    Err(e) => {
                        for (m, _) in agents {
                            stop(m);
                        }
                        klog!(Error, Services, "GW-01: {e}");
                        return Err("un agent nu a putut fi pornit");
                    }
                }
            }
            let mut bad = 0;
            for (_, p) in &agents {
                let st = wait(*p, 180_000);
                if st != Some(Status::Exited(0)) {
                    klog!(Error, Services, "GW-01: gw_infer {p} → {:?}", st);
                    bad += 1;
                }
            }
            let u = usage();
            for (m, _) in &agents {
                stop(*m);
            }
            if bad > 0 {
                return Err("un agent nu a primit răspunsul corect (vezi codul de ieșire)");
            }
            let peak = number_after(&u, "vârf ");
            klog!(
                Info,
                Services,
                "GW-01: vârf de cereri simultane {before} → {peak}"
            );
            if peak < 2 {
                return Err("cererile agenților nu au fost servite simultan");
            }
            for (_, p) in &agents {
                if !u.contains(&format!("procesul {p}: 2 cereri, 0 erori")) {
                    klog!(Error, Services, "GW-01: {u}");
                    return Err("evidența pe proces a gateway-ului e greșită");
                }
                let b = services::call_bytes("registru", reg::GET, &(*p as u32).to_le_bytes())
                    .map_err(|_| "registrul nu răspunde")?;
                let mut at = 0;
                let r = AgentRecord::decode(&b, &mut at).map_err(|_| "înregistrare invalidă")?;
                klog!(
                    Info,
                    Services,
                    "GW-01: registru: agentul {p}: {} cereri AI, {} tokeni",
                    r.ai_requests,
                    r.ai_tokens
                );
                if r.ai_requests != 2 || r.ai_tokens == 0 {
                    return Err("consumul AI nu a ajuns în registrul agenților");
                }
            }
            Ok(())
        },
    },
    Test {
        id: "GW-02",
        name: "gateway AI: flux SSE citit pe bucăți; fluxul altui proces nu poate fi citit; limita de cereri simultane pe proces",
        run: |_| {
            let s1 = stream_start(
                64,
                "Enumeră în cuvinte numerele de la unu la zece, separate prin spații.",
            )
            .map_err(|_| "primul flux nu a pornit")?;
            let s2 = stream_start(8, "Care este capitala Franței?")
                .map_err(|_| "al doilea flux nu a pornit")?;
            // Al treilea, cât primele două sunt în curs: refuzat (maxim 2 pe proces).
            let third = stream_start(8, "Care este capitala Spaniei?");
            // Un agent încearcă să citească fluxurile altora (gw_infer, pasul 3).
            let agent = start_agent("gw_infer", "gw-02");
            let r1 = drain_stream(s1, 150_000);
            let r2 = drain_stream(s2, 150_000);
            let agent_st = match agent {
                Ok((m, p)) => {
                    let st = wait(p, 180_000);
                    stop(m);
                    st
                }
                Err(_) => None,
            };
            match &third {
                Err(e) if e.contains("prea multe cereri") => {
                    klog!(Info, Services, "GW-02: a treia cerere simultană → „{e}”");
                }
                _ => return Err("a treia cerere simultană a aceluiași proces nu a fost refuzată"),
            }
            let (pieces, text) = r1.map_err(|e| {
                klog!(Error, Services, "GW-02: {e}");
                "fluxul a eșuat"
            })?;
            klog!(
                Info,
                Services,
                "GW-02: flux {s1}: {pieces} bucăți, {} caractere: {}",
                text.chars().count(),
                text.trim()
            );
            if pieces < 2 || text.trim().is_empty() {
                return Err("textul nu a sosit pe bucăți (fluxul nu e incremental)");
            }
            let (p2, t2) = r2.map_err(|_| "al doilea flux a eșuat")?;
            klog!(
                Info,
                Services,
                "GW-02: flux {s2}: {p2} bucăți: {}",
                t2.trim()
            );
            if !crate::aitests::plain(&t2).contains("paris") {
                return Err("al doilea flux are un răspuns greșit");
            }
            if agent_st != Some(Status::Exited(0)) {
                klog!(Error, Services, "GW-02: gw_infer → {:?}", agent_st);
                return Err("agentul a citit un flux străin sau fluxul lui a eșuat");
            }
            // Fluxurile încheiate și citite nu mai există.
            if services::call_bytes("ai", INFER_POLL, &s1.to_le_bytes()).is_ok() {
                return Err("un flux încheiat poate fi citit din nou");
            }
            Ok(())
        },
    },
    Test {
        id: "GW-03",
        name: "gateway AI: nod GPU care nu răspunde → o reîncercare pe CPU (cădere marcată); GPU obligatoriu fără GPU → refuz",
        run: |_| {
            let before = number_before(&usage(), " reîncercări");
            if !shell::execute("noduri adauga gpu-mort 10.0.2.103 9000 gpu 1") {
                return Err("nodul de test nu a putut fi adăugat");
            }
            let t = resources::nodes().unwrap_or_default();
            let id: Option<u16> = t
                .lines()
                .find(|l| l.contains("gpu-mort"))
                .and_then(|l| l.split_whitespace().next())
                .and_then(|n| n.parse().ok());
            let q = "Care este capitala Franței?";
            let r = infer(Some(BackendKind::Gpu), false, 16, q);
            let down = resources::nodes()
                .unwrap_or_default()
                .lines()
                .any(|l| l.contains("gpu-mort") && l.contains("CĂZUT"));
            if let Some(id) = id {
                let _ = resources::remove_node(id);
            }
            let after = number_before(&usage(), " reîncercări");
            let (o, k, fb, node, text) = r.map_err(|_| "INFER a eșuat")?;
            klog!(
                Info,
                Services,
                "GW-03: GPU preferat, nodul GPU căzut → {o:?} pe {} „{node}” (cădere {fb}): {text}; reîncercări {before} → {after}",
                k.name()
            );
            if o != Outcome::Ok || k != BackendKind::Cpu || !fb {
                return Err("cererea nu a fost reluată pe CPU după nodul GPU căzut");
            }
            if !crate::aitests::plain(&text).contains("paris") {
                return Err("răspunsul de după reîncercare e greșit");
            }
            if after != before + 1 || !down {
                return Err("nodul care nu răspunde nu a fost marcat / reîncercarea nu e numărată");
            }
            let (o, k, _, _, why) =
                infer(Some(BackendKind::Gpu), true, 16, q).map_err(|_| "INFER a eșuat")?;
            klog!(Info, Services, "GW-03: GPU obligatoriu → {why}");
            if o != Outcome::Refused || k != BackendKind::Gpu || !why.contains("nu se simulează") {
                return Err("GPU obligatoriu nu a fost refuzat explicit");
            }
            Ok(())
        },
    },
    Test {
        id: "GW-04",
        name: "gateway AI: un agent nu poate ocoli gateway-ul (llm:8080 și 10.0.2.100:8080 refuzate, ecoul permis), refuzurile în jurnalul de securitate",
        run: |_| {
            let net = services::pid_of("retea").ok_or("serviciul retea nu rulează")?;
            let from_sec = secjournal::checkpoint().1;
            let from_log = log::last_seq();
            let (m, pid) = start_agent("gw_bypass", "gw-04")?;
            let st = wait(pid, 30_000);
            stop(m);
            if st != Some(Status::Exited(0)) {
                klog!(Error, Services, "GW-04: gw_bypass → {:?}", st);
                return Err("ocolirea gateway-ului nu a fost blocată (vezi codul de ieșire)");
            }
            let lines = log::since(from_log)
                .iter()
                .filter(|l| {
                    l.3.contains(&format!("retea: conexiune refuzată — procesul {pid} →"))
                })
                .count();
            let ev = sec_after(from_sec)
                .into_iter()
                .filter(|r| {
                    r.kind == EventKind::NetBlocked
                        && r.source == Source::Service
                        && u64::from(r.pid) == pid
                        && r.args[3] == net
                })
                .count();
            klog!(
                Info,
                Services,
                "GW-04: {lines} refuzuri în jurnal, {ev} evenimente NetBlocked de la retea ({net})"
            );
            if lines != 2 || ev != 2 {
                return Err("refuzurile nu au fost raportate exact o dată fiecare");
            }
            Ok(())
        },
    },
    Test {
        id: "GW-05",
        name: "gateway AI: termen depășit → eroare explicită și conexiune închisă; revenire după restabilirea termenului",
        run: |_| {
            let before = number_before(&usage(), " termene depășite");
            services::post("ai", SET_TIMEOUT, &1000u32.to_le_bytes())
                .map_err(|_| "configurarea termenului a eșuat")?;
            let t0 = time::uptime_ns();
            // Precondiția: o cerere care nu se poate încheia în 1 s (sute de tokeni pe CPU).
            // Cu promptul „un singur cuvânt”, modelul a răspuns odată chiar în 1000 ms.
            let r = services::call_bytes(
                "ai",
                INFER,
                &request_with(
                    "Răspunzi în limba română, pe larg, în cel puțin 300 de cuvinte.",
                    None,
                    false,
                    400,
                    "Scrie o poveste lungă despre un far de pe malul mării.",
                ),
            )
            .and_then(|r| {
                let d = AIResponse::decode(&r).map_err(|_| String::from("AIResponse invalid"))?;
                Ok((
                    d.outcome,
                    d.backend,
                    d.fallback,
                    String::from(d.node),
                    String::from(d.text),
                ))
            });
            let ms = (time::uptime_ns() - t0) / 1_000_000;
            services::post("ai", SET_TIMEOUT, &0u32.to_le_bytes())
                .map_err(|_| "restabilirea termenului a eșuat")?;
            let (o, _, _, _, why) = r.map_err(|_| "INFER a eșuat")?;
            klog!(
                Info,
                Services,
                "GW-05: termen 1 s → după {ms} ms: {o:?} „{why}”"
            );
            if o != Outcome::Failed || !why.contains("termenul") || ms > 5_000 {
                return Err("termenul depășit nu a dat o eroare explicită la timp");
            }
            let after = number_before(&usage(), " termene depășite");
            if after != before + 1 {
                return Err("termenul depășit nu e numărat");
            }
            // Revenirea: aceeași cale, termenul implicit.
            let (o, _, _, _, text) = infer(None, false, 16, "Care este capitala Franței?")
                .map_err(|_| "INFER a eșuat")?;
            if o != Outcome::Ok || !crate::aitests::plain(&text).contains("paris") {
                return Err("gateway-ul nu și-a revenit după termenul depășit");
            }
            // În repaus nu rămâne nicio cerere în curs.
            let end = time::uptime_ns() + 2_000_000_000;
            while !usage().starts_with("gateway AI: 0 cereri în curs") {
                if time::uptime_ns() > end {
                    return Err("o cerere a rămas agățată în gateway");
                }
                sleep_ms(50);
            }
            // Tichetele de resurse sunt eliberate: nodul modelului are toate sloturile libere.
            let end = time::uptime_ns() + 2_000_000_000;
            loop {
                let t = resources::nodes().unwrap_or_default();
                let line = t.lines().find(|l| l.contains("model-ai")).unwrap_or("");
                if line.contains(" 0/4 sloturi") {
                    klog!(Info, Services, "GW-05: tichete eliberate: {}", line.trim());
                    break;
                }
                if time::uptime_ns() > end {
                    klog!(Error, Services, "GW-05: {line}");
                    return Err("tichetele de inferență nu au fost eliberate");
                }
                sleep_ms(50);
            }
            Ok(())
        },
    },
];
