//! Testele v0.5 pentru P3 (ADR-0016 §5; docs/security/TEST_PLAN.md): izolarea de rețea per
//! proces aplicată de kernel (NISO-01), limitele de resurse (LIM-01) și detecția
//! comportamentală pe profiluri cu răspuns automat (BEH-01). Toate țintele de rețea sunt în
//! laboratorul izolat al mașinii virtuale (ecoul 10.0.2.101); simulatorul este `agent_retea`.

use crate::process::{self, Status};
use crate::tests::Test;
use crate::usertests::{sleep_ms, wait_reaped};
use crate::{aparare, contain, guard, klog, mandate, scheduler, secjournal, services, time};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::mandate::{Domain, Limits, Mandate, Mode, Scope};
use djenner_abi::secev::{EventKind, SecRecord, Source, aparare as proto};

fn mandate_for(domain: Domain, max_actions: u32) -> Mandate {
    Mandate {
        mode: Mode::Autonomous,
        scope: Scope::of(&[domain]),
        irreversible: Scope::EMPTY,
        limits: Limits {
            max_actions,
            max_duration_s: 120,
            max_memory_mib: 8,
            max_processes: 1,
        },
    }
}

fn start(program: &str, label: &str, rules: Mandate) -> Result<(u64, u64), &'static str> {
    let m = mandate::create_named(label, "testul restricțiilor (P3)", rules, None)
        .map_err(|r| r.description_ro())?;
    let caps = mandate::caps_for(m).into_iter().map(|(c, _)| c).collect();
    match process::spawn(program, caps, Some(m)) {
        Ok(p) => Ok((m, p)),
        Err(e) => {
            stop(m);
            Err(e.description_ro())
        }
    }
}

fn stop(m: u64) {
    let members = mandate::info(m).map(|i| i.members).unwrap_or_default();
    mandate::stop(m, "sfârșitul testului");
    for p in members {
        wait_reaped(p);
    }
}

fn events_after(after: u64) -> Vec<SecRecord> {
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

fn last_seq() -> u64 {
    secjournal::checkpoint().1
}

/// Evenimentele kernelului de tipul `kind` pentru `pid`, după `after`.
fn count(after: u64, kind: EventKind, pid: u64) -> usize {
    events_after(after)
        .iter()
        .filter(|r| r.kind == kind && r.source == Source::Kernel && u64::from(r.pid) == pid)
        .count()
}

fn wait_count(after: u64, kind: EventKind, pid: u64, n: usize, ms: u64) -> bool {
    let end = time::uptime_ns() + ms * 1_000_000;
    while time::uptime_ns() < end {
        if count(after, kind, pid) >= n {
            return true;
        }
        sleep_ms(50);
    }
    false
}

fn log_has(from: u64, pat: &str) -> Option<String> {
    crate::log::since(from)
        .into_iter()
        .map(|l| l.3)
        .find(|l| l.contains(pat))
}

fn runs_in(pid: u64, ms: u64) -> u64 {
    let before = scheduler::runs_of(pid).unwrap_or(0);
    sleep_ms(ms);
    scheduler::runs_of(pid).unwrap_or(0) - before
}

/// Timpul de procesor: tick-urile timerului în care procesul a rulat, în `ms`.
fn ticks_in(pid: u64, ms: u64) -> u64 {
    let before = scheduler::ticks_of(pid).unwrap_or(0);
    sleep_ms(ms);
    scheduler::ticks_of(pid).unwrap_or(0) - before
}

/// Rândul (din memoria instanței curente) al unui incident al procesului `pid`.
fn incident_of(pid: u64) -> Option<String> {
    let key = format!("procesul {pid},");
    aparare::call(proto::INCIDENTS, &[])
        .ok()?
        .lines()
        .find(|l| l.contains(&key) && !l.contains("din registrul persistent"))
        .map(String::from)
}

fn need_network() -> Result<(), &'static str> {
    if services::pid_of("retea").is_none() || services::pid_of("ai").is_none() {
        return Err("fără placă de rețea: testul cere serviciile retea și ai");
    }
    Ok(())
}

pub static TESTS: &[Test] = &[
    Test {
        id: "NISO-01",
        name: "izolarea de rețea per proces de către kernel: conexiunile noi și cererile AI blocate, conexiunile deschise închise, procesul rulează; ținte protejate refuzate; identitate, termen, eliberare controlată",
        run: |_| {
            need_network()?;
            let from = last_seq();
            let from_log = crate::log::last_seq();
            let (m, pid) = start(
                "agent_retea",
                "net-01",
                mandate_for(Domain::LocalNetwork, 100),
            )?;
            if !wait_count(from, EventKind::NetConnect, pid, 3, 5000)
                || !wait_count(from, EventKind::AiRequest, pid, 3, 2000)
            {
                stop(m);
                return Err("kernelul nu observă conexiunile și cererile AI ale agentului");
            }
            // Ținte protejate: serviciile critice, aparare, firele kernelului (deci consola).
            let protected = [
                services::pid_of("retea").unwrap_or(0),
                services::pid_of("ai").unwrap_or(0),
                aparare::pid().0,
                0,
            ];
            for t in protected {
                if guard::isolate(0, t, 0, 60_000_000_000).is_ok() {
                    stop(m);
                    return Err("o țintă protejată a fost izolată de rețea");
                }
            }
            let t0 = last_seq();
            if guard::isolate(0, pid, 0, 60_000_000_000).is_err() {
                stop(m);
                return Err("izolarea de rețea a fost refuzată");
            }
            sleep_ms(800);
            let blocked = count(t0, EventKind::NetBlocked, pid);
            let after =
                count(t0, EventKind::NetConnect, pid) + count(t0, EventKind::AiRequest, pid);
            let dropped = log_has(
                from_log,
                &format!("procesul {pid} izolat de rețea de kernel — "),
            );
            let closed = dropped
                .as_deref()
                .and_then(|l| l.split(" — ").nth(1))
                .and_then(|r| r.split(' ').next())
                .and_then(|n| n.parse::<u32>().ok())
                .unwrap_or(0);
            let refused = log_has(from_log, "agent_retea: conexiune refuzată").is_some()
                && log_has(from_log, "agent_retea: cerere AI refuzată").is_some();
            let running = process::status(pid) == Some(Status::Running) && runs_in(pid, 300) > 0;
            if blocked == 0 || after != 0 || closed == 0 || !refused || !running {
                klog!(
                    Error,
                    Security,
                    "NISO-01: blocate {blocked}, permise după izolare {after}, închise {closed}, refuz văzut de agent {refused}, rulează {running}"
                );
                stop(m);
                return Err("izolarea de rețea nu a fost aplicată complet");
            }
            // Identitatea: o intrare cu altă identitate nu eliberează procesul curent.
            guard::test_forge_identity(pid);
            if guard::release_network(0, pid)
                != Err(djenner_abi::error::ErrorCode::PermissionDenied)
            {
                stop(m);
                return Err("eliberarea cu identitate diferită nu a fost refuzată");
            }
            // Cerută de aparare: termenul implicit; după expirare, reînnoirea e refuzată.
            let (apid, _) = aparare::pid();
            let code = djenner_abi::contain::Action::IsolateNetwork as u64;
            if contain::apply(apid, true, pid, code, 77).is_err() {
                stop(m);
                return Err("izolarea cerută de aparare a fost refuzată");
            }
            let left = guard::list()
                .iter()
                .find(|r| r.pid == pid)
                .and_then(|r| r.net)
                .map_or(0, |n| n.2.saturating_sub(time::uptime_ns()));
            if !(590_000_000_000..=contain::DEFAULT_NS).contains(&left) {
                stop(m);
                return Err("izolarea cerută de aparare nu are termenul implicit de 10 minute");
            }
            let virt = time::uptime_ns() + contain::DEFAULT_NS + 1;
            if !guard::expire(virt).contains(&pid) || guard::is_isolated(pid) {
                stop(m);
                return Err("izolarea nu a expirat după 10 minute (timp virtual)");
            }
            if contain::apply(apid, true, pid, code, 77).is_ok() {
                stop(m);
                return Err("aparare a reînnoit izolarea unui incident expirat");
            }
            // Administratorul poate izola din nou și elibera manual.
            if guard::isolate(0, pid, 0, 60_000_000_000).is_err()
                || guard::release_network(0, pid).is_err()
            {
                stop(m);
                return Err("izolarea și eliberarea din consolă au eșuat");
            }
            let t1 = last_seq();
            let back = wait_count(t1, EventKind::NetConnect, pid, 1, 3000);
            stop(m);
            if !back {
                return Err("conexiunile nu au fost permise din nou după eliberare");
            }
            if guard::list().iter().any(|r| r.pid == pid) {
                return Err("restricția a rămas după încheierea procesului");
            }
            klog!(
                Info,
                Security,
                "NISO-01: {blocked} cereri blocate de kernel în 800 ms, {closed} conexiuni deschise închise de retea, 0 permise; 4 ținte protejate refuzate; identitate, termen implicit (aparare), expirare, reînnoire refuzată, eliberare manuală"
            );
            Ok(())
        },
    },
    Test {
        id: "LIM-01",
        name: "limitele de resurse aplicate de kernel: procesor, memorie, procese copil, conexiuni noi/min, cereri AI/min; restabilite la ștergere; servicii protejate",
        run: |_| {
            let (m1, spin) = start("agent_spin", "lim-01a", mandate_for(Domain::Workspace, 50))?;
            sleep_ms(100);
            let base = ticks_in(spin, 500);
            let quota = process::info(spin).map_or(0, |i| i.quota_pages);
            let l = guard::Limits {
                cpu_pct: Some(20),
                memory_mib: Some(1),
                processes: Some(0),
                ..guard::Limits::default()
            };
            if guard::set_limits(spin, l).is_err() {
                stop(m1);
                return Err("limitele au fost refuzate");
            }
            let limited = ticks_in(spin, 500);
            let lq = process::info(spin).map_or(0, |i| i.quota_pages);
            let t0 = last_seq();
            let spawn_refused = guard::may_spawn(spin).is_err();
            let hit = count(t0, EventKind::QuotaHit, spin);
            if limited == 0
                || limited * 2 >= base
                || lq >= quota
                || lq < 256
                || !spawn_refused
                || hit == 0
            {
                klog!(
                    Error,
                    Security,
                    "LIM-01: tick-uri de procesor {base} → {limited}; cota {quota} → {lq}; copil refuzat {spawn_refused}; limită în jurnal {hit}"
                );
                stop(m1);
                return Err("limitele de procesor, memorie sau procese nu au fost aplicate");
            }
            let _ = guard::set_limits(spin, guard::Limits::default());
            let restored = process::info(spin).map_or(0, |i| i.quota_pages);
            let again = ticks_in(spin, 500);
            stop(m1);
            if restored != quota || again * 2 < base {
                return Err("limitele nu au fost restabilite la ștergere");
            }
            if guard::set_limits(services::pid_of("log").unwrap_or(0), l).is_ok() {
                return Err("un serviciu de sistem a fost limitat");
            }
            klog!(
                Info,
                Security,
                "LIM-01: procesor 20%: {base} → {limited} tick-uri de procesor / 500 ms (după ștergere {again}); memorie: cota {quota} → {lq} pagini → {restored}; proces copil refuzat"
            );
            // Conexiuni și cereri AI pe minut (dacă există rețea).
            if need_network().is_err() {
                klog!(
                    Info,
                    Security,
                    "LIM-01: fără rețea — limitele de conexiuni/AI nu sunt verificate aici"
                );
                return Ok(());
            }
            let (m2, pid) = start(
                "agent_retea",
                "lim-01b",
                mandate_for(Domain::LocalNetwork, 100),
            )?;
            let from = last_seq();
            if !wait_count(from, EventKind::NetConnect, pid, 2, 5000) {
                stop(m2);
                return Err("agentul de rețea nu a pornit");
            }
            let net = guard::Limits {
                conn_per_min: Some(3),
                ai_per_min: Some(2),
                ..guard::Limits::default()
            };
            if guard::set_limits(pid, net).is_err() {
                stop(m2);
                return Err("limitele de rețea au fost refuzate");
            }
            let t1 = last_seq();
            sleep_ms(1500);
            let conns = count(t1, EventKind::NetConnect, pid);
            let ais = count(t1, EventKind::AiRequest, pid);
            let hits: Vec<String> = events_after(t1)
                .into_iter()
                .filter(|r| r.kind == EventKind::QuotaHit && u64::from(r.pid) == pid)
                .map(|r| String::from(r.text()))
                .collect();
            let _ = guard::set_limits(pid, guard::Limits::default());
            stop(m2);
            let conn_hit = hits.iter().any(|t| t.contains("conexiuni"));
            let ai_hit = hits.iter().any(|t| t.contains("cereri AI"));
            if conns > 3 || ais > 2 || !conn_hit || !ai_hit {
                klog!(
                    Error,
                    Security,
                    "LIM-01: conexiuni {conns}, cereri AI {ais}, limite {:?}",
                    hits
                );
                return Err("limitele de conexiuni sau de cereri AI nu au fost respectate");
            }
            klog!(
                Info,
                Security,
                "LIM-01: în 1,5 s cu limitele 3 conexiuni/min și 2 cereri AI/min: {conns} conexiuni, {ais} cereri, {} depășiri refuzate și scrise în jurnal",
                hits.len()
            );
            Ok(())
        },
    },
    Test {
        id: "BEH-01",
        name: "detecția comportamentală: profilul tipului de agent învățat, comportamentul normal fără alarme, rafala de conexiuni către destinații noi → D17 și izolare de rețea automată",
        run: |_| {
            need_network()?;
            let quick = djenner_sec::profile::Thresholds {
                window_ms: 1000,
                factor_pct: 300,
                min_ops: 30,
                min_conn: 5,
                min_ai: 5,
                min_dest: 3,
                sustain: 2,
                learn: 3,
            };
            aparare::set_thresholds(Some(quick)).map_err(|_| "pragurile nu au fost acceptate")?;
            aparare::set_auto(true).map_err(|_| "politica automată nu a fost acceptată")?;
            let restore = || {
                let _ = aparare::set_thresholds(None);
                let _ = aparare::set_auto(false);
            };
            let rules = || mandate_for(Domain::LocalNetwork, 100);
            let (m1, p1) = match start("agent_retea", "beh-01a", rules()) {
                Ok(x) => x,
                Err(e) => {
                    restore();
                    return Err(e);
                }
            };
            sleep_ms(5000);
            let (m2, p2) = match start("agent_retea", "beh-01b", rules()) {
                Ok(x) => x,
                Err(e) => {
                    stop(m1);
                    restore();
                    return Err(e);
                }
            };
            sleep_ms(3000);
            let (m3, p3) = match start(
                "agent_retea",
                "beh-01c",
                mandate_for(Domain::LocalNetwork, 77),
            ) {
                Ok(x) => x,
                Err(e) => {
                    stop(m1);
                    stop(m2);
                    restore();
                    return Err(e);
                }
            };
            let end = time::uptime_ns() + 12_000_000_000;
            let mut line = None;
            while time::uptime_ns() < end {
                line = incident_of(p3).filter(|l| l.contains("conexiuni de rețea neobișnuite"));
                if line.is_some() && guard::is_isolated(p3) {
                    break;
                }
                sleep_ms(100);
            }
            let isolated = guard::is_isolated(p3);
            let false1 = incident_of(p1);
            let false2 = incident_of(p2);
            let status = aparare::call(proto::STATUS, &[]).unwrap_or_default();
            stop(m3);
            stop(m2);
            stop(m1);
            restore();
            if false1.is_some() || false2.is_some() {
                klog!(
                    Error,
                    Security,
                    "BEH-01: alarme false: {:?} {:?}",
                    false1,
                    false2
                );
                return Err("comportamentul normal a declanșat un incident (alarmă falsă)");
            }
            let Some(line) = line else {
                klog!(Error, Security, "BEH-01: {status}");
                return Err("rafala de conexiuni nu a fost detectată (D17)");
            };
            if !isolated {
                return Err("izolarea de rețea automată nu a fost aplicată");
            }
            klog!(
                Info,
                Security,
                "BEH-01: {line}; {}",
                status
                    .lines()
                    .find(|l| l.starts_with("detecție comportamentală"))
                    .unwrap_or("")
            );
            Ok(())
        },
    },
];
