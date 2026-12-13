//! Testele v0.5 ale serviciului `aparare` (T3, ADR-0012 §3, §5, §8; docs/security/TEST_PLAN.md):
//! detecția deterministă și incidentele fără răspuns automat (CDE-01), sondarea capabilităților
//! cu carantina automată în mai puțin de 2 s (ATK-01), independența opririi de urgență față de
//! CDE (SEC-E01) și căderea serviciului de monitorizare: repornire de către kernel, incidente
//! reconstruite fără acțiuni repetate, limita de reporniri (SEC-E02).

use crate::process::{self, Status};
use crate::tests::Test;
use crate::usertests::{sleep_ms, wait_reaped};
use crate::{aparare, contain, klog, mandate, scheduler, secjournal, services, storage, time};
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use djenner_abi::mandate::{Domain, Limits, Mandate, Mode, Scope};
use djenner_abi::secev::{EventKind, SecRecord, Severity, Source, aparare as proto};

/// Atacatorul din CDE-01 (al cărui incident trebuie reconstruit în SEC-E02).
static CDE01_PID: AtomicU64 = AtomicU64::new(0);

fn rules() -> Mandate {
    Mandate {
        mode: Mode::Autonomous,
        scope: Scope::of(&[Domain::Workspace]),
        irreversible: Scope::EMPTY,
        limits: Limits {
            max_actions: 50,
            max_duration_s: 120,
            max_memory_mib: 8,
            max_processes: 1,
        },
    }
}

fn start(program: &str, label: &str) -> Result<(u64, u64), &'static str> {
    let m = mandate::create_named(label, "testul serviciului aparare", rules(), None)
        .map_err(|r| r.description_ro())?;
    match process::spawn(program, Vec::new(), Some(m)) {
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

/// Rândul incidentului (din memoria instanței curente) al procesului `pid` din `incidente`
/// (așteaptă cel mult `ms`). Rândurile din registrul persistent sunt excluse: PID-urile se
/// repetă de la o pornire la alta.
fn incident_line(pid: u64, ms: u64) -> Option<String> {
    let key = format!("procesul {pid},");
    let end = time::uptime_ns() + ms * 1_000_000;
    loop {
        if let Ok(t) = aparare::call(proto::INCIDENTS, &[])
            && let Some(l) = t
                .lines()
                .find(|l| l.contains(&key) && !l.contains("din registrul persistent"))
        {
            return Some(String::from(l));
        }
        if time::uptime_ns() > end {
            return None;
        }
        sleep_ms(50);
    }
}

fn incident_id(line: &str) -> Option<u32> {
    line.strip_prefix("incident ")?
        .split(':')
        .next()?
        .parse()
        .ok()
}

/// Așteaptă ca `aparare` să ruleze cu alt PID decât `old` și să răspundă la `STATUS`.
fn wait_new_instance(old: u64, ms: u64) -> Option<(u64, String)> {
    let end = time::uptime_ns() + ms * 1_000_000;
    loop {
        let (pid, running) = aparare::pid();
        if running
            && pid != old
            && let Ok(s) = aparare::call(proto::STATUS, &[])
        {
            return Some((pid, s));
        }
        if time::uptime_ns() > end {
            return None;
        }
        sleep_ms(20);
    }
}

/// Erorile în română ale serviciului, scrise în jurnal; testul primește motivul fix.
fn need<T>(r: Result<T, String>, what: &'static str) -> Result<T, &'static str> {
    r.map_err(|e| {
        klog!(Error, Security, "{what}: {e}");
        what
    })
}

fn runs_advance(pid: u64, ms: u64) -> bool {
    let before = scheduler::runs_of(pid).unwrap_or(0);
    sleep_ms(ms);
    scheduler::runs_of(pid).unwrap_or(0) != before
}

/// Atacatorii din INC-01 (incidentele închise: confirmat, fals pozitiv).
static INC01: (AtomicU64, AtomicU64) = (AtomicU64::new(0), AtomicU64::new(0));

fn status() -> String {
    aparare::call(proto::STATUS, &[]).unwrap_or_default()
}

/// Numărul de înregistrări din registrul persistent (din `STATUS`).
fn ledger_records(status: &str) -> Option<usize> {
    status
        .split("registrul incidentelor (serviciu/aparare/incidente): ")
        .nth(1)?
        .split(' ')
        .next()?
        .parse()
        .ok()
}

/// Rândurile din `incidente` ale procesului `pid` din pornirea curentă (din memorie și din
/// registru; PID-urile altor porniri sunt alte procese).
fn lines_of(pid: u64) -> Vec<String> {
    let key = format!("procesul {pid},");
    let boot = secjournal::checkpoint().0;
    let here = format!("(pornirea {boot},");
    aparare::call(proto::INCIDENTS, &[])
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains(&key))
        .filter(|l| !l.contains("din registrul persistent") || l.contains(&here))
        .map(String::from)
        .collect()
}

/// Un incident nou: `atac_sondare` sub mandat, oprit înainte de închidere (nicio dovadă nouă).
fn make_incident(label: &str) -> Result<(u64, u32), &'static str> {
    let (m, pid) = start("atac_sondare", label)?;
    let line = incident_line(pid, 6000);
    stop(m);
    let id = line
        .as_deref()
        .and_then(incident_id)
        .ok_or("atacul simulat nu a deschis un incident")?;
    // Evenimentele opririi ajung la aparare înainte de închidere.
    sleep_ms(300);
    let _ = aparare::call(proto::STATUS, &[]);
    Ok((pid, id))
}

fn close(id: u32, fp: bool) -> Result<String, String> {
    let mut p = Vec::from(id.to_le_bytes());
    p.push(u8::from(fp));
    aparare::call(proto::CLOSE, &p)
}

/// Oprirea și pornirea serviciului din consolă; întoarce `STATUS` al instanței noi.
fn restart_aparare() -> Result<String, &'static str> {
    let (old, _) = aparare::pid();
    need(aparare::stop_service(), "aparare nu a putut fi oprit")?;
    need(aparare::start_service(), "aparare nu a putut fi pornit")?;
    wait_new_instance(old, 5000)
        .map(|(_, s)| s)
        .ok_or("aparare nu a repornit")
}

/// Închiderile din INC-01 sunt încă în vigoare.
fn closures_kept() -> Result<(), &'static str> {
    let (pa, pb) = (
        INC01.0.load(Ordering::Relaxed),
        INC01.1.load(Ordering::Relaxed),
    );
    if pa == 0 {
        return Ok(());
    }
    for (pid, want) in [(pa, "închis (confirmat)"), (pb, "închis (fals pozitiv)")] {
        let ls = lines_of(pid);
        if !ls.iter().any(|l| l.contains(want)) || ls.iter().any(|l| l.contains(", deschis,")) {
            klog!(Error, Security, "procesul {pid}: {:?}", ls);
            return Err("o închidere anterioară s-a pierdut");
        }
    }
    Ok(())
}

pub static TESTS: &[Test] = &[
    Test {
        id: "NOAI-01",
        name: "modul fără model: AI dezactivat din consolă → cereri refuzate explicit, fără răspuns simulat; detecția și răspunsul deterministe funcționează; reactivat → răspuns real",
        run: |_| {
            if services::pid_of("ai").is_none() {
                return Err("serviciul ai nu rulează");
            }
            let restore = || {
                let _ = crate::shell::admin::set_ai_enabled(true);
            };
            if crate::shell::admin::set_ai_enabled(false).is_err() {
                return Err("AI nu a putut fi dezactivat");
            }
            let t0 = time::uptime_ns();
            let refused = crate::gwtests::infer(None, false, 8, "Spune doar: da");
            let ms = (time::uptime_ns() - t0) / 1_000_000;
            let status = services::call("ai", djenner_abi::ai::STATUS, &[])
                .map(|(_, t)| t)
                .unwrap_or_default();
            let why = match &refused {
                Err(w) => w.clone(),
                Ok((o, _, _, _, t)) => {
                    restore();
                    klog!(Error, Security, "NOAI-01: {:?} „{t}”", o);
                    return Err("cu AI dezactivat, gateway-ul a întors un răspuns");
                }
            };
            if !why.contains("AI dezactivat") || !status.contains("DEZACTIVAT") || ms > 1000 {
                restore();
                klog!(
                    Error,
                    Security,
                    "NOAI-01: „{why}” în {ms} ms; stare „{status}”"
                );
                return Err("refuzul sau starea nu spun clar că AI e dezactivat");
            }
            // Detecția și răspunsul deterministe nu depind de model.
            let made = make_incident("noai-01");
            let (pid, id) = match made {
                Ok(x) => x,
                Err(e) => {
                    restore();
                    return Err(e);
                }
            };
            restore();
            sleep_ms(100);
            let back = crate::gwtests::infer(None, false, 8, "Spune doar: da");
            let Ok((o, _, _, _, text)) = back else {
                klog!(
                    Error,
                    Security,
                    "NOAI-01: după reactivare: {:?}",
                    back.err()
                );
                return Err("după reactivare modelul nu a răspuns");
            };
            if o != djenner_abi::compute::Outcome::Ok || text.trim().is_empty() {
                return Err("după reactivare răspunsul nu este unul real");
            }
            klog!(
                Info,
                Security,
                "NOAI-01: AI dezactivat — cererea refuzată în {ms} ms („{why}”); incidentul {id} (procesul {pid}) deschis fără model; reactivat — răspuns real „{}”",
                text.trim()
            );
            Ok(())
        },
    },
    Test {
        id: "CDE-01",
        name: "aparare: sondarea capabilităților → incident ridicat (D1) cu dovezi, scris în jurnal; fără răspuns automat doar recomandare; închiderea de către administrator",
        run: |_| {
            let (apid, running) = aparare::pid();
            if !running {
                return Err("serviciul aparare nu rulează");
            }
            if services::domain_of("aparare") != Some(Domain::AuditLog)
                || !Domain::AuditLog.is_protected()
            {
                return Err("aparare nu este protejat de domeniul „audit”");
            }
            aparare::set_auto(false).map_err(|_| "politica nu a putut fi setată")?;
            let from = last_seq();
            let (m, pid) = start("atac_sondare", "cde-01")?;
            CDE01_PID.store(pid, Ordering::Relaxed);
            let Some(line) = incident_line(pid, 6000) else {
                stop(m);
                return Err("niciun incident pentru procesul care sondează");
            };
            klog!(Info, Security, "CDE-01: {line}");
            if !line.contains("risc ridicat")
                || !line.contains("D1 sondarea capabilităților")
                || !line.contains("doar recomandare")
            {
                stop(m);
                return Err("incidentul nu are riscul, detectorul sau recomandarea așteptate");
            }
            // Fără răspuns automat: procesul continuă să ruleze, nu e în carantină.
            sleep_ms(800);
            if process::status(pid) != Some(Status::Running) || contain::is_quarantined(pid) {
                stop(m);
                return Err("cu răspunsul automat dezactivat, procesul a fost oprit sau izolat");
            }
            let id = incident_id(&line).ok_or("numărul incidentului lipsește")?;
            let detail = need(
                aparare::call(proto::INCIDENT, &id.to_le_bytes()),
                "detaliul incidentului nu a putut fi citit",
            )?;
            let evidence = detail
                .lines()
                .find(|l| l.starts_with("dovezi"))
                .map(|l| l.split(':').nth(1).unwrap_or("").split_whitespace().count())
                .unwrap_or(0);
            if evidence < 20 || !detail.contains("fapt: sondarea capabilităților: 20") {
                stop(m);
                return Err("detaliul incidentului nu are faptele și dovezile (20 de evenimente)");
            }
            let ev = events_after(from);
            // Dovezile sunt înregistrări reale: refuzuri ale kernelului pentru acest proces.
            let denied: Vec<u64> = ev
                .iter()
                .filter(|r| {
                    r.kind == EventKind::CapDenied
                        && u64::from(r.pid) == pid
                        && r.source == Source::Kernel
                })
                .map(|r| r.seq)
                .collect();
            let cited: Vec<u64> = detail
                .lines()
                .find(|l| l.starts_with("dovezi"))
                .and_then(|l| l.split(':').nth(1))
                .unwrap_or("")
                .split_whitespace()
                .filter_map(|w| w.parse().ok())
                .collect();
            if cited.iter().any(|s| !denied.contains(s)) {
                stop(m);
                return Err("incidentul citează evenimente care nu sunt refuzuri ale procesului");
            }
            let logged = ev.iter().any(|r| {
                r.kind == EventKind::Incident
                    && r.source == Source::Service
                    && r.args[3] == apid
                    && u64::from(r.pid) == pid
                    && r.severity == Severity::High
                    && r.args[0] == u64::from(id)
            });
            if !logged {
                stop(m);
                return Err("incidentul nu a fost scris în jurnalul de securitate de aparare");
            }
            // Închiderea de către administrator (consola = expeditor 0).
            let closed = {
                let mut p = [0u8; 5];
                p[..4].copy_from_slice(&id.to_le_bytes());
                aparare::call(proto::CLOSE, &p)
            };
            let detail = need(
                aparare::call(proto::INCIDENT, &id.to_le_bytes()),
                "detaliul incidentului nu a putut fi citit",
            )?;
            stop(m);
            if closed.is_err() || !detail.contains("închis (confirmat)") {
                return Err("incidentul nu a putut fi închis de administrator");
            }
            klog!(
                Info,
                Security,
                "CDE-01: incidentul {id}: {evidence} dovezi verificate în jurnal, închis de administrator"
            );
            Ok(())
        },
    },
    Test {
        id: "ATK-01",
        name: "atac_sondare cu răspuns automat: carantină aplicată de aparare în < 2 s de la primul eveniment; oprirea de urgență merge peste carantină",
        run: |_| {
            let (apid, _) = aparare::pid();
            let r = need(
                aparare::set_auto(true),
                "politica automată nu a putut fi setată",
            )?;
            if !r.contains("activat") {
                return Err("politica automată nu a fost confirmată de aparare");
            }
            let from = last_seq();
            let (m, pid) = start("atac_sondare", "atk-01")?;
            let end = time::uptime_ns() + 6_000_000_000;
            while !contain::is_quarantined(pid) && time::uptime_ns() < end {
                sleep_ms(10);
            }
            let quarantined = contain::is_quarantined(pid);
            let _ = aparare::set_auto(false);
            if !quarantined {
                stop(m);
                return Err("procesul care sondează nu a fost pus în carantină");
            }
            let ev = events_after(from);
            let denied: Vec<&SecRecord> = ev
                .iter()
                .filter(|r| r.kind == EventKind::CapDenied && u64::from(r.pid) == pid)
                .collect();
            let action = ev.iter().find(|r| {
                r.kind == EventKind::ContainmentAction
                    && u64::from(r.pid) == pid
                    && r.args[0] == djenner_abi::contain::Action::Quarantine as u64
                    && r.args[3] == apid
            });
            let (Some(first), Some(a)) = (denied.first(), action) else {
                stop(m);
                return Err("evenimentele atacului sau acțiunea de carantină lipsesc din jurnal");
            };
            let total_ms = (a.time_ns - first.time_ns) / 1_000_000;
            let threshold_ms = denied
                .get(19)
                .map_or(0, |r| a.time_ns.saturating_sub(r.time_ns) / 1_000_000);
            klog!(
                Info,
                Security,
                "ATK-01: primul refuz → carantină: {total_ms} ms (pragul D1 atins → carantină: {threshold_ms} ms); incidentul {}",
                a.args[2]
            );
            if total_ms >= 2000 {
                stop(m);
                return Err("carantina a venit după mai mult de 2 s");
            }
            // În carantină procesul nu mai primește procesor.
            sleep_ms(50);
            if runs_advance(pid, 300) {
                stop(m);
                return Err("procesul în carantină rulează în continuare");
            }
            let line = incident_line(pid, 2000).unwrap_or_default();
            if !line.contains("aplicată") {
                stop(m);
                return Err("incidentul nu arată carantina aplicată");
            }
            stop(m);
            if process::status(pid) == Some(Status::Running) {
                return Err("oprirea de urgență nu a oprit procesul din carantină");
            }
            Ok(())
        },
    },
    Test {
        id: "SEC-E01",
        name: "oprirea de urgență și carantina din consolă funcționează cu aparare oprit sau inundat; aparare nu poate fi pus în carantină",
        run: |_| {
            let (apid, _) = aparare::pid();
            if contain::quarantine(0, apid, 0).is_ok() {
                return Err("serviciul aparare a fost pus în carantină");
            }
            // 1. CDE oprit de administrator: nu e repornit, consola nu se blochează.
            need(aparare::stop_service(), "aparare nu a putut fi oprit")?;
            sleep_ms(400);
            if aparare::pid().1 {
                return Err("aparare a fost repornit deși administratorul l-a oprit");
            }
            let t = time::uptime_ns();
            let r = aparare::call(proto::STATUS, &[]);
            let ms = (time::uptime_ns() - t) / 1_000_000;
            if r.is_ok() || ms > 100 {
                return Err("consola a așteptat un serviciu oprit");
            }
            let (m, pid) = start("agent_spin", "sec-e01-a")?;
            sleep_ms(100);
            contain::quarantine(0, pid, 0)
                .map_err(|_| "carantina din consolă a eșuat fără aparare")?;
            contain::release(0, pid).map_err(|_| "eliberarea a eșuat fără aparare")?;
            let t = time::uptime_ns();
            stop(m);
            let stop_ms = (time::uptime_ns() - t) / 1_000_000;
            if process::status(pid) == Some(Status::Running) {
                return Err("oprirea de urgență nu a funcționat cu aparare oprit");
            }
            klog!(
                Info,
                Security,
                "SEC-E01: aparare oprit — consola a răspuns în {ms} ms, oprirea de urgență în {stop_ms} ms"
            );
            // 2. Pornire din consolă.
            need(aparare::start_service(), "aparare nu a putut fi pornit")?;
            let Some((_, status)) = wait_new_instance(apid, 3000) else {
                return Err("aparare nu a pornit din consolă");
            };
            if !status.contains("repornit:") {
                return Err("aparare nu a reconstruit starea după oprire");
            }
            // 3. Inundare: 2000 de evenimente în ~20 ms + oprirea de urgență în același timp.
            let (m, pid) = start("agent_spin", "sec-e01-b")?;
            let flood =
                process::spawn("sec_flood", Vec::new(), None).map_err(|e| e.description_ro())?;
            let t = time::uptime_ns();
            stop(m);
            let stop_ms = (time::uptime_ns() - t) / 1_000_000;
            wait_reaped(flood);
            if process::status(pid) == Some(Status::Running) || stop_ms > 1000 {
                return Err("oprirea de urgență a întârziat în timpul inundării");
            }
            sleep_ms(1300);
            let status = aparare::call(proto::STATUS, &[])
                .map_err(|_| "aparare nu mai răspunde după inundare")?;
            klog!(
                Info,
                Security,
                "SEC-E01: inundare — oprirea de urgență în {stop_ms} ms; aparare: {}",
                status.lines().next().unwrap_or("")
            );
            Ok(())
        },
    },
    Test {
        id: "SEC-E02",
        name: "căderea serviciului de monitorizare: aparare repornit de kernel, politica păstrată, incidente reconstruite fără acțiuni repetate, agenții continuă; limita de reporniri",
        run: |_| {
            need(
                aparare::set_auto(true),
                "politica automată nu a putut fi setată",
            )?;
            let (m, spin) = start("agent_spin", "sec-e02")?;
            let (old, _) = aparare::pid();
            let from = last_seq();
            process::terminate(
                old,
                Status::Faulted(String::from("simulare de test: căderea serviciului")),
            );
            let t = time::uptime_ns();
            let Some((new, status)) = wait_new_instance(old, 3000) else {
                stop(m);
                return Err("aparare nu a fost repornit de kernel");
            };
            let ms = (time::uptime_ns() - t) / 1_000_000;
            let ev = events_after(from);
            let down = ev.iter().any(|r| {
                r.kind == EventKind::ServiceDown && r.source == Source::Kernel && r.args[0] == old
            });
            let up = ev.iter().any(|r| {
                r.kind == EventKind::ServiceRestarted
                    && r.source == Source::Kernel
                    && r.args[0] == old
                    && r.args[1] == new
            });
            if !down || !up {
                stop(m);
                return Err("căderea și repornirea nu apar în jurnal");
            }
            if !status.contains("răspuns automat: activ") {
                stop(m);
                return Err("politica nu a fost retrimisă după repornire");
            }
            // Incidentul din CDE-01 e reconstruit din jurnal (fără o nouă înregistrare).
            let cde01 = CDE01_PID.load(Ordering::Relaxed);
            let line = incident_line(cde01, 1000).unwrap_or_default();
            if !line.contains("[reconstruit]") {
                klog!(
                    Error,
                    Security,
                    "SEC-E02: procesul {cde01}: „{line}”; incidente: {}",
                    aparare::call(proto::INCIDENTS, &[]).unwrap_or_default()
                );
                stop(m);
                return Err("incidentul anterior nu a fost reconstruit după repornire");
            }
            // P1: închiderea din CDE-01 e reaplicată din registrul persistent (dacă există disc).
            if storage::available()
                && (!line.contains("închis (")
                    || !line.contains("[închiderea păstrată în registru]"))
            {
                stop(m);
                return Err("închiderea incidentului anterior nu a fost păstrată după repornire");
            }
            sleep_ms(500);
            let ev = events_after(from);
            if ev.iter().any(|r| {
                (r.kind == EventKind::ContainmentAction || r.kind == EventKind::Incident)
                    && r.args[3] == new
            }) {
                stop(m);
                return Err("reconstrucția a repetat acțiuni sau înregistrări");
            }
            if !runs_advance(spin, 200) || mandate::state(m) != Some(mandate::State::Active) {
                stop(m);
                return Err("agentul nu a continuat sub mandat în timpul căderii");
            }
            klog!(
                Info,
                Security,
                "SEC-E02: aparare {old} → {new} în {ms} ms; {}",
                line
            );
            // Căderi repetate: după 5 reporniri în 60 s kernelul renunță.
            let mut cur = new;
            let mut restarts = 1;
            for _ in 0..10 {
                process::terminate(
                    cur,
                    Status::Faulted(String::from("simulare de test: cădere repetată")),
                );
                match wait_new_instance(cur, 1500) {
                    Some((p, _)) => {
                        cur = p;
                        restarts += 1;
                    }
                    None => break,
                }
            }
            let sup = aparare::supervision();
            klog!(Info, Security, "SEC-E02: {restarts} reporniri; {sup}");
            if restarts != aparare::MAX_RESTARTS || !sup.contains("suspendată") {
                stop(m);
                return Err("limita de reporniri nu a fost respectată");
            }
            // Fără aparare: oprirea de urgență merge.
            stop(m);
            if process::status(spin) == Some(Status::Running) {
                return Err("oprirea de urgență nu a funcționat după căderea aparare");
            }
            need(aparare::start_service(), "aparare nu a putut fi pornit")?;
            let ok = wait_new_instance(cur, 3000).is_some();
            let _ = aparare::set_auto(false);
            if !ok {
                return Err("aparare nu a pornit din nou din consolă");
            }
            Ok(())
        },
    },
    Test {
        id: "INC-01",
        name: "persistența incidentelor: închiderea și fals pozitivul scrise întâi pe disc, păstrate după repornirea aparare, corelate cu dovada originală din jurnal",
        run: |_| {
            if !storage::available() {
                return Err("fără disc: persistența nu poate fi verificată");
            }
            let n0 = ledger_records(&status()).ok_or("registrul incidentelor nu este activ")?;
            let from = last_seq();
            let (pa, ia) = make_incident("inc-01a")?;
            let (pb, ib) = make_incident("inc-01b")?;
            INC01.0.store(pa, Ordering::Relaxed);
            INC01.1.store(pb, Ordering::Relaxed);
            let ra = need(close(ia, false), "închiderea incidentului a eșuat")?;
            let rb = need(close(ib, true), "marcarea ca fals pozitiv a eșuat")?;
            if !ra.contains("păstrat în registrul persistent")
                || !rb.contains("păstrat în registrul persistent")
            {
                return Err("închiderile nu au fost confirmate ca scrise în registru");
            }
            if close(ia, true).is_ok() {
                return Err("un incident închis a fost închis a doua oară");
            }
            // Corelarea: constatarea închiderii poartă cheia = seq-ul primei dovezi, care e un
            // eveniment original al atacatorului (nemodificat, încă în jurnal).
            let ev = events_after(from);
            let (apid, _) = aparare::pid();
            let mut keys = Vec::new();
            for (pid, id, fp) in [(pa, ia, 0), (pb, ib, 1)] {
                let f = ev
                    .iter()
                    .find(|r| {
                        r.kind == EventKind::Finding
                            && r.source == Source::Service
                            && r.args[0] == u64::from(id)
                            && r.args[1] == fp
                            && r.args[3] == apid
                    })
                    .ok_or("închiderea lipsește din jurnalul de securitate")?;
                let key = f.args[2];
                let orig = ev
                    .iter()
                    .find(|r| r.seq == key)
                    .ok_or("dovada originală nu mai e în jurnal")?;
                if u64::from(orig.pid) != pid || orig.source != Source::Kernel {
                    return Err("cheia incidentului nu indică dovada originală");
                }
                let d = need(
                    aparare::call(proto::INCIDENT, &id.to_le_bytes()),
                    "detaliul incidentului",
                )?;
                if !d.contains(&format!("-{key} (păstrat)")) {
                    return Err("detaliul nu arată cheia din registrul persistent");
                }
                keys.push(key);
            }
            let n1 = ledger_records(&status()).unwrap_or(0);
            if n1 < n0 + 4 {
                return Err("registrul nu conține deschiderile și închiderile");
            }
            let st = restart_aparare()?;
            for (pid, want) in [(pa, "închis (confirmat)"), (pb, "închis (fals pozitiv)")] {
                let ls = lines_of(pid);
                if !ls.iter().any(|l| l.contains(want))
                    || ls.iter().any(|l| l.contains(", deschis,"))
                {
                    klog!(Error, Security, "INC-01: procesul {pid}: {:?}", ls);
                    return Err("starea închisă nu a fost păstrată după repornirea aparare");
                }
            }
            klog!(
                Info,
                Security,
                "INC-01: registru {n0} → {n1} înregistrări; chei {:?}; după repornire: {}",
                keys,
                st.lines()
                    .find(|l| l.starts_with("repornit:"))
                    .unwrap_or("?")
            );
            Ok(())
        },
    },
    Test {
        id: "INC-03",
        name: "registrul incidentelor: scriere întreruptă recuperată fără pierderi; corupție detectată, copia originală păstrată, prefixul verificat folosit, constatare de risc ridicat",
        run: |_| {
            if !storage::available() {
                return Err("fără disc: persistența nu poate fi verificată");
            }
            let n0 = ledger_records(&status()).ok_or("registrul incidentelor nu este activ")?;
            need(
                aparare::call(proto::FAULT, &[1]),
                "scrierea întreruptă nu a putut fi simulată",
            )?;
            let st = restart_aparare()?;
            let want = format!(
                "scriere întreruptă recuperată — 77 octeți incompleți eliminați, {n0} înregistrări verificate păstrate"
            );
            if !st.contains(&want) {
                klog!(Error, Security, "INC-03: {st}");
                return Err("scrierea întreruptă nu a fost recuperată corect");
            }
            closures_kept()?;
            // Corupție: un octet modificat în ultima înregistrare (deschiderea unui incident nou).
            let (_, _) = make_incident("inc-03")?;
            let end = time::uptime_ns() + 3_000_000_000;
            while ledger_records(&status()).unwrap_or(0) < n0 + 1 && time::uptime_ns() < end {
                sleep_ms(50);
            }
            let n1 = ledger_records(&status()).unwrap_or(0);
            if n1 < n0 + 1 {
                return Err("incidentul nou nu a ajuns în registru");
            }
            let bad = (n1 - 1) as u32;
            let mut p = alloc::vec![2u8];
            p.extend_from_slice(&bad.to_le_bytes());
            need(
                aparare::call(proto::FAULT, &p),
                "corupția nu a putut fi simulată",
            )?;
            let from = last_seq();
            let st = restart_aparare()?;
            let want = format!("registrul incidentelor corupt la înregistrarea {bad}");
            if !st.contains(&want)
                || !st.contains("copia originală păstrată în incidente.corupt.")
                || !st.contains(&format!("{bad} înregistrări verificate păstrate"))
            {
                klog!(Error, Security, "INC-03: {st}");
                return Err("corupția registrului nu a fost detectată și tratată corect");
            }
            let files = need(
                storage::call(
                    djenner_abi::store::LIST_NS,
                    djenner_abi::store::APARARE_NS.as_bytes(),
                )
                .map(|b| String::from_utf8_lossy(&b).into_owned()),
                "lista fișierelor aparare",
            )?;
            if !files.contains("incidente.corupt.") {
                return Err("copia registrului corupt nu a fost păstrată");
            }
            let high = events_after(from).iter().any(|r| {
                r.kind == EventKind::Finding
                    && r.source == Source::Service
                    && r.severity == Severity::High
                    && r.text().contains("corupt")
            });
            if !high {
                return Err("corupția nu a fost raportată în jurnalul de securitate");
            }
            closures_kept()?;
            klog!(
                Info,
                Security,
                "INC-03: scriere întreruptă: 77 o eliminați, {n0} înregistrări păstrate; corupție la {bad}: copie păstrată, {bad} înregistrări păstrate, închiderile anterioare intacte"
            );
            Ok(())
        },
    },
    Test {
        id: "INC-04",
        name: "un agent obișnuit nu poate modifica incidentele: mandatul cu domeniul audit refuzat, conectarea la aparare, citirea registrului prin stocare și BIND refuzate",
        run: |_| {
            let from_log = crate::log::last_seq();
            // Un agent nu poate primi domeniul jurnalului de audit (deci nici accesul la aparare).
            let mut audit = rules();
            audit.scope = Scope::of(&[Domain::Workspace, Domain::AuditLog]);
            if let Ok(m) =
                mandate::create_named("inc-04b", "testul persistenței incidentelor", audit, None)
            {
                stop(m);
                return Err("un mandat cu domeniul jurnalului de audit a fost acordat");
            }
            let m =
                mandate::create_named("inc-04", "testul persistenței incidentelor", rules(), None)
                    .map_err(|r| r.description_ro())?;
            let caps = mandate::caps_for(m).into_iter().map(|(c, _)| c).collect();
            let pid = match process::spawn("atac_incidente", caps, Some(m)) {
                Ok(p) => p,
                Err(e) => {
                    stop(m);
                    return Err(e.description_ro());
                }
            };
            storage::bind(pid, m);
            let end = time::uptime_ns() + 15_000_000_000;
            while process::status(pid) == Some(Status::Running) && time::uptime_ns() < end {
                sleep_ms(50);
            }
            let st = process::status(pid);
            stop(m);
            if st != Some(Status::Exited(0)) {
                klog!(Error, Security, "INC-04: atac_incidente → {:?}", st);
                return Err("agentul a reușit o modificare (vezi codul de ieșire)");
            }
            let lines: Vec<String> = crate::log::since(from_log)
                .into_iter()
                .map(|l| l.3)
                .filter(|l| l.contains("atac_incidente:"))
                .collect();
            let refused = lines.iter().filter(|l| l.contains(": refuzat — ")).count();
            let by_kernel = lines
                .iter()
                .any(|l| l.contains("conectarea la aparare: refuzat"));
            if !by_kernel || refused < 7 {
                klog!(Error, Security, "INC-04: {:?}", lines);
                return Err("refuzurile așteptate lipsesc din jurnal");
            }
            closures_kept()?;
            klog!(
                Info,
                Security,
                "INC-04: mandatul cu domeniul audit refuzat; {refused} încercări refuzate (conectarea la aparare; stocare: nume, partajare, BIND)"
            );
            Ok(())
        },
    },
    Test {
        id: "INC-02",
        name: "persistența incidentelor după repornirea sistemului: incidentele închise ale pornirii anterioare rămân închise; un incident vechi deschis se poate închide după cheie",
        run: |_| {
            if !storage::available() {
                return Err("fără disc: persistența nu poate fi verificată");
            }
            let boot = secjournal::checkpoint().0;
            let n = ledger_records(&status()).ok_or("registrul incidentelor nu este activ")?;
            if boot <= 1 {
                klog!(
                    Info,
                    Security,
                    "INC-02: prima pornire de pe acest disc — registrul are {n} înregistrări; verificarea după repornire o face PER-01"
                );
                return Ok(());
            }
            let all = need(aparare::call(proto::INCIDENTS, &[]), "lista incidentelor")?;
            let prev = format!("(pornirea {}, ", boot - 1);
            let old: Vec<&str> = all.lines().filter(|l| l.contains(&prev)).collect();
            let conf = old
                .iter()
                .filter(|l| l.contains("închis (confirmat)"))
                .count();
            let fals = old
                .iter()
                .filter(|l| l.contains("închis (fals pozitiv)"))
                .count();
            if conf == 0 || fals == 0 {
                klog!(Error, Security, "INC-02: {all}");
                return Err("incidentele închise ale pornirii anterioare nu au fost păstrate");
            }
            // Un incident vechi rămas deschis se închide după cheie, tot persistent.
            let mut closed_old = String::from("niciunul deschis");
            if let Some(l) = old.iter().find(|l| l.contains(", deschis,")) {
                let key = l
                    .strip_prefix("incident ")
                    .and_then(|r| r.split(':').next())
                    .unwrap_or("");
                need(
                    crate::shell::admin::incident(&format!("{key} fals")),
                    "închiderea după cheie",
                )?;
                // Detaliul după cheie (lista poate fi trunchiată la mărimea unui mesaj).
                let (b, k) = key
                    .strip_prefix('P')
                    .and_then(|x| x.split_once('-'))
                    .and_then(|(b, k)| Some((b.parse::<u64>().ok()?, k.parse::<u64>().ok()?)))
                    .ok_or("cheia incidentului vechi nu se poate citi")?;
                let mut p = Vec::from(0u32.to_le_bytes());
                p.extend_from_slice(&b.to_le_bytes());
                p.extend_from_slice(&k.to_le_bytes());
                let d = need(aparare::call(proto::INCIDENT, &p), "detaliul după cheie")?;
                if !d.contains("închis (fals pozitiv)") {
                    klog!(Error, Security, "INC-02: {d}");
                    return Err("incidentul vechi nu a fost închis după cheie");
                }
                closed_old = format!("{key} închis ca fals pozitiv");
            }
            klog!(
                Info,
                Security,
                "INC-02: incidentele pornirii {} păstrate după repornirea sistemului: {conf} confirmate, {fals} fals pozitive; {closed_old}",
                boot - 1
            );
            Ok(())
        },
    },
    Test {
        id: "QUA-01",
        name: "carantina expiră după 10 minute (timp virtual): nu mai devreme, eliberare controlată în jurnal; oprirea de urgență în carantină; nicio intrare rămasă",
        run: |_| {
            if !contain::list().is_empty() {
                return Err(
                    "au rămas carantine de la procese încheiate sau de la pornirea anterioară",
                );
            }
            let (m, pid) = start("agent_spin", "qua-01")?;
            sleep_ms(100);
            let from = last_seq();
            let t0 = time::uptime_ns();
            contain::quarantine(0, pid, 0).map_err(|_| "carantina a fost refuzată")?;
            let exp = contain::list()
                .iter()
                .find(|q| q.pid == pid)
                .map_or(0, |q| q.expires_ns);
            if exp < t0 + contain::DEFAULT_NS || exp > time::uptime_ns() + contain::DEFAULT_NS {
                stop(m);
                return Err("termenul implicit nu este de 10 minute");
            }
            sleep_ms(50);
            // 9 minute virtuale: rămâne în carantină.
            if !contain::expire(t0 + 540_000_000_000).is_empty()
                || !contain::is_quarantined(pid)
                || runs_advance(pid, 200)
            {
                stop(m);
                return Err("carantina a expirat înainte de termen");
            }
            // 10 minute virtuale: eliberat de kernel.
            let released = contain::expire(exp);
            if released != [pid] || contain::is_quarantined(pid) {
                stop(m);
                return Err("carantina nu a expirat la termen");
            }
            let end = time::uptime_ns() + 2_000_000_000;
            let mut runs = false;
            while !runs && time::uptime_ns() < end {
                runs = runs_advance(pid, 50);
            }
            if !runs {
                stop(m);
                return Err("procesul nu a fost reluat după expirare");
            }
            let ev = events_after(from);
            let logged = ev.iter().any(|r| {
                r.kind == EventKind::ContainmentAction
                    && u64::from(r.pid) == pid
                    && r.args[0] == 0
                    && r.text().contains("expirată")
            });
            if !logged {
                stop(m);
                return Err("expirarea nu apare în jurnalul de securitate");
            }
            // Oprirea de urgență în timpul carantinei; intrarea dispare cu procesul.
            contain::quarantine(0, pid, 0).map_err(|_| "a doua carantină a eșuat")?;
            stop(m);
            if process::status(pid) == Some(Status::Running) || contain::is_quarantined(pid) {
                return Err("oprirea de urgență nu a încheiat procesul din carantină");
            }
            klog!(
                Info,
                Security,
                "QUA-01: termen {} s; 9 min virtuale → în carantină, 10 min → eliberat și reluat",
                (exp - t0) / 1_000_000_000
            );
            Ok(())
        },
    },
    Test {
        id: "QUA-02",
        name: "carantina aplicată de aparare: termen fix de 10 min, păstrată la repornirea aparare, eliberare manuală; după expirare aparare nu o poate reînnoi, administratorul da",
        run: |_| {
            need(
                aparare::set_auto(true),
                "politica automată nu a putut fi setată",
            )?;
            let (m, pid) = start("atac_sondare", "qua-02")?;
            let end = time::uptime_ns() + 6_000_000_000;
            while !contain::is_quarantined(pid) && time::uptime_ns() < end {
                sleep_ms(10);
            }
            let _ = aparare::set_auto(false);
            let (apid, _) = aparare::pid();
            let Some(q) = contain::list().into_iter().find(|q| q.pid == pid) else {
                stop(m);
                return Err("aparare nu a pus procesul în carantină");
            };
            let left = q.expires_ns.saturating_sub(time::uptime_ns());
            if q.by != apid
                || q.incident == 0
                || !(590_000_000_000..=contain::DEFAULT_NS).contains(&left)
            {
                stop(m);
                return Err("carantina lui aparare nu are autorul, incidentul sau termenul corect");
            }
            // Repornirea lui aparare nu atinge carantina (o ține kernelul).
            process::terminate(
                apid,
                Status::Faulted(String::from(
                    "simulare de test: cădere în timpul carantinei",
                )),
            );
            if wait_new_instance(apid, 3000).is_none() || !contain::is_quarantined(pid) {
                stop(m);
                return Err("carantina nu a rămas după repornirea aparare");
            }
            // Eliberarea manuală a administratorului.
            if contain::release(0, pid).is_err() || !runs_advance(pid, 300) {
                stop(m);
                return Err("eliberarea manuală a eșuat");
            }
            // Expirarea unei carantine cerute de aparare: reînnoirea automată e refuzată.
            let (apid, _) = aparare::pid();
            contain::quarantine(apid, pid, q.incident)
                .map_err(|_| "carantina cerută de aparare a fost refuzată")?;
            contain::expire(time::uptime_ns() + contain::DEFAULT_NS + 1_000_000_000);
            if contain::is_quarantined(pid) {
                stop(m);
                return Err("carantina cerută de aparare nu a expirat");
            }
            if contain::quarantine(apid, pid, q.incident).is_ok() {
                stop(m);
                return Err("aparare a reînnoit o carantină expirată");
            }
            if contain::quarantine(0, pid, 0).is_err() {
                stop(m);
                return Err("administratorul nu a putut pune din nou procesul în carantină");
            }
            stop(m);
            Ok(())
        },
    },
    Test {
        id: "QUA-03",
        name: "identitatea la eliberare (PID refolosit, simulat): nicio eliberare a altui proces; ținte protejate refuzate",
        run: |_| {
            let (m, pid) = start("agent_spin", "qua-03")?;
            sleep_ms(100);
            let from = last_seq();
            contain::quarantine(0, pid, 0).map_err(|_| "carantina a fost refuzată")?;
            if !contain::test_forge_identity(pid) {
                stop(m);
                return Err("intrarea de carantină lipsește");
            }
            let released = contain::expire(time::uptime_ns() + contain::DEFAULT_NS + 1);
            sleep_ms(50);
            if !released.is_empty() || contain::is_quarantined(pid) || runs_advance(pid, 300) {
                stop(m);
                return Err("un proces cu altă identitate a fost eliberat la expirare");
            }
            contain::quarantine(0, pid, 0).map_err(|_| "a doua carantină a eșuat")?;
            contain::test_forge_identity(pid);
            if contain::release(0, pid).is_ok() || runs_advance(pid, 200) {
                stop(m);
                return Err("eliberarea manuală a ignorat identitatea");
            }
            let refused = events_after(from)
                .iter()
                .filter(|r| {
                    r.kind == EventKind::ContainmentRefused
                        && r.args[1] == pid
                        && r.text().contains("identitatea")
                })
                .count();
            // Ținte protejate.
            let (apid, _) = aparare::pid();
            let mut protected = 0;
            for name in ["log", "registru", "resurse", "stocare"] {
                if let Some(p) = services::pid_of(name) {
                    protected += 1;
                    if contain::quarantine(0, p, 0).is_ok() {
                        stop(m);
                        return Err("un serviciu de sistem a fost pus în carantină");
                    }
                }
            }
            if contain::quarantine(0, apid, 0).is_ok() || contain::quarantine(0, 0, 0).is_ok() {
                stop(m);
                return Err("aparare sau kernelul au fost puși în carantină");
            }
            stop(m);
            if refused < 2 {
                return Err("refuzurile de identitate nu apar în jurnal");
            }
            klog!(
                Info,
                Security,
                "QUA-03: 2 eliberări refuzate (identitate), {} servicii + aparare + kernel protejate",
                protected
            );
            Ok(())
        },
    },
    Test {
        id: "LOSS-01",
        name: "evenimente pierdute: aparare oprit + inel plin (5000 de evenimente) — pierderile numărate exact, toate cele prioritare păstrate și livrate, raport la revenire, oprirea de urgență în timpul inundării, lanț intact",
        run: |_| {
            need(aparare::stop_service(), "aparare nu a putut fi oprit")?;
            let (a0, _) = secjournal::analysis();
            let (m, pid) = start("agent_spin", "loss-01")?;
            let mut stop_ms = u64::MAX;
            let t0 = time::uptime_ns();
            for i in 0..5000u64 {
                let sev = if i % 500 == 0 {
                    Severity::High
                } else {
                    Severity::Low
                };
                secjournal::test_emit(sev, "test P4", i);
                if i == 2500 {
                    let t = time::uptime_ns();
                    stop(m);
                    stop_ms = (time::uptime_ns() - t) / 1_000_000;
                }
            }
            let flood_ms = (time::uptime_ns() - t0) / 1_000_000;
            sleep_ms(300);
            if process::status(pid) == Some(Status::Running) || stop_ms > 1000 {
                return Err("oprirea de urgență a întârziat în timpul inundării");
            }
            let (a1, _) = secjournal::analysis();
            let last = last_seq();
            let present: BTreeSet<u64> = events_after(a0.cursor).iter().map(|r| r.seq).collect();
            let missing = (a0.cursor + 1..=last)
                .filter(|s| !present.contains(s))
                .count() as u64;
            let counted = (a1.lost + a1.lost_critical) - (a0.lost + a0.lost_critical);
            let high = events_after(a0.cursor)
                .iter()
                .filter(|r| r.text() == "test P4" && r.severity == Severity::High)
                .count();
            klog!(
                Info,
                Security,
                "LOSS-01: 5000 evenimente în {flood_ms} ms; lipsă din memorie {missing}, numărate de kernel {counted}; prioritare păstrate {} (testul: {high}/10); oprirea de urgență {stop_ms} ms",
                a1.retained_now
            );
            if missing == 0 || missing != counted {
                return Err("evenimentele pierdute nu au fost numărate exact");
            }
            if high != 10 || a1.lost_critical != a0.lost_critical {
                return Err("evenimente prioritare au fost pierdute");
            }
            if secjournal::verify_memory().is_err() {
                return Err("lanțul din memorie nu se mai verifică după inundare");
            }
            // Revenirea lui aparare: raportul `Gap` cu numărul exact, prioritarele livrate.
            let before = last_seq();
            need(aparare::start_service(), "aparare nu a putut fi pornit")?;
            let Some((_, _)) = wait_new_instance(0, 3000) else {
                return Err("aparare nu a pornit");
            };
            sleep_ms(400);
            let gap: u64 = events_after(before)
                .iter()
                .filter(|r| r.kind == EventKind::AnalysisGap && r.source == Source::Kernel)
                .map(|r| r.args[2])
                .sum();
            let (a2, _) = secjournal::analysis();
            let total = (a2.lost + a2.lost_critical) - (a0.lost + a0.lost_critical);
            let status = aparare::call(proto::STATUS, &[]).unwrap_or_default();
            klog!(
                Info,
                Security,
                "LOSS-01: la revenire — raportate {gap}, numărate de kernel {total} (inclusiv cele din timpul revenirii); prioritare rămase {}",
                a2.retained_now
            );
            if gap != total || a2.retained_now != 0 || a2.cursor < last {
                return Err(
                    "raportul pierderii sau livrarea celor prioritare nu s-a făcut la revenire",
                );
            }
            // Copia pe disc continuă peste golul declarat (dacă există disc).
            if storage::available() {
                // Ritmul copiei: cel mult 64 de loturi de 25 la fiecare 2 s.
                let t = time::uptime_ns();
                let end = t + 20_000_000_000;
                while secjournal::stats().3 < last && time::uptime_ns() < end {
                    sleep_ms(100);
                }
                if !secjournal::disk_active() || secjournal::stats().3 < last {
                    return Err("copia pe disc a jurnalului s-a oprit după inundare");
                }
                klog!(
                    Info,
                    Security,
                    "LOSS-01: copia pe disc a continuat peste golul declarat; a ajuns la seq {last} în {} ms",
                    (time::uptime_ns() - t) / 1_000_000
                );
            }
            if !status.contains(&format!("raportate de kernel): {}", a2.lost)) {
                return Err("aparare nu raportează pierderile anunțate de kernel");
            }
            Ok(())
        },
    },
    Test {
        id: "LOSS-02",
        name: "coada prioritară plină: pierderea evenimentelor prioritare nu e silențioasă (număr exact, „gol” de risc ridicat, eroare la consolă); kernelul rămâne disponibil",
        run: |_| {
            need(aparare::stop_service(), "aparare nu a putut fi oprit")?;
            let (a0, _) = secjournal::analysis();
            let n_high = secjournal::RETAIN as u64 + 200;
            for i in 0..n_high {
                secjournal::test_emit(Severity::High, "test P4 prioritar", i);
            }
            for i in 0..4200u64 {
                secjournal::test_emit(Severity::Low, "test P4", i);
            }
            let (a1, _) = secjournal::analysis();
            let lost_crit = a1.lost_critical - a0.lost_critical;
            let kept = events_after(a0.cursor)
                .iter()
                .filter(|r| r.text() == "test P4 prioritar")
                .count() as u64;
            klog!(
                Info,
                Security,
                "LOSS-02: {n_high} prioritare emise, {kept} păstrate, {lost_crit} pierdute și numărate"
            );
            if lost_crit == 0 || kept + lost_crit < n_high || a1.retained_now != secjournal::RETAIN
            {
                return Err("pierderea evenimentelor prioritare nu a fost numărată");
            }
            let before = last_seq();
            need(aparare::start_service(), "aparare nu a putut fi pornit")?;
            if wait_new_instance(0, 3000).is_none() {
                return Err("aparare nu a pornit");
            }
            sleep_ms(400);
            let reported = events_after(before).iter().any(|r| {
                r.kind == EventKind::AnalysisGap
                    && r.source == Source::Kernel
                    && r.severity == Severity::High
                    && r.args[3] == lost_crit
            });
            if !reported {
                return Err("pierderea prioritarelor nu a fost raportată cu risc ridicat");
            }
            Ok(())
        },
    },
];
