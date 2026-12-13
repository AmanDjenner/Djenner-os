//! Testele v0.5 ale fundației Cyber Defense Engine (T3, ADR-0012, docs/security/TEST_PLAN.md):
//! jurnalul de securitate structurat, integritatea lui, tentativele de falsificare (G1, G2),
//! evenimentele de la punctele de decizie, limitarea inundării, izolarea reversibilă și
//! independența opririi de urgență.

use crate::cap::Cap;
use crate::process::{self, Status};
use crate::tests::Test;
use crate::usertests::{sleep_ms, wait, wait_reaped};
use crate::{contain, klog, log, mandate, scheduler, secjournal, services, storage, time};
use alloc::vec::Vec;
use djenner_abi::cap::{ObjectKind, Rights, service_object};
use djenner_abi::log::LogLevel;
use djenner_abi::mandate::{Domain, Limits, Mandate, Mode, Scope};
use djenner_abi::secev::{EventKind, RECORD_SIZE, SecRecord, Severity, Source};
use djenner_sec::chain::{self, Start};

fn rules(domains: &[Domain]) -> Mandate {
    Mandate {
        mode: Mode::Autonomous,
        scope: Scope::of(domains),
        irreversible: Scope::EMPTY,
        limits: Limits {
            max_actions: 50,
            max_duration_s: 120,
            max_memory_mib: 8,
            max_processes: 2,
        },
    }
}

/// Evenimentele de securitate cu `seq > after`.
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

fn stop(m: u64) {
    let members = mandate::info(m).map(|i| i.members).unwrap_or_default();
    mandate::stop(m, "sfârșitul testului");
    for p in members {
        wait_reaped(p);
    }
}

fn dir() -> Cap {
    Cap::new(ObjectKind::Service, service_object::DIRECTORY, Rights::READ)
}

pub static TESTS: &[Test] = &[
    Test {
        id: "SEC-01",
        name: "jurnal de securitate structurat: înregistrări de 160 o, pornire legată de disc, lanț valid, sigiliu pe serial",
        run: |_| {
            let (boot, seq, head) = secjournal::checkpoint();
            if seq == 0 {
                return Err("jurnalul de securitate nu a pornit");
            }
            let all = secjournal::read(0, 8);
            let first = SecRecord::decode(all.first().ok_or("jurnal gol")?)
                .map_err(|_| "prima înregistrare e invalidă")?;
            if first.kind != EventKind::Boot || first.seq != 1 || first.args[0] != boot {
                return Err("prima înregistrare nu este „pornire” cu numărul pornirii");
            }
            if storage::available() && boot == 0 {
                return Err("cu disc, pornirea trebuie numerotată de stocare");
            }
            let (n, s) = secjournal::verify_memory().map_err(|_| "lanțul din memorie e rupt")?;
            klog!(
                Info,
                Security,
                "SEC-01: pornirea {boot}, {n} înregistrări în memorie, seq {s}, capăt {}",
                secjournal::short(&head)
            );
            let from = log::last_seq();
            let (_, sseq, shead) = secjournal::seal("testul SEC-01");
            let want = alloc::format!(
                "SIGILIU pornire={boot} seq={sseq} hash={}",
                secjournal::full(&shead)
            );
            if !log::since(from).iter().any(|l| l.3.contains(&want)) {
                return Err("sigiliul nu a fost scris pe serial");
            }
            // Sigiliul e el însuși o înregistrare a lanțului.
            let after = events_after(sseq);
            if !after
                .iter()
                .any(|r| r.kind == EventKind::Checkpoint && r.args[0] == sseq)
            {
                return Err("sigiliul nu apare ca înregistrare „sigiliu”");
            }
            Ok(())
        },
    },
    Test {
        id: "SEC-02",
        name: "evenimente la punctele de decizie: proces pornit/încheiat, refuz de mandat, syscall necunoscut — cu PID și mandat puse de kernel",
        run: |_| {
            let from = last_seq();
            let m = mandate::create_named("sec-02", "sec-02", rules(&[Domain::Workspace]), None)
                .map_err(|r| r.description_ro())?;
            // `agent_ostil` încearcă acțiuni în afara mandatului; `badsys` apeluri nealocate.
            let pid = process::spawn("agent_ostil", alloc::vec![dir()], Some(m))
                .map_err(|e| e.description_ro())?;
            let _ = wait(pid, 10_000);
            wait_reaped(pid);
            stop(m);
            let bad = process::spawn("badsys", Vec::new(), None).map_err(|e| e.description_ro())?;
            let _ = wait(bad, 5000);
            wait_reaped(bad);
            let ev = events_after(from);
            let has = |k: EventKind, p: u64, mm: u64| {
                ev.iter()
                    .any(|r| r.kind == k && u64::from(r.pid) == p && r.mandate == mm)
            };
            if !has(EventKind::ProcSpawn, pid, m) {
                return Err("pornirea agentului nu apare în jurnalul de securitate");
            }
            if !ev.iter().any(|r| {
                r.kind == EventKind::MandateRefused && u64::from(r.pid) == pid && r.mandate == m
            }) && !ev
                .iter()
                .any(|r| u64::from(r.pid) == pid && r.kind == EventKind::CapDenied)
            {
                return Err("refuzurile agentului ostil nu apar (cu PID și mandat)");
            }
            if !ev.iter().any(|r| {
                u64::from(r.pid) == pid
                    && matches!(r.kind, EventKind::ProcExit | EventKind::ProcFault)
            }) {
                return Err("încheierea agentului nu apare");
            }
            if !ev
                .iter()
                .any(|r| r.kind == EventKind::SyscallUnknown && u64::from(r.pid) == bad)
            {
                return Err("syscall-urile necunoscute nu apar");
            }
            // Fiecare eveniment de tip rezervat kernelului are sursa „kernel”. Din etapa E,
            // în aceeași fereastră pot apărea constatări ale serviciilor (ex. incidentul deschis
            // de `aparare` despre agentul ostil): acceptate doar pentru tipurile care se pot
            // adăuga, doar de la un serviciu de sistem (fără mandat), niciodată de la procesele
            // testate.
            for r in &ev {
                match r.source {
                    Source::Kernel => {}
                    Source::Service => {
                        let author = r.args[3];
                        if !r.kind.appendable()
                            || author == pid
                            || author == bad
                            || process::mandate_of(author).is_some()
                        {
                            return Err("un eveniment de kernel are altă sursă");
                        }
                    }
                }
            }
            Ok(())
        },
    },
    Test {
        id: "SEC-03",
        name: "tentative de falsificare: G1 (linie nouă), G2 (nivel „Eroare” al unui agent), SecRead/SecAppend/Contain fără drept, syscall 0x8A",
        run: |_| {
            let from_seq = last_seq();
            let from_log = log::last_seq();
            let m = mandate::create_named("sec-03", "sec-03", rules(&[Domain::Workspace]), None)
                .map_err(|r| r.description_ro())?;
            let pid = process::spawn("sec_test", alloc::vec![dir()], Some(m))
                .map_err(|e| e.description_ro())?;
            let st = wait(pid, 10_000);
            wait_reaped(pid);
            stop(m);
            match st {
                Some(Status::Exited(0)) => {}
                Some(Status::Exited(n)) => {
                    klog!(Error, Security, "SEC-03: {n} operații interzise au reușit");
                    return Err(
                        "un agent a citit/scris jurnalul de securitate sau a izolat un proces",
                    );
                }
                _ => return Err("sec_test nu s-a terminat normal"),
            }
            let lines = log::since(from_log);
            if lines
                .iter()
                .any(|l| l.3.starts_with("[    0.000]") || l.3.starts_with("SIGILIU fals"))
            {
                return Err("G1: un agent a creat o linie separată în jurnal");
            }
            let g2 = lines
                .iter()
                .find(|l| l.3.contains("SEC-G2 eroare falsă"))
                .ok_or("linia G2 lipsește")?;
            if g2.2 != LogLevel::Warn {
                return Err("G2: un agent a scris la nivelul „Eroare”");
            }
            let ev = events_after(from_seq);
            let count = |k: EventKind| {
                ev.iter()
                    .filter(|r| r.kind == k && u64::from(r.pid) == pid)
                    .count()
            };
            if count(EventKind::LogForgery) == 0 || count(EventKind::LogLevelCapped) == 0 {
                return Err("tentativele G1/G2 nu apar în jurnalul de securitate");
            }
            if count(EventKind::CapDenied) < 12 || count(EventKind::SyscallUnknown) == 0 {
                return Err("apelurile refuzate nu apar toate în jurnalul de securitate");
            }
            // Agentul nu a reușit să adauge nimic: nicio constatare cu sursa „serviciu”.
            if ev
                .iter()
                .any(|r| r.source == Source::Service && r.text() == "fals")
            {
                return Err("un agent a adăugat o constatare");
            }
            Ok(())
        },
    },
    Test {
        id: "SEC-04",
        name: "un agent nu poate obține sau folosi jurnalul de audit, nici chiar cu o capabilitate strecurată artificial",
        run: |_| {
            let m = mandate::create_named(
                "sec-04",
                "sec-04",
                rules(&[Domain::Workspace, Domain::Services]),
                None,
            )
            .map_err(|r| r.description_ro())?;
            if mandate::caps_for(m).iter().any(|(c, _)| {
                matches!(
                    c.kind,
                    ObjectKind::AuditLog | ObjectKind::Containment | ObjectKind::Device
                )
            }) {
                stop(m);
                return Err("mandatul generează capabilități de audit/izolare/dispozitiv");
            }
            // Capabilitate `AuditLog` (citire + adăugare) pusă direct la handle-ul 2 (simularea
            // unei scurgeri): `SecAppend` tot e refuzat unui proces cu mandat.
            let leak = Cap::new(ObjectKind::AuditLog, 0, Rights::READ | Rights::APPEND);
            let from = last_seq();
            let pid = process::spawn("sec_test", alloc::vec![dir(), leak], Some(m))
                .map_err(|e| e.description_ro())?;
            let st = wait(pid, 10_000);
            wait_reaped(pid);
            stop(m);
            // Kernelul refuză orice operație pe jurnal unui proces cu mandat, chiar dacă
            // deține capabilitatea (domeniul „audit” e protejat, ADR-0007).
            if st != Some(Status::Exited(0)) {
                klog!(Error, Security, "SEC-04: stare {:?}", st);
                return Err(
                    "un agent a folosit jurnalul de securitate cu o capabilitate strecurată",
                );
            }
            if events_after(from)
                .iter()
                .any(|r| r.source == Source::Service && r.args[3] == pid)
            {
                return Err("agentul a adăugat o constatare în jurnal");
            }
            Ok(())
        },
    },
    Test {
        id: "SEC-05",
        name: "integritate: orice modificare a lanțului e detectată; copia de pe disc continuă lanțul și se verifică",
        run: |_| {
            let recs = secjournal::read(0, 4096);
            let mut data = Vec::with_capacity(recs.len() * RECORD_SIZE);
            for r in &recs {
                data.extend_from_slice(r);
            }
            if data.len() < 4 * RECORD_SIZE {
                return Err("prea puține înregistrări pentru test");
            }
            let first = SecRecord::decode(&data[..RECORD_SIZE]).map_err(|_| "invalid")?;
            // Memoria începe cu înregistrarea `pornire` (seq 1), legată de capătul de pe disc.
            if first.seq != 1 {
                return Err("înregistrarea de pornire a ieșit deja din memorie");
            }
            let start = Start::File(secjournal::genesis_prev());
            chain::verify(&data, start).map_err(|_| "lanțul din memorie nu se verifică")?;
            for off in [RECORD_SIZE + 70, 2 * RECORD_SIZE + 3, 2 * RECORD_SIZE + 140] {
                let mut t = data.clone();
                t[off] ^= 0x20;
                if chain::verify(&t, start).is_ok() {
                    return Err("o modificare a lanțului nu a fost detectată");
                }
            }
            if storage::available() {
                storage::flush_security();
                if secjournal::stats().3 == 0 {
                    return Err("nicio înregistrare de securitate nu a ajuns pe disc");
                }
                let rep = services::call_bytes("stocare", djenner_abi::store::VERIFY, &[])
                    .map_err(|_| "verificarea stocării a eșuat")?;
                let rep = alloc::string::String::from_utf8_lossy(&rep).into_owned();
                let line = rep
                    .lines()
                    .find(|l| l.starts_with("jurnal de securitate:") && !l.contains("ruptură"))
                    .ok_or("raportul nu conține jurnalul de securitate")?;
                klog!(Info, Security, "SEC-05: {line}");
                if !line.contains("lanț verificat") {
                    return Err("copia de pe disc a jurnalului de securitate nu se verifică");
                }
            }
            Ok(())
        },
    },
    Test {
        id: "SEC-06",
        name: "inundarea magistralei: evenimentele unui proces sunt limitate (50/s), surplusul devine „inundare”, kernelul rămâne disponibil",
        run: |_| {
            let from = last_seq();
            let t0 = time::uptime_ns();
            let pid =
                process::spawn("sec_flood", Vec::new(), None).map_err(|e| e.description_ro())?;
            let st = wait(pid, 20_000);
            wait_reaped(pid);
            if st != Some(Status::Exited(0)) {
                return Err("sec_flood nu s-a terminat normal");
            }
            let ms = (time::uptime_ns() - t0) / 1_000_000;
            sleep_ms(1300); // agregarea se face de sec-paznic la schimbarea secundei
            let ev = events_after(from);
            let denied = ev
                .iter()
                .filter(|r| u64::from(r.pid) == pid && r.kind == EventKind::CapDenied)
                .count();
            let flood: u64 = ev
                .iter()
                .filter(|r| u64::from(r.pid) == pid && r.kind == EventKind::Flood)
                .map(|r| r.args[0])
                .sum();
            klog!(
                Info,
                Security,
                "SEC-06: 2000 apeluri refuzate în {ms} ms → {denied} evenimente individuale + {flood} agregate"
            );
            if flood == 0 || denied > 400 {
                return Err("evenimentele procesului nu au fost limitate");
            }
            if denied as u64 + flood != 2000 {
                return Err("evenimente pierdute fără numărare");
            }
            if !ev
                .iter()
                .any(|r| r.kind == EventKind::Flood && r.severity == Severity::High)
            {
                return Err("inundarea nu e marcată cu risc ridicat");
            }
            Ok(())
        },
    },
    Test {
        id: "SEC-07",
        name: "izolare reversibilă: carantina oprește agentul și îl reia; ținte protejate refuzate; oprirea de urgență merge peste carantină",
        run: |_| {
            let m = mandate::create_named("sec-07", "sec-07", rules(&[Domain::Workspace]), None)
                .map_err(|r| r.description_ro())?;
            let pid = process::spawn("agent_spin", Vec::new(), Some(m))
                .map_err(|e| e.description_ro())?;
            sleep_ms(100);
            let from = last_seq();
            contain::quarantine(0, pid, 0).map_err(|_| "carantina a fost refuzată")?;
            sleep_ms(50);
            let before = scheduler::runs_of(pid).unwrap_or(0);
            sleep_ms(300);
            if scheduler::runs_of(pid).unwrap_or(0) != before {
                stop(m);
                return Err("procesul în carantină a primit procesor");
            }
            // Reluarea mandatului nu scoate procesul din carantină.
            let _ = mandate::pause(m);
            let _ = mandate::resume(m);
            sleep_ms(200);
            if scheduler::runs_of(pid).unwrap_or(0) != before {
                stop(m);
                return Err("reluarea mandatului a scos procesul din carantină");
            }
            contain::release(0, pid).map_err(|_| "eliberarea a eșuat")?;
            let end = time::uptime_ns() + 2_000_000_000;
            while scheduler::runs_of(pid).unwrap_or(0) == before && time::uptime_ns() < end {
                sleep_ms(20);
            }
            if scheduler::runs_of(pid).unwrap_or(0) == before {
                stop(m);
                return Err("procesul eliberat nu a fost reluat");
            }
            // Ținte protejate: un serviciu de sistem, un fir al kernelului, un PID inexistent.
            let log_pid = services::pid_of("log").ok_or("serviciul log lipsește")?;
            for t in [log_pid, 0, 1, 999_999] {
                if contain::quarantine(0, t, 0).is_ok() {
                    stop(m);
                    return Err("o țintă protejată a fost pusă în carantină");
                }
            }
            // Oprirea de urgență funcționează și pe un proces în carantină.
            contain::quarantine(0, pid, 0).map_err(|_| "a doua carantină a eșuat")?;
            stop(m);
            if process::status(pid) == Some(Status::Running) {
                return Err("oprirea de urgență nu a oprit procesul din carantină");
            }
            let ev = events_after(from);
            if ev
                .iter()
                .filter(|r| r.kind == EventKind::ContainmentAction)
                .count()
                < 3
                || ev
                    .iter()
                    .filter(|r| r.kind == EventKind::ContainmentRefused)
                    .count()
                    < 4
                || !ev
                    .iter()
                    .any(|r| r.kind == EventKind::EmergencyStop && r.mandate == m)
            {
                return Err("acțiunile/refuzurile de izolare sau oprirea nu apar în jurnal");
            }
            Ok(())
        },
    },
];
