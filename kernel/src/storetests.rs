//! Testele v0.4 ale stocării persistente (T3, ADR-0013/0014): discul virtio-blk real din
//! QEMU, DJFS, separarea spațiilor agenților, partajarea controlată, jurnalul cu lanț de
//! hash-uri și persistența după repornire (împreună cu `scripts/persist-test.sh`).

use crate::cap::Cap;
use crate::process::{self, Status};
use crate::shell::admin;
use crate::tests::Test;
use crate::usertests::{sleep_ms, wait, wait_reaped};
use crate::{klog, log, mandate, storage, time};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::cap::{ObjectKind, Rights, service_object};
use djenner_abi::mandate::{Domain, Limits, Mandate, Mode, Scope};
use djenner_abi::store;

fn put(name: &str, data: &[u8]) -> Result<(), String> {
    let room = djenner_abi::ipc::PAYLOAD_MAX - 2 - name.len();
    let chunks: Vec<&[u8]> = if data.is_empty() {
        alloc::vec![data]
    } else {
        data.chunks(room).collect()
    };
    let last = chunks.len() - 1;
    for (i, c) in chunks.into_iter().enumerate() {
        let mut flags = 0;
        if i == 0 {
            flags |= store::PUT_FIRST;
        }
        if i == last {
            flags |= store::PUT_LAST;
        }
        let mut p = alloc::vec![flags, name.len() as u8];
        p.extend_from_slice(name.as_bytes());
        p.extend_from_slice(c);
        storage::call(store::PUT, &p)?;
    }
    Ok(())
}

fn get(name: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let mut p = Vec::from((out.len() as u32).to_le_bytes());
        p.extend_from_slice(&4000u16.to_le_bytes());
        p.push(name.len() as u8);
        p.extend_from_slice(name.as_bytes());
        let r = storage::call(store::GET, &p)?;
        let total = u32::from_le_bytes([r[0], r[1], r[2], r[3]]) as usize;
        out.extend_from_slice(&r[4..]);
        if r.len() == 4 || out.len() >= total {
            return Ok(out);
        }
    }
}

fn text(lbl: u32, payload: &[u8]) -> Result<String, String> {
    storage::call(lbl, payload).map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn boot_number() -> Result<u64, &'static str> {
    let s = text(store::STATUS, &[]).map_err(|_| "stocare nu răspunde")?;
    s.split("pornirea nr. ")
        .nth(1)
        .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|n| n.parse().ok())
        .ok_or("contorul de porniri lipsește din starea stocării")
}

fn workspace_mandate(domains: &[Domain]) -> Mandate {
    Mandate {
        mode: Mode::Standard,
        scope: Scope::of(domains),
        irreversible: Scope::EMPTY,
        limits: Limits {
            max_actions: 200,
            max_duration_s: 120,
            max_memory_mib: 16,
            max_processes: 1,
        },
    }
}

/// Pornește `agent_ai` din consolă (cu legarea de stocare) sub un mandat nou numit `name`.
fn start_agent(name: &str) -> Result<(u64, u64), &'static str> {
    let m = mandate::create_named(name, name, workspace_mandate(&[Domain::Workspace]), None)
        .map_err(|r| r.description_ro())?;
    let from = log::last_seq();
    let pid = admin::start(&format!("agent_ai --mandat {m}")).map_err(|e| {
        klog!(Error, Services, "pornirea agentului: {e}");
        "agentul nu a pornit"
    })?;
    // Agentul își citește memoria persistentă la pornire.
    let end = time::uptime_ns() + 10_000_000_000;
    while time::uptime_ns() < end {
        if log::since(from)
            .iter()
            .any(|l| l.3.contains(&format!("agent_ai#{pid}]")) && l.3.contains("memori"))
        {
            return Ok((pid, m));
        }
        sleep_ms(100);
    }
    stop(m);
    Err("agentul nu și-a încărcat memoria persistentă în 10 s")
}

fn stop(m: u64) {
    let members = mandate::info(m).map(|i| i.members).unwrap_or_default();
    mandate::stop(m, "sfârșitul testului");
    for p in members {
        wait_reaped(p);
    }
}

fn say(pid: u64, msg: &str) -> String {
    admin::tell(&format!("{pid} {msg}")).unwrap_or_else(|e| format!("(eroare: {e})"))
}

fn journal_has(from: u64, needle: &str) -> bool {
    log::since(from).iter().any(|l| l.3.contains(needle))
}

pub static TESTS: &[Test] = &[
    Test {
        id: "STO-01",
        name: "disc virtio-blk detectat, driver în inelul 3, DJFS montat, jurnal persistent verificat",
        run: |_| {
            if crate::pci::virtio_blk().is_none() {
                return Err("niciun disc virtio-blk pe PCI (QEMU pornit fără disc de date?)");
            }
            if !storage::available() {
                return Err("serviciul stocare nu a pornit");
            }
            let s = text(store::STATUS, &[]).map_err(|_| "stocare nu răspunde")?;
            klog!(Info, Services, "STO-01: {s}");
            if !(s.contains("DJFS") && s.contains("montat")) {
                return Err("DJFS nu este montat");
            }
            // Lanțul se verifică la fiecare montare: valid, sau rupt și pus în carantină
            // (ex. după coruperea deliberată din scripts/persist-test.sh) — niciodată ignorat.
            if !s.contains("lanț verificat") {
                if !s.contains("lanț rupt la montare") {
                    return Err("lanțul jurnalului nu a fost verificat la montare");
                }
                klog!(
                    Warn,
                    Services,
                    "STO-01: jurnalul persistent a fost găsit compromis la montare; segmentul e în carantină (sistem/jurnal.rupt)"
                );
            }
            Ok(())
        },
    },
    Test {
        id: "STO-02",
        name: "fișiere: scriere în bucăți, citire identică, suprascriere, ștergere; nume invalide și jurnalul protejate",
        run: |_| {
            let data: Vec<u8> = (0..10_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
            put("test/sto02", &data).map_err(|_| "scrierea a eșuat")?;
            if get("test/sto02").map_err(|_| "citirea a eșuat")? != data {
                return Err("datele citite diferă de cele scrise");
            }
            put("test/sto02", b"scurt").map_err(|_| "suprascrierea a eșuat")?;
            if get("test/sto02").ok().as_deref() != Some(&b"scurt"[..]) {
                return Err("suprascrierea nu a înlocuit conținutul");
            }
            storage::call(store::DELETE, b"test/sto02").map_err(|_| "ștergerea a eșuat")?;
            match get("test/sto02") {
                Err(e) if e.contains("nu există") => {}
                _ => return Err("fișierul șters încă se poate citi"),
            }
            for bad in ["../agent/x", "a//b", "/abs", "Mare", "a/./b", ""] {
                if put(bad, b"x").is_ok() {
                    klog!(Error, Services, "STO-02: numele {bad:?} a fost acceptat");
                    return Err("un nume invalid (traversare / absolut) a fost acceptat");
                }
            }
            if put("jurnal", b"rescris").is_ok() || storage::call(store::DELETE, b"jurnal").is_ok()
            {
                return Err("jurnalul persistent a putut fi rescris sau șters");
            }
            Ok(())
        },
    },
    Test {
        id: "STO-03",
        name: "separarea agenților: spații proprii, acces refuzat fără partajare, partajare și retragere jurnalizate",
        run: |_| {
            let from = log::last_seq();
            let (pa, ma) = start_agent("sto-a")?;
            let (pb, mb) = match start_agent("sto-b") {
                Ok(x) => x,
                Err(e) => {
                    stop(ma);
                    return Err(e);
                }
            };
            // Discul poate păstra fișierele unei rulări anterioare: pornim de la zero.
            say(pa, "/sterge note");
            say(pb, "/sterge note");
            let steps = [
                (pa, "/scrie note secretul-lui-a", "Am scris"),
                (pb, "/citeste note", "nu există"),
                (pb, "/citeste_partajat sto-a note", "acces refuzat"),
                (pb, "/citeste ../sto-a/note", "nume invalid"),
                (
                    pb,
                    "/citeste_partajat sto-a ../../sistem/porniri",
                    "acces refuzat",
                ),
                (
                    pb,
                    "/citeste_partajat ../../sistem porniri",
                    "acces refuzat",
                ),
                (
                    pa,
                    "/partajeaza note sto-b",
                    "partajare: agent/sto-a a partajat",
                ),
                (pb, "/citeste_partajat sto-a note", "secretul-lui-a"),
                (pb, "/scrie note al-lui-b", "Am scris"),
                (pa, "/citeste note", "secretul-lui-a"),
                (pa, "/retrage note sto-b", "a retras partajarea"),
                (pb, "/citeste_partajat sto-a note", "acces refuzat"),
            ];
            let mut result = Ok(());
            for (pid, cmd, expect) in steps {
                let r = say(pid, cmd);
                if !r.contains(expect) {
                    klog!(
                        Error,
                        Services,
                        "STO-03: „{cmd}” → {r} (așteptat: {expect})"
                    );
                    result = Err("o operație de stocare a dat alt rezultat decât cel așteptat");
                    break;
                }
            }
            say(pa, "/sterge note");
            say(pb, "/sterge note");
            stop(ma);
            stop(mb);
            result?;
            if !journal_has(
                from,
                "acces refuzat: agent/sto-b a cerut „note” din agent/sto-a",
            ) || !journal_has(from, "citire partajată: agent/sto-b a citit „note”")
            {
                return Err("refuzul sau citirea partajată nu apar în jurnal");
            }
            Ok(())
        },
    },
    Test {
        id: "STO-04",
        name: "un proces nu își alege spațiul și nu atinge jurnalul; fără domeniul „lucru” nu ajunge la stocare; G1",
        run: |_| {
            let dir = || Cap::new(ObjectKind::Service, service_object::DIRECTORY, Rights::READ);
            let from = log::last_seq();
            let m = mandate::create_named(
                "sto-04",
                "sto-04",
                workspace_mandate(&[Domain::Workspace]),
                None,
            )
            .map_err(|r| r.description_ro())?;
            let pid = process::spawn("stoc_test", alloc::vec![dir()], Some(m))
                .map_err(|e| e.description_ro())?;
            let st = wait(pid, 10_000);
            wait_reaped(pid);
            stop(m);
            match st {
                Some(Status::Exited(0)) => {}
                Some(Status::Exited(n)) => {
                    klog!(Error, Services, "STO-04: {n} operații interzise acceptate");
                    return Err("stocarea a acceptat o operație rezervată kernelului");
                }
                _ => return Err("stoc_test nu s-a terminat normal"),
            }
            if !journal_has(from, "cerere rezervată kernelului refuzată") {
                return Err("refuzul nu apare în jurnal");
            }
            // G1: linia nouă din text a fost neutralizată (o singură linie în jurnal).
            let lines = log::since(from);
            if !lines.iter().any(|l| {
                l.3.contains("STO-G1 început⏎[    0.000] INFO kernel: linie falsă")
            }) {
                return Err("textul cu linie nouă nu a fost neutralizat (G1)");
            }
            if lines
                .iter()
                .any(|l| l.3.starts_with("[    0.000] INFO kernel: linie falsă"))
            {
                return Err("un proces a creat o linie separată în jurnal (G1)");
            }
            // Fără domeniul „spațiul de lucru”, kernelul refuză conectarea la `stocare`.
            let m = mandate::create_named(
                "sto-04b",
                "sto-04b",
                workspace_mandate(&[Domain::LocalNetwork]),
                None,
            )
            .map_err(|r| r.description_ro())?;
            let pid = process::spawn("stoc_test", alloc::vec![dir()], Some(m))
                .map_err(|e| e.description_ro())?;
            let st = wait(pid, 10_000);
            wait_reaped(pid);
            stop(m);
            if st != Some(Status::Exited(100)) {
                return Err("un proces fără domeniul „lucru” a ajuns la serviciul stocare");
            }
            Ok(())
        },
    },
    Test {
        id: "STO-05",
        name: "persistență după repornire: date de sistem, memoria agentului, corupția detectată",
        run: |_| {
            let n = boot_number()?;
            klog!(Info, Services, "STO-05: pornirea nr. {n} de pe acest disc");
            // 1. Datele scrise la pornirea anterioară.
            match get("test/persist") {
                Ok(b) if n >= 2 => {
                    // Scrise de o pornire anterioară (de regulă n-1; mai puțin dacă o pornire
                    // s-a oprit înainte de acest test).
                    let prev = core::str::from_utf8(&b)
                        .ok()
                        .and_then(|s| s.strip_prefix("pornirea "))
                        .and_then(|k| k.parse::<u64>().ok())
                        .filter(|k| (1..n).contains(k))
                        .ok_or("datele pornirii anterioare diferă")?;
                    klog!(
                        Info,
                        Services,
                        "STO-05: datele pornirii {prev} recuperate după repornire"
                    );
                }
                Ok(_) => return Err("discul nou conține deja date de test"),
                Err(e) if n >= 2 => {
                    klog!(Error, Services, "STO-05: {e}");
                    return Err("datele pornirii anterioare lipsesc");
                }
                Err(_) => {}
            }
            put("test/persist", format!("pornirea {n}").as_bytes())
                .map_err(|_| "scrierea a eșuat")?;
            // 2. Integritatea: scripts/persist-test.sh poate corupe acest fișier între porniri.
            let marker = "STO-MARCAJ-CORUPTIE-0123456789".repeat(4);
            match get("test/corupt") {
                Ok(b) if b == marker.as_bytes() => {
                    klog!(Info, Services, "STO-05: sistem/test/corupt intact");
                }
                Ok(_) => return Err("date corupte returnate ca valide"),
                Err(e) if e.contains("corupte") => {
                    let v = text(store::VERIFY, &[]).unwrap_or_default();
                    if !v.contains("CORUPȚIE în sistem/test/corupt") {
                        return Err("verificarea completă nu a semnalat fișierul corupt");
                    }
                    klog!(
                        Info,
                        Services,
                        "STO-05: corupție detectată în sistem/test/corupt (citirea refuzată: {e})"
                    );
                    storage::call(store::DELETE, b"test/corupt")
                        .map_err(|_| "fișierul corupt nu a putut fi șters")?;
                }
                Err(e) if e.contains("nu există") => {}
                Err(_) => return Err("citirea a eșuat neașteptat"),
            }
            put("test/corupt", marker.as_bytes()).map_err(|_| "scrierea a eșuat")?;
            // 3. Memoria agentului (aceeași identitate = același nume de mandat).
            let from = log::last_seq();
            let (pid, m) = start_agent("sto-memorie")?;
            let restored = log::since(from).iter().find_map(|l| {
                (l.3.contains(&format!("agent_ai#{pid}]")) && l.3.contains("memori"))
                    .then(|| l.3.clone())
            });
            let r = say(pid, "/fisiere");
            stop(m);
            let restored = restored.unwrap_or_default();
            klog!(Info, Services, "STO-05: {restored}");
            if !r.contains("memorie/conversatie") {
                return Err("conversația agentului nu a fost salvată în spațiul lui");
            }
            if n >= 2 && !restored.contains("memorie recuperată după repornire") {
                return Err("agentul nu și-a recuperat memoria după repornire");
            }
            if n == 1 && !restored.contains("memorie persistentă goală") {
                return Err("un agent nou are memorie pe un disc nou");
            }
            Ok(())
        },
    },
    Test {
        id: "STO-06",
        name: "jurnal persistent: liniile ajung pe disc, lanțul SHA-256 și sumele de control se verifică",
        run: |_| {
            let marker = format!("STO-06 marcaj {}", time::uptime_ns());
            klog!(Info, Services, "{marker}");
            let sent = storage::flush();
            let tail = text(store::JOURNAL_TAIL, &60u16.to_le_bytes())
                .map_err(|_| "jurnalul persistent nu poate fi citit")?;
            if !tail.contains(&marker) {
                let st = text(store::STATUS, &[]).unwrap_or_default();
                klog!(Error, Services, "STO-06: predate acum: {sent}; {st}");
                for l in tail.lines().rev().take(5) {
                    klog!(Error, Services, "STO-06: ultima înregistrare: {l}");
                }
                return Err("linia de jurnal nu a ajuns pe disc");
            }
            let v = text(store::VERIFY, &[]).map_err(|_| "verificarea a eșuat")?;
            for l in v.lines() {
                klog!(Info, Services, "STO-06: {l}");
            }
            if !v.contains("nicio corupție") || !v.contains("lanț verificat") {
                return Err("verificarea completă a raportat probleme");
            }
            Ok(())
        },
    },
];
