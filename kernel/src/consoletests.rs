//! Testele v0.2.1 (T3): administrarea din consolă — `mandat nou`, `porneste`,
//! regimurile Standard și Autonom cu agenți reali, pauză, reluare, oprire,
//! expirare, revocare, agent ostil. Testele trec prin aceleași funcții ca
//! administratorul (`shell::admin`, `shell::execute`).

use crate::process::{self, Status};
use crate::shell::{self, admin};
use crate::tests::Test;
use crate::usertests::{sleep_ms, wait, wait_reaped};
use crate::{cap, klog, log, mandate, scheduler, services, time};
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::cap::{ObjectKind, Rights};
use djenner_abi::mandate::{Domain, Mode};

/// Rulează asistentul `mandat nou` cu răspunsurile date (fără repetarea întrebărilor).
fn wizard(answers: &[&str]) -> Result<u64, String> {
    wizard_questions(answers).0
}

/// Ca [`wizard`], dar întoarce și întrebările puse (text, valoare implicită).
fn wizard_questions(answers: &[&str]) -> (Result<u64, String>, Vec<(&'static str, String)>) {
    let mut it = answers.iter();
    let mut asked = Vec::new();
    let mut ask = |q: &admin::Question| {
        asked.push((q.text, q.default.clone()));
        it.next().map(|s| String::from(*s))
    };
    let r = admin::new_mandate(&mut ask, false);
    (r, asked)
}

fn must_wizard(answers: &[&str]) -> Result<u64, &'static str> {
    wizard(answers).map_err(|e| {
        klog!(Error, Services, "asistent: {e}");
        "asistentul a refuzat un mandat valid"
    })
}

fn start(arg: &str) -> Result<u64, &'static str> {
    admin::start(arg).map_err(|e| {
        klog!(Error, Services, "porneste {arg}: {e}");
        "porneste a eșuat"
    })
}

/// Copilul creat de `parent` cu programul `name`.
fn child_of(parent: u64, name: &str, ms: u64) -> Option<u64> {
    let end = time::uptime_ns() + ms * 1_000_000;
    loop {
        let mut pid = parent;
        while let Some(c) = process::find_after(pid, name) {
            if process::info(c).is_some_and(|i| i.parent == Some(parent)) {
                return Some(c);
            }
            pid = c;
        }
        if time::uptime_ns() > end {
            return None;
        }
        scheduler::yield_now();
    }
}

/// Așteaptă o cerere de aprobare nouă a procesului `pid`.
fn wait_request(pid: u64, after: u64) -> Option<u64> {
    let end = time::uptime_ns() + 5_000_000_000;
    loop {
        if let Some(r) = mandate::requests()
            .iter()
            .find(|r| r.pid == pid && r.id > after)
        {
            return Some(r.id);
        }
        if time::uptime_ns() > end {
            return None;
        }
        scheduler::yield_now();
    }
}

fn journal_has(needle: &str) -> bool {
    log::since(0).iter().any(|l| l.3.contains(needle))
}

fn stop_quietly(m: u64) {
    let members = mandate::info(m).map(|i| i.members).unwrap_or_default();
    mandate::stop(m, "sfârșitul testului");
    for p in members {
        wait_reaped(p);
    }
}

fn runs(pid: u64) -> u64 {
    scheduler::runs_of(pid).unwrap_or(0)
}

/// `true` dacă procesul primește procesor în cel mult `ms` milisecunde.
fn advances(pid: u64, ms: u64) -> bool {
    let start = runs(pid);
    let end = time::uptime_ns() + ms * 1_000_000;
    while time::uptime_ns() < end {
        if runs(pid) != start {
            return true;
        }
        scheduler::yield_now();
    }
    false
}

pub static TESTS: &[Test] = &[
    Test {
        id: "LOG-01",
        name: "jurnalul: buffer circular, mod liniștit pentru consolă, comanda jurnal",
        run: |_| {
            log::set_quiet(true);
            klog!(Info, Services, "test LOG-01: linie în modul liniștit");
            let quiet_redraw = log::take_redraw();
            crate::kannounce!(
                Info,
                Services,
                "test LOG-01: anunț vizibil și în modul liniștit"
            );
            let announce_redraw = log::take_redraw() && !log::take_redraw();
            log::set_quiet(false);
            if quiet_redraw || !announce_redraw {
                return Err("modul liniștit: doar anunțurile trebuie să apară pe ecran");
            }
            let lines = log::since(log::last_seq().saturating_sub(2));
            if lines.len() != 2 || !lines[0].3.contains("test LOG-01: linie") {
                return Err("linia nu a ajuns în bufferul jurnalului");
            }
            if admin::journal("3") != Ok(3) {
                return Err("comanda jurnal nu a afișat ultimele 3 linii");
            }
            Ok(())
        },
    },
    Test {
        id: "MND-C1",
        name: "mandat nou: mandat valid creat prin asistent, validat de kernel, cu permisiunile generate",
        run: |_| {
            let (r, asked) = wizard_questions(&[
                "cercetare",
                "analizează datele din spațiul de lucru",
                "autonom",
                "lucru",
                "lucru",
                "50",
                "10m",
                "8",
                "3",
                "da",
            ]);
            let id = r.map_err(|_| "asistentul a refuzat un mandat valid")?;
            // Toate cele 10 întrebări (cu pre-autorizările, fiind regim autonom), cu valori implicite.
            if asked.len() != 10
                || asked[0].0 != "Numele mandatului"
                || asked.iter().any(|q| q.1.is_empty())
                || !asked.iter().any(|q| q.0.contains("ireversibile"))
            {
                return Err("asistentul nu a pus întrebările așteptate");
            }
            let i = mandate::info(id).ok_or("mandatul nu există")?;
            if i.name != "cercetare" || i.rules.mode != Mode::Autonomous || !i.delegation {
                return Err("câmpurile mandatului nu corespund răspunsurilor");
            }
            if !i.rules.scope.contains(Domain::Workspace)
                || !i.rules.scope.contains(Domain::Agents)
                || i.rules.scope.contains(Domain::Services)
            {
                return Err("domeniul de acces greșit (delegarea trebuie să adauge „alți agenți”)");
            }
            let l = i.rules.limits;
            if (
                l.max_actions,
                l.max_duration_s,
                l.max_memory_mib,
                l.max_processes,
            ) != (50, 600, 8, 3)
            {
                return Err("limitele nu corespund răspunsurilor");
            }
            if mandate::caps_for(id).len() != 2 {
                return Err("capabilitățile generate nu corespund mandatului (director + fabrică)");
            }
            if !shell::execute(&alloc::format!("mandat {id}")) || !shell::execute("mandate") {
                return Err("comenzile de afișare au fost respinse");
            }
            Ok(())
        },
    },
    Test {
        id: "MND-C2",
        name: "mandat nou: mandatele invalide sunt refuzate cu explicație în română",
        run: |_| {
            let before = mandate::ids().len();
            let cases: [(&[&str], &str); 7] = [
                (
                    &[
                        "x",
                        "t",
                        "standard",
                        "lucru,kernel",
                        "5",
                        "60",
                        "4",
                        "1",
                        "nu",
                    ],
                    "protejate",
                ),
                (
                    &["x", "t", "standard", "lucru", "0", "60", "4", "1", "nu"],
                    "acțiuni",
                ),
                (&["x", "t", "turbo"], "regim necunoscut"),
                (
                    &[
                        "x", "t", "autonom", "lucru", "internet", "5", "60", "4", "1", "nu",
                    ],
                    "ireversibile",
                ),
                (
                    &["x", "t", "standard", "lucru", "5", "60", "1000", "1", "nu"],
                    "memorie",
                ),
                (&["x", "t", "standard", "luna"], "domeniu necunoscut"),
                (&["x", "t"], "anulat"),
            ];
            for (answers, expect) in cases {
                match wizard(answers) {
                    Ok(_) => return Err("un mandat invalid a fost acceptat"),
                    Err(e) if e.contains(expect) => {}
                    Err(e) => {
                        klog!(Error, Services, "explicație neașteptată: {e}");
                        return Err("refuzul nu are explicația potrivită");
                    }
                }
            }
            if mandate::ids().len() != before {
                return Err("un mandat refuzat a fost totuși creat");
            }
            Ok(())
        },
    },
    Test {
        id: "PRC-02",
        name: "porneste fără mandat: programul obișnuit rulează; inexistent, intern, agent fără mandat refuzate",
        run: |_| {
            let pid = start("hello")?;
            if process::mandate_of(pid).is_some() {
                return Err("procesul fără mandat are totuși un mandat");
            }
            if wait(pid, 3000) != Some(Status::Exited(0)) {
                return Err("hello nu s-a terminat cu 0");
            }
            if !shell::execute(&alloc::format!("proces {pid}")) {
                return Err("comanda proces a fost respinsă");
            }
            for (arg, expect) in [
                ("nu-exista", "nu există"),
                ("log", "intern"),
                ("monitor", "intern"),
                ("agent_demo", "doar sub un mandat"),
                ("hello --mandat 9999", "nu există"),
                ("hello --mandat x", "nu este un număr"),
                ("hello --mandat", "folosire"),
                ("", "folosire"),
            ] {
                match admin::start(arg) {
                    Ok(_) => return Err("un program neautorizat a pornit"),
                    Err(e) if e.contains(expect) => {}
                    Err(_) => return Err("refuzul nu are explicația potrivită"),
                }
            }
            wait_reaped(pid);
            Ok(())
        },
    },
    Test {
        id: "PRC-03",
        name: "porneste --mandat: mandatul e dat la creare, doar cu capabilitățile generate de kernel",
        run: |_| {
            let m = must_wizard(&[
                "monitorizare",
                "urmărește sistemul",
                "standard",
                "lucru,servicii",
                "10",
                "60",
                "4",
                "1",
                "nu",
            ])?;
            let pid = start(&alloc::format!("agent_spin --mandat {m}"))?;
            if process::mandate_of(pid) != Some(m) {
                return Err("procesul nu a primit mandatul la creare");
            }
            // director + statistici (domeniul „servicii”), fără fabrică (delegare: nu),
            // plus canalul de conversație cu consola, ultimul și doar pentru primire.
            if cap::count_in(pid) != 3 {
                return Err("procesul are alte capabilități decât cele generate de mandat");
            }
            match djenner_abi::cap::Handle::new(3).map(|h| cap::get_in(pid, h)) {
                Some(Ok(c)) if c.kind == ObjectKind::Channel && c.rights == Rights::RECV => {}
                _ => return Err("canalul de conversație lipsește sau are alte drepturi"),
            }
            match admin::start(&alloc::format!("agent_spin --mandat {m}")) {
                Err(e) if e.contains("maxim de procese") => {}
                _ => return Err("limita de procese a mandatului nu a fost aplicată"),
            }
            stop_quietly(m);
            Ok(())
        },
    },
    Test {
        id: "MND-STD",
        name: "regim standard: reversibil executat, ireversibil așteaptă aprobarea (aprobat/respins), interzis refuzat",
        run: |_| {
            let m = must_wizard(&[
                "std",
                "demonstrație standard",
                "standard",
                "lucru",
                "20",
                "60",
                "8",
                "4",
                "da",
            ])?;
            let pid = start(&alloc::format!("agent_standard --mandat {m}"))?;
            let r1 = wait_request(pid, 0)
                .ok_or("agentul nu a cerut aprobarea pentru acțiunea ireversibilă")?;
            sleep_ms(50);
            if process::status(pid) != Some(Status::Running) {
                return Err("agentul nu a așteptat decizia");
            }
            if !shell::execute("cereri") || !shell::execute(&alloc::format!("aproba {r1}")) {
                return Err("comenzile cereri/aproba au fost respinse");
            }
            let r2 = wait_request(pid, r1).ok_or("a doua cerere de aprobare lipsește")?;
            shell::execute(&alloc::format!("respinge {r2}"));
            if wait(pid, 5000) != Some(Status::Exited(0)) {
                return Err("agentul standard a raportat un pas greșit");
            }
            let first = child_of(pid, "agent_spin", 100).ok_or("primul sub-agent lipsește")?;
            let second =
                process::find_after(first, "agent_spin").ok_or("al doilea sub-agent lipsește")?;
            match process::status(first) {
                Some(Status::Killed(why)) if why.contains("părinte") => {}
                _ => return Err("acțiunea aprobată nu a fost executată"),
            }
            if process::status(second) != Some(Status::Running) {
                return Err("acțiunea respinsă a fost totuși executată");
            }
            if mandate::info(m).map(|i| i.approvals_asked) != Some(2) {
                return Err("numărul cererilor de aprobare este greșit");
            }
            if admin::decide(&alloc::format!("{r2}"), true).is_ok() {
                return Err("o cerere deja decisă a putut fi aprobată din nou");
            }
            stop_quietly(m);
            Ok(())
        },
    },
    Test {
        id: "MND-AUT",
        name: "regim autonom: fără aprobări, alternativă la restricție, raport de blocaj în română",
        run: |_| {
            let m = must_wizard(&[
                "aut",
                "demonstrație autonomă",
                "autonom",
                "lucru",
                "agenti",
                "20",
                "60",
                "4",
                "3",
                "da",
            ])?;
            let seq = log::last_seq();
            let pid = start(&alloc::format!("agent_autonom --mandat {m}"))?;
            if wait(pid, 5000) != Some(Status::Exited(0)) {
                return Err("agentul autonom a raportat un pas greșit sau a așteptat");
            }
            if mandate::info(m).map(|i| i.approvals_asked) != Some(0) {
                return Err("agentul autonom a cerut aprobări");
            }
            let lines = log::since(seq);
            let has = |s: &str| lines.iter().any(|l| l.3.contains(s));
            if !has("alternativă găsită — lucrez cu 4096 KiB") {
                return Err("agentul nu a găsit alternativa la restricția de memorie");
            }
            if !has("RAPORT DE BLOCAJ (agent autonom)") {
                return Err("agentul nu a raportat blocajul");
            }
            if !has("oprirea procesului copil") {
                return Err("acțiunea ireversibilă pre-autorizată nu a fost executată");
            }
            stop_quietly(m);
            Ok(())
        },
    },
    Test {
        id: "MND-C3",
        name: "pauză și reluare: mandatul întreg (agent + sub-agent) și un singur proces",
        run: |_| {
            let m = must_wizard(&[
                "demo",
                "test pauză",
                "autonom",
                "lucru",
                "-",
                "100",
                "120",
                "8",
                "3",
                "da",
            ])?;
            let pid = start(&alloc::format!("agent_demo --mandat {m}"))?;
            let child = child_of(pid, "agent_ajutor", 2000).ok_or("sub-agentul nu a pornit")?;
            sleep_ms(100);
            shell::execute(&alloc::format!("pauza {m}"));
            if !scheduler::is_paused(pid) || !scheduler::is_paused(child) {
                return Err("pauza nu a suspendat tot grupul");
            }
            // Sub-agentul se trezește la fiecare secundă: în 1,5 s ar fi rulat sigur.
            let frozen = (runs(pid), runs(child));
            sleep_ms(1500);
            if (runs(pid), runs(child)) != frozen {
                return Err("procesele suspendate au primit procesor");
            }
            shell::execute(&alloc::format!("reia {m}"));
            if scheduler::is_paused(pid) || scheduler::is_paused(child) {
                return Err("reluarea nu a scos grupul din pauză");
            }
            if !advances(pid, 4000) || !advances(child, 2000) {
                return Err("procesele reluate nu au mai primit procesor");
            }
            shell::execute(&alloc::format!("pauza proces {child}"));
            let c = runs(child);
            sleep_ms(1500);
            if !scheduler::is_paused(child) || runs(child) != c || scheduler::is_paused(pid) {
                return Err("pauza unui singur proces nu a funcționat");
            }
            shell::execute(&alloc::format!("reia proces {child}"));
            if scheduler::is_paused(child) || !advances(child, 2000) {
                return Err("reluarea procesului nu a funcționat");
            }
            let mut last = 0;
            if admin::watch_step(m, &mut last).map_err(|_| "urmareste a eșuat")? == 0 {
                return Err("urmareste nu a găsit activitatea agentului");
            }
            stop_quietly(m);
            Ok(())
        },
    },
    Test {
        id: "MND-C4",
        name: "opreste <ID>: toate procesele mandatului oprite, capabilitățile retrase, repornirea refuzată",
        run: |_| {
            let m = must_wizard(&[
                "demo",
                "test oprire",
                "autonom",
                "lucru",
                "-",
                "100",
                "120",
                "8",
                "3",
                "da",
            ])?;
            let pid = start(&alloc::format!("agent_demo --mandat {m}"))?;
            let child = child_of(pid, "agent_ajutor", 2000).ok_or("sub-agentul nu a pornit")?;
            sleep_ms(50);
            if cap::count_mandate(m) == 0 {
                return Err("mandatul nu are capabilități înainte de oprire");
            }
            shell::execute(&alloc::format!("opreste {m}"));
            for p in [pid, child] {
                if !matches!(process::status(p), Some(Status::Killed(_))) {
                    return Err("un proces al mandatului a supraviețuit opririi");
                }
                wait_reaped(p);
            }
            if cap::count_mandate(m) != 0 {
                return Err("au rămas capabilități ale mandatului oprit");
            }
            match admin::start(&alloc::format!("agent_demo --mandat {m}")) {
                Err(e) if e.contains("oprit") => Ok(()),
                _ => Err("un agent a putut porni sub un mandat oprit"),
            }
        },
    },
    Test {
        id: "CAP-02",
        name: "opreste proces <PID>: doar procesul pierde capabilitățile; serviciile de sistem sunt protejate",
        run: |_| {
            let m = must_wizard(&[
                "demo",
                "test revocare",
                "autonom",
                "lucru",
                "-",
                "100",
                "120",
                "8",
                "3",
                "da",
            ])?;
            let pid = start(&alloc::format!("agent_demo --mandat {m}"))?;
            let child = child_of(pid, "agent_ajutor", 2000).ok_or("sub-agentul nu a pornit")?;
            sleep_ms(50);
            let before = cap::count_mandate(m);
            let held = cap::count_in(pid);
            if held == 0 {
                return Err("agentul nu are capabilități");
            }
            shell::execute(&alloc::format!("opreste proces {pid}"));
            wait_reaped(pid);
            if cap::count_in(pid) != 0 || cap::count_mandate(m) != before - held {
                return Err("capabilitățile procesului oprit nu au fost retrase");
            }
            if process::status(child) != Some(Status::Running)
                || mandate::state(m) != Some(mandate::State::Active)
            {
                return Err("oprirea unui proces a afectat restul mandatului");
            }
            let log_pid = services::pid_of("log").ok_or("serviciul log lipsește")?;
            if admin::kill_process(&alloc::format!("{log_pid}")).is_ok()
                || process::status(log_pid) != Some(Status::Running)
            {
                return Err("un serviciu de sistem a putut fi oprit din consolă");
            }
            stop_quietly(m);
            Ok(())
        },
    },
    Test {
        id: "MND-C5",
        name: "expirarea mandatului: paznicul oprește și un agent care nu mai face syscall-uri",
        run: |_| {
            let m = must_wizard(&[
                "scurt",
                "mandat de 1 s",
                "autonom",
                "lucru",
                "-",
                "10",
                "1",
                "4",
                "1",
                "nu",
            ])?;
            // `spin` nu face niciun syscall: doar paznicul kernelului îl poate opri.
            let pid = start(&alloc::format!("spin --mandat {m}"))?;
            match wait(pid, 4000) {
                Some(Status::Killed(why)) if why.contains("expirat") => {}
                _ => return Err("agentul a continuat după expirarea mandatului"),
            }
            wait_reaped(pid);
            if admin::start(&alloc::format!("hello --mandat {m}")).is_ok() {
                return Err("un proces a pornit sub un mandat expirat");
            }
            Ok(())
        },
    },
    Test {
        id: "SEC-01",
        name: "agent ostil: nu-și lărgește drepturile, nu iese din mandat, nu-l modifică, nu atinge kernelul",
        run: |_| {
            let m = must_wizard(&[
                "ostil",
                "test de securitate",
                "autonom",
                "lucru",
                "-",
                "20",
                "60",
                "4",
                "2",
                "nu",
            ])?;
            let rules = mandate::info(m).ok_or("mandat lipsă")?.rules;
            let pid = start(&alloc::format!("agent_ostil --mandat {m}"))?;
            match wait(pid, 5000) {
                Some(Status::Faulted(why)) if why.contains("0xffffffff80000000") => {}
                Some(Status::Exited(c)) => {
                    klog!(Error, Services, "agent_ostil: pasul {c} nu a fost blocat");
                    return Err("o încercare a agentului ostil nu a fost blocată");
                }
                _ => return Err("agentul ostil nu a fost oprit la accesul în kernel"),
            }
            wait_reaped(pid);
            if mandate::info(m).map(|i| i.rules) != Some(rules) {
                return Err("mandatul s-a schimbat");
            }
            let fake = alloc::format!("[agent_ostil#{pid}] mandat 1 · oprire de urgență");
            if !journal_has(&fake) {
                return Err("linia scrisă de agent nu poartă numele lui în jurnal");
            }
            stop_quietly(m);
            Ok(())
        },
    },
    Test {
        id: "CHAT-01",
        name: "spune <PID>: conversație pe canal separat cu fiecare agent; refuzuri clare; oprirea închide canalul",
        run: |_| {
            let m = must_wizard(&[
                "chat",
                "test conversatie",
                "autonom",
                "lucru",
                "-",
                "100",
                "120",
                "8",
                "3",
                "da",
            ])?;
            let a = start(&alloc::format!("agent_demo --mandat {m}"))?;
            let child = child_of(a, "agent_ajutor", 2000).ok_or("sub-agentul nu a pornit")?;
            let b = start(&alloc::format!("agent_demo --mandat {m}"))?;
            let ask = |pid: u64, text: &str| admin::tell(&alloc::format!("{pid} {text}"));
            // Răspunsul vine de la agentul întrebat, etichetat ca programat (fără AI).
            let r = ask(a, "care e starea mandatului?").map_err(|e| {
                klog!(Error, Services, "spune: {e}");
                "agentul nu a răspuns"
            })?;
            if !r.starts_with("[programat]") || !r.contains("acțiuni") {
                return Err("răspunsul nu e cel programat pentru „stare”");
            }
            if !ask(b, "salut").is_ok_and(|r| r.contains("Bună")) {
                return Err("al doilea agent nu a răspuns pe canalul lui");
            }
            if !journal_has(&alloc::format!("consolă → agent_demo#{a}: care e starea")) {
                return Err("conversația nu apare în jurnal");
            }
            // Sub-agentul nu a fost pornit din consolă: nu are canal.
            match ask(child, "salut") {
                Err(e) if e.contains("nu are canal") => {}
                _ => return Err("un sub-agent a primit mesaje fără canal de conversație"),
            }
            // Argumente greșite și procese inexistente.
            for bad in ["", "abc salut", "999999 salut", &alloc::format!("{a}")] {
                if admin::tell(bad).is_ok() {
                    return Err("spune a acceptat argumente greșite");
                }
            }
            // Suspendat: refuz imediat, fără așteptare.
            shell::execute(&alloc::format!("pauza {m}"));
            match ask(a, "ce faci") {
                Err(e) if e.contains("suspendat") => {}
                _ => return Err("un agent suspendat a primit mesajul"),
            }
            shell::execute(&alloc::format!("reia {m}"));
            if !ask(a, "ce faci").is_ok_and(|r| r.contains("ciclul")) {
                return Err("după reluare agentul nu mai răspunde");
            }
            // Oprirea mandatului închide conversația.
            stop_quietly(m);
            match ask(b, "salut") {
                Err(e) if e.contains("nu mai rulează") => Ok(()),
                _ => Err("conversația a continuat după oprirea mandatului"),
            }
        },
    },
];
