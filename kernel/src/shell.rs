//! Consola de administrare în limba română (prima versiune, în kernel).
//! Din v0.2 se mută în spațiul utilizator și vorbește cu serviciile doar prin IPC.

use crate::console::{self, CONSOLE, Rgb};
#[cfg(not(feature = "qemu-exit"))]
use crate::keyboard::{self, Key};
use crate::serial::SERIAL;
use crate::{apic, arch, memory, process, scheduler, services, tests, time};
#[cfg(not(feature = "qemu-exit"))]
use alloc::{string::String, vec::Vec};
use core::fmt::{self, Write};
use djenner_abi::ipc::label;
use djenner_abi::mandate::{Action, Decision, Domain, Limits, Mandate, Mode, Risk, Scope, Usage};

struct Out;

impl Write for Out {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if let Some(c) = CONSOLE.lock().as_mut() {
            let _ = c.write_str(s);
        }
        let _ = SERIAL.lock().write_str(s);
        Ok(())
    }
}

fn color(c: Rgb) {
    if let Some(con) = CONSOLE.lock().as_mut() {
        con.set_fg(c);
    }
}

macro_rules! say {
    ($c:expr, $($arg:tt)*) => {{
        color($c);
        let _ = write!(Out, $($arg)*);
    }};
}

#[path = "shell_admin.rs"]
pub mod admin;

/// Ultima linie de jurnal pe care administratorul a văzut-o (sau a cauzat-o).
static JOURNAL_SEEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn mark_journal_seen() {
    JOURNAL_SEEN.store(
        crate::log::last_seq(),
        core::sync::atomic::Ordering::Relaxed,
    );
}

/// Lista comenzilor; o intrare cu descriere goală este titlul unei secțiuni.
const COMMANDS: &[(&str, &str)] = &[
    ("Sistem", ""),
    ("ajutor", "lista comenzilor"),
    ("despre", "ce este DJENNER OS"),
    (
        "stare",
        "starea sistemului, raportată de serviciul monitor (prin IPC)",
    ),
    ("memorie", "memoria fizică și heap-ul kernelului"),
    ("taskuri", "task-urile planificatorului"),
    ("servicii", "verifică serviciile log și monitor (PING)"),
    ("teste", "rezultatele testelor rulate la pornire"),
    ("ceas", "timpul de la pornire"),
    ("curata", "șterge ecranul"),
    (
        "repornire / oprire",
        "repornește calculatorul / oprește mașina virtuală",
    ),
    ("Procese", ""),
    ("programe", "programele din imagine și cine le poate porni"),
    (
        "porneste <program>",
        "pornește un program izolat (inelul 3), fără mandat",
    ),
    (
        "porneste <p> --mandat <ID>",
        "pornește un agent sub mandatul ID",
    ),
    ("procese", "procesele care rulează"),
    ("proces <PID>", "starea detaliată a unui proces"),
    ("opreste proces <PID>", "oprește un proces"),
    ("pauza|reia proces <PID>", "suspendă / reia un proces"),
    ("Rețea", ""),
    (
        "retea",
        "starea rețelei (serviciul retea, laborator izolat)",
    ),
    ("interfete", "interfețele de rețea"),
    ("ip", "adresa IP, ruta și serverul DNS"),
    ("ping <adresa|nume>", "4 cereri ICMP echo"),
    ("dns <domeniu>", "rezolvă un nume (DNS)"),
    ("conexiuni", "conexiunile TCP deschise"),
    ("Stocare persistentă (disc virtio)", ""),
    (
        "stocare",
        "starea discului, a DJFS și a jurnalului persistent",
    ),
    (
        "fisiere [agent]",
        "spațiile de stocare / fișierele unui agent",
    ),
    (
        "jurnal disc [n]",
        "ultimele n înregistrări din jurnalul persistent",
    ),
    (
        "verifica stocare",
        "verifică sumele de control și lanțul jurnalului",
    ),
    ("Securitate (ADR-0012)", ""),
    (
        "jurnal securitate [n]",
        "ultimele n evenimente de securitate (structurate, cu lanț SHA-256)",
    ),
    (
        "verifica jurnal",
        "verifică lanțul în memorie și copia de pe disc; afișează sigiliul",
    ),
    (
        "sigiliu",
        "sigiliu nou: capătul lanțului, scris și pe serial",
    ),
    (
        "carantina [PID [minute]]",
        "suspendă un agent (reversibil, expiră implicit în 10 min), independent de aparare",
    ),
    ("elibereaza <PID>", "scoate un agent din carantină"),
    (
        "izoleaza <PID> [minute]",
        "izolează un agent de rețea și de AI (kernelul blochează cererile; reversibil, 10 min)",
    ),
    (
        "elibereaza retea <PID>",
        "scoate un agent din izolarea de rețea",
    ),
    (
        "limiteaza <PID> cpu|memorie|procese|conexiuni|ai <n> … | sterge",
        "limitele unui agent: procesor %, MiB, copii, conexiuni/min, cereri AI/min",
    ),
    ("restrictii", "izolările de rețea și limitele active"),
    (
        "aparare",
        "monitorizarea deterministă (CDE): stare, supraveghere, politică",
    ),
    (
        "aparare auto da|nu",
        "carantină automată la risc ridicat (implicit: nu, doar recomandări)",
    ),
    (
        "ai dezactiveaza|activeaza",
        "modul fără model: cererile AI refuzate explicit; detecția deterministă continuă",
    ),
    (
        "aparare prag <nume> <valoare> | prag implicit",
        "pragurile detecției comportamentale (fereastra, factor, minime, ferestre, învățare)",
    ),
    (
        "aparare opreste|porneste",
        "oprește / pornește CDE (oprirea de urgență nu depinde de el)",
    ),
    (
        "incidente",
        "incidentele deschise și închise (serviciul aparare)",
    ),
    (
        "incident <ID|P<pornire>-<cheie>> [inchide|fals]",
        "detaliul unui incident / închiderea lui (confirmat sau fals pozitiv)",
    ),
    (
        "registru",
        "registrul agenților: identitate, stare, consum (sursa: kernelul)",
    ),
    ("Agenți AI (model local)", ""),
    ("agent nou", "model + mandat + sarcină → pornește agent_ai"),
    ("agenti", "agenții care rulează"),
    (
        "vorbeste <PID> <mesaj>",
        "conversație cu agentul (răspunde modelul)",
    ),
    (
        "istoric <PID>",
        "ce a executat efectiv agentul (și ce doar a propus)",
    ),
    ("conversatie <PID>", "conversația cu agentul"),
    (
        "inchide conversatie <PID>",
        "închide conversația, șterge contextul",
    ),
    ("ai", "starea serviciului AI și a modelului"),
    ("ai model <gazdă> <port>", "adresa serverului de model"),
    (
        "gateway",
        "gateway-ul AI: cereri în curs, consumul pe proces",
    ),
    (
        "gateway termen <secunde>",
        "termenul implicit al cererilor AI",
    ),
    (
        "noduri",
        "nodurile de calcul, plasarea, rezervările și încărcarea",
    ),
    (
        "noduri adauga <nume> <gazdă> <port> <cpu|gpu|npu> <sloturi>",
        "nod de inferență nou (neverificat)",
    ),
    ("noduri elimina <id>", "scoate un nod (nu cel local)"),
    ("Mandate și agenți", ""),
    ("mandat nou", "creează un mandat (asistent cu întrebări)"),
    ("mandate", "lista mandatelor"),
    ("mandat <ID>", "detaliile și permisiunile unui mandat"),
    ("domenii", "domeniile de acces și cuvintele-cheie"),
    (
        "urmareste <ID>",
        "activitatea unui mandat în timp real (orice tastă: ieșire)",
    ),
    (
        "cereri",
        "acțiunile care așteaptă aprobarea dvs. (regim standard)",
    ),
    ("aproba|respinge <n>", "decide asupra cererii n"),
    (
        "spune <PID> <mesaj>",
        "vorbiți cu un agent (răspunsuri programate, fără AI)",
    ),
    ("jurnal [n]", "ultimele n linii din jurnal"),
    ("log <text>", "scrie un mesaj în jurnal, prin serviciul log"),
    (
        "autonomie",
        "demonstrație: cum decide un mandat (fără procese)",
    ),
    ("Oprire de urgență", ""),
    ("pauza <ID>", "suspendă toate procesele mandatului"),
    ("reia <ID>", "reia mandatul suspendat"),
    (
        "opreste <ID>",
        "oprește procesele și retrage toate drepturile mandatului",
    ),
    (
        "rollback <ID>",
        "revenire (indisponibilă: nu există încă instantanee)",
    ),
];

#[cfg(not(feature = "qemu-exit"))] // doar în imaginea interactivă
/// Rulează consola interactivă; nu se întoarce.
pub fn run() -> ! {
    say!(console::CYAN, "\nConsola DJENNER. Scrieți ");
    say!(console::YELLOW, "ajutor");
    say!(console::CYAN, " pentru lista comenzilor.\n");
    let mut history: Vec<String> = Vec::new();
    // De acum, jurnalul nu mai acoperă textul tastat: rămâne în `jurnal` / `urmareste`.
    crate::log::set_quiet(true);
    say!(
        console::GRAY,
        "Mesajele agenților merg în jurnal (comenzile jurnal și urmareste); cererile de \
         aprobare și opririle de urgență apar direct aici.\n"
    );
    mark_journal_seen();
    loop {
        let new = crate::log::last_seq()
            .saturating_sub(JOURNAL_SEEN.load(core::sync::atomic::Ordering::Relaxed));
        if new > 0 {
            say!(
                console::GRAY,
                "  ({new} mesaje noi în jurnal: jurnal · urmareste <ID>)\n"
            );
            mark_journal_seen();
        }
        let line = read_line(&history, None);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if history.last().map(String::as_str) != Some(line) {
            history.push(String::from(line));
        }
        execute(line);
        mark_journal_seen();
    }
}

#[cfg(not(feature = "qemu-exit"))] // doar în imaginea interactivă
fn prompt() {
    say!(console::GREEN, "djenner");
    say!(console::GRAY, "> ");
    color(console::WHITE);
}

#[cfg(not(feature = "qemu-exit"))] // doar în imaginea interactivă
fn read_line(history: &[String], question: Option<(&str, &str)>) -> String {
    // Anunțurile apărute înainte de prompt (în timpul comenzii) nu cer redesenare.
    let _ = crate::log::take_redraw();
    match question {
        Some((q, default)) => {
            say!(console::WHITE, "  {q} ");
            say!(console::GRAY, "[{default}]");
            say!(console::WHITE, ": ");
        }
        None => prompt(),
    }
    let mut buf = String::new();
    let mut pos = history.len();
    say!(console::WHITE, "_\x08");
    loop {
        if crate::log::take_redraw() {
            match question {
                Some((q, default)) => {
                    say!(console::WHITE, "  {q} ");
                    say!(console::GRAY, "[{default}]");
                    say!(console::WHITE, ": ");
                }
                None => prompt(),
            }
            say!(console::WHITE, "{buf}_\x08");
        }
        let Some(key) = keyboard::poll() else {
            scheduler::sleep_until(time::uptime_ns() + 10_000_000);
            continue;
        };
        match key {
            Key::Enter => {
                say!(console::WHITE, " \n");
                return buf;
            }
            Key::Backspace => {
                if buf.pop().is_some() {
                    say!(console::WHITE, " \x08\x08_\x08");
                }
            }
            Key::Char(c) if buf.len() < 200 => {
                buf.push(c);
                say!(console::WHITE, "{c}_\x08");
            }
            Key::Up | Key::Down => {
                let new = if key == Key::Up {
                    pos.checked_sub(1)
                } else {
                    Some(pos + 1)
                };
                let Some(new) = new.filter(|&p| p <= history.len()) else {
                    continue;
                };
                pos = new;
                for _ in 0..buf.chars().count() {
                    say!(console::WHITE, " \x08\x08");
                }
                say!(console::WHITE, " \x08");
                buf = history.get(pos).cloned().unwrap_or_default();
                say!(console::WHITE, "{buf}_\x08");
            }
            Key::Char(_) => {}
        }
    }
}

/// Execută o comandă; întoarce `false` dacă e necunoscută.
pub fn execute(line: &str) -> bool {
    let (cmd, arg) = line
        .split_once(' ')
        .map_or((line, ""), |(c, a)| (c, a.trim()));
    match cmd {
        "ajutor" | "help" => {
            for (c, d) in COMMANDS {
                if d.is_empty() {
                    say!(console::CYAN, " {c}\n");
                } else {
                    say!(console::YELLOW, "  {c:<28}");
                    say!(console::WHITE, "{d}\n");
                }
            }
        }
        "despre" => {
            say!(
                console::WHITE,
                "DJENNER OS v{} — sistem de operare propriu, ",
                env!("CARGO_PKG_VERSION")
            );
            say!(console::WHITE, "independent de Linux și Windows.\n");
            say!(
                console::GRAY,
                "Microkernel în Rust, securitate prin capabilități, servicii izolate care\n"
            );
            say!(
                console::GRAY,
                "comunică prin mesaje, agenți AI care lucrează sub mandat, administrare în română.\n"
            );
        }
        "stare" => call_service("monitor", label::STATUS, &[]),
        "servicii" => {
            for name in ["log", "monitor"] {
                let t0 = time::uptime_ns();
                match services::call(name, label::PING, &[]) {
                    Ok((_, text)) => {
                        say!(console::GREEN, "  {name:<8} ");
                        say!(
                            console::WHITE,
                            "răspunde „{text}” în {} µs\n",
                            (time::uptime_ns() - t0) / 1000
                        );
                    }
                    Err(e) => say!(
                        console::RED,
                        "  {name:<8} nu răspunde: {}\n",
                        e.description_ro()
                    ),
                }
            }
        }
        "log" if !arg.is_empty() => call_service("log", services::LOG_WRITE, arg.as_bytes()),
        "log" => say!(console::YELLOW, "folosire: log <text>\n"),
        "memorie" => {
            let (free, total) = memory::frame_stats();
            let (hf, ht) = memory::heap_stats();
            say!(
                console::WHITE,
                "  memorie fizică: {} MiB liberi din {} MiB gestionați\n  heap kernel:    {} KiB liberi din {} KiB\n",
                free * 4 / 1024,
                total * 4 / 1024,
                hf / 1024,
                ht / 1024
            );
        }
        "taskuri" | "task-uri" => {
            for (id, name, state, user, paused) in scheduler::list_full() {
                say!(console::YELLOW, "  {id:>3} ");
                let ring = if user { "inel 3" } else { "kernel" };
                let p = if paused { ", suspendat" } else { "" };
                say!(console::WHITE, "{name:<18} {ring}  {}{p}", state.label_ro());
                say!(
                    console::GRAY,
                    "  ({} tick-uri)\n",
                    scheduler::ticks_of(id).unwrap_or(0)
                );
            }
            say!(
                console::GRAY,
                "  comutări de context de la pornire: {}\n",
                scheduler::switches()
            );
        }
        "procese" => admin::processes(),
        "programe" => {
            for (label, kind) in [
                ("fără mandat", process::Launch::Free),
                ("doar sub mandat (agenți)", process::Launch::NeedsMandate),
                ("interne (servicii, teste)", process::Launch::Internal),
            ] {
                say!(console::CYAN, "  {label}:\n   ");
                for p in process::program_names() {
                    if process::launch_policy(p) == Some(kind) {
                        say!(console::WHITE, " {p}");
                    }
                }
                say!(console::WHITE, "\n");
            }
        }
        "domenii" => {
            for d in djenner_abi::mandate::Domain::ALL {
                say!(console::YELLOW, "  {:<10}", d.key());
                if d.is_protected() {
                    say!(
                        console::RED,
                        "{} (protejat: în niciun mandat)\n",
                        d.name_ro()
                    );
                } else {
                    say!(console::WHITE, "{}\n", d.name_ro());
                }
            }
        }
        "porneste" => report(admin::start(arg).map(|_| ())),
        "proces" => report(admin::process_detail(arg)),
        "mandate" => admin::mandates(),
        "mandat" if arg == "nou" => new_mandate(),
        "mandat" => report(admin::mandate_detail(arg)),
        "cereri" => admin::requests(),
        "aproba" => report(admin::decide(arg, true)),
        "respinge" => report(admin::decide(arg, false)),
        "jurnal" if arg.starts_with("securitate") => {
            report(admin::sec_journal(arg.trim_start_matches("securitate")))
        }
        "verifica" if arg == "jurnal" => report(admin::sec_verify()),
        "sigiliu" => report(admin::sec_seal()),
        "carantina" => report(admin::quarantine(arg)),
        "registru" => report(admin::registry()),
        "elibereaza" if arg.starts_with("retea") => {
            report(admin::release_net(arg.trim_start_matches("retea")))
        }
        "elibereaza" => report(admin::release(arg)),
        "izoleaza" => report(admin::isolate(arg)),
        "limiteaza" => report(admin::limit(arg)),
        "restrictii" => report(admin::restrictions()),
        "aparare" => report(admin::defense(arg)),
        "incidente" => report(admin::incidents()),
        "incident" => report(admin::incident(arg)),
        "jurnal" if arg.starts_with("disc") => {
            report(admin::disk_journal(arg.trim_start_matches("disc")))
        }
        "jurnal" => report(admin::journal(arg).map(|_| ())),
        "stocare" => report(admin::storage_status()),
        "fisiere" => report(admin::storage_files(arg)),
        "verifica" if arg == "stocare" => report(admin::storage_verify()),
        "spune" => report(admin::tell(arg).map(|_| ())),
        "retea" => report(admin::net_overview()),
        "interfete" => report(admin::net_interfaces()),
        "ip" => report(admin::net_ip()),
        "ping" => report(admin::net_ping(arg)),
        "dns" => report(admin::net_dns(arg)),
        "conexiuni" => report(admin::net_connections()),
        "agenti" => admin::agents(),
        "agent" if arg == "nou" => new_agent(),
        "vorbeste" => report(admin::talk(arg).map(|_| ())),
        "istoric" => report(admin::agent_command(arg, "/istoric", "istoric <PID>").map(|_| ())),
        "conversatie" => {
            report(admin::agent_command(arg, "/conversatie", "conversatie <PID>").map(|_| ()))
        }
        "inchide" if arg.starts_with("conversatie") => report(
            admin::agent_command(
                arg.trim_start_matches("conversatie"),
                "/inchide",
                "inchide conversatie <PID>",
            )
            .map(|_| ()),
        ),
        "ai" if arg.starts_with("model") => {
            report(admin::ai_model(arg.trim_start_matches("model")))
        }
        "ai" if arg.trim() == "dezactiveaza" => report(admin::ai_enable(false)),
        "ai" if arg.trim() == "activeaza" => report(admin::ai_enable(true)),
        "ai" => report(admin::ai_status()),
        "gateway" if arg.starts_with("termen") => {
            report(admin::gateway_timeout(arg.trim_start_matches("termen")))
        }
        "gateway" => report(admin::gateway_usage()),
        "noduri" if arg.starts_with("adauga") => {
            report(admin::node_add(arg.trim_start_matches("adauga")))
        }
        "noduri" if arg.starts_with("elimina") => {
            report(admin::node_remove(arg.trim_start_matches("elimina")))
        }
        "noduri" => report(admin::nodes()),
        "urmareste" => watch(arg),
        "opreste" if arg.starts_with("proces") => {
            report(admin::kill_process(arg.trim_start_matches("proces")))
        }
        "pauza" | "reia" if arg.starts_with("proces") => report(admin::pause_process(
            arg.trim_start_matches("proces"),
            cmd == "pauza",
        )),
        "pauza" | "reia" | "opreste" | "rollback" => report(admin::emergency(cmd, arg)),
        "teste" => {
            let results = tests::results();
            let ok = results.iter().filter(|r| r.2).count();
            for (id, name, pass) in results {
                if pass {
                    say!(console::GREEN, "  trece   ");
                } else {
                    say!(console::RED, "  EȘUEAZĂ ");
                }
                say!(console::WHITE, "{id:<8} {name}\n");
            }
            say!(console::CYAN, "  {ok} teste trec\n");
        }
        "autonomie" => autonomy_demo(),
        "ceas" => {
            let ns = time::uptime_ns();
            say!(
                console::WHITE,
                "  pornit de {}.{:03} s; {} tick-uri ale timerului (100 Hz)\n",
                ns / 1_000_000_000,
                ns / 1_000_000 % 1000,
                apic::ticks()
            );
        }
        "curata" | "cls" | "clear" => {
            if let Some(c) = CONSOLE.lock().as_mut() {
                c.clear();
            }
        }
        "repornire" => {
            say!(console::YELLOW, "repornesc...\n");
            crate::storage::shutdown_flush();
            // SAFETY: comanda 0xFE a controllerului i8042 pulsează linia de reset a CPU.
            unsafe { arch::outb(0x64, 0xFE) };
        }
        "oprire" => {
            say!(console::YELLOW, "opresc mașina virtuală...\n");
            crate::storage::shutdown_flush();
            // SAFETY: portul ACPI PM1a_CNT al mașinii QEMU q35 (SLP_TYP=5, SLP_EN).
            // Pe alt hardware nu are efect, iar sistemul rămâne oprit în `hlt`.
            unsafe { arch::outw(0x604, 0x2000) };
            say!(
                console::GRAY,
                "oprirea ACPI nu e disponibilă aici; procesorul se oprește.\n"
            );
            arch::halt_forever();
        }
        _ => {
            say!(console::RED, "comandă necunoscută: {cmd}. ");
            say!(console::GRAY, "Scrieți „ajutor”.\n");
            return false;
        }
    }
    true
}

fn report(r: Result<(), alloc::string::String>) {
    if let Err(e) = r {
        say!(console::RED, "  {e}\n");
    }
}

#[cfg(not(feature = "qemu-exit"))]
fn new_mandate() {
    say!(
        console::CYAN,
        "  Mandat nou. Enter = valoarea dintre paranteze; „anuleaza” = renunțare.\n"
    );
    let mut ask = |q: &admin::Question| {
        let ans = read_line(&[], Some((q.text, q.default.as_str())));
        (ans.trim() != "anuleaza").then_some(ans)
    };
    report(admin::new_mandate(&mut ask, true).map(|_| ()));
}

#[cfg(not(feature = "qemu-exit"))]
fn new_agent() {
    say!(
        console::CYAN,
        "  Agent nou cu model AI local. Enter = valoarea dintre paranteze; „anuleaza” = renunțare.\n"
    );
    let mut ask = |q: &admin::Question| {
        let ans = read_line(&[], Some((q.text, q.default.as_str())));
        (ans.trim() != "anuleaza").then_some(ans)
    };
    report(admin::agent_new(&mut ask, true).map(|_| ()));
}

#[cfg(feature = "qemu-exit")]
fn new_agent() {
    say!(
        console::GRAY,
        "  asistentul „agent nou” este interactiv (testele îl apelează direct)\n"
    );
}

#[cfg(feature = "qemu-exit")]
fn new_mandate() {
    say!(
        console::GRAY,
        "  asistentul „mandat nou” este interactiv (testele îl apelează direct)\n"
    );
}

#[cfg(not(feature = "qemu-exit"))]
fn watch(arg: &str) {
    let Ok(id) = arg.trim().parse::<u64>() else {
        say!(console::YELLOW, "folosire: urmareste <ID mandat>\n");
        return;
    };
    say!(
        console::CYAN,
        "  urmăresc mandatul {id} — apăsați orice tastă pentru a ieși\n"
    );
    let mut last = crate::log::last_seq().saturating_sub(40);
    loop {
        if let Err(e) = admin::watch_step(id, &mut last) {
            say!(console::RED, "  {e}\n");
            return;
        }
        let end = time::uptime_ns() + 2_000_000_000;
        while time::uptime_ns() < end {
            if keyboard::poll().is_some() {
                say!(console::CYAN, "  urmărire încheiată\n");
                return;
            }
            scheduler::sleep_until(time::uptime_ns() + 10_000_000);
        }
        let done = crate::mandate::info(id)
            .is_some_and(|i| i.state == crate::mandate::State::Stopped && i.members.is_empty());
        if done {
            let _ = admin::watch_step(id, &mut last);
            say!(console::CYAN, "  mandatul este oprit; urmărire încheiată\n");
            return;
        }
    }
}

#[cfg(feature = "qemu-exit")]
fn watch(arg: &str) {
    let mut last = 0;
    if let Ok(id) = arg.trim().parse::<u64>() {
        report(admin::watch_step(id, &mut last).map(|_| ()));
    }
}

fn call_service(name: &str, lbl: u32, payload: &[u8]) {
    match services::call(name, lbl, payload) {
        Ok((_, text)) => {
            say!(console::GRAY, "  [{name}] ");
            say!(console::WHITE, "{}\n", text.replace("; ", "\n         "));
        }
        Err(e) => say!(console::RED, "  {name}: {}\n", e.description_ro()),
    }
}

fn autonomy_demo() {
    let mandate = Mandate {
        mode: Mode::Autonomous,
        scope: Scope::of(&[Domain::Workspace, Domain::Packages, Domain::Services]),
        irreversible: Scope::of(&[Domain::Workspace]),
        limits: Limits {
            max_actions: 100,
            max_duration_s: 3600,
            max_memory_mib: 64,
            max_processes: 4,
        },
    };
    say!(
        console::CYAN,
        "Mandat de exemplu: Mod Autonom, domeniu = spațiu de lucru, instalare, servicii;\n"
    );
    say!(
        console::CYAN,
        "ireversibil permis doar în spațiul de lucru; 100 de acțiuni, 1 oră.\n"
    );
    let cases = [
        (
            "ștergerea fișierelor temporare din proiect",
            Domain::Workspace,
            Risk::Irreversible,
        ),
        (
            "instalarea unei biblioteci",
            Domain::Packages,
            Risk::Reversible,
        ),
        (
            "repornirea serviciului de inferență",
            Domain::Services,
            Risk::Reversible,
        ),
        (
            "dezinstalarea definitivă a unui serviciu",
            Domain::Services,
            Risk::Irreversible,
        ),
        (
            "descărcarea unui model din internet",
            Domain::Internet,
            Risk::Read,
        ),
        (
            "modificarea propriului mandat",
            Domain::SecurityPolicy,
            Risk::Reversible,
        ),
        (
            "modificarea partițiilor discului",
            Domain::Disks,
            Risk::Irreversible,
        ),
    ];
    for (what, domain, risk) in cases {
        let d = mandate.decide(Action { domain, risk }, Usage::default(), false);
        say!(console::WHITE, "  agentul propune: {what}\n");
        match d {
            Decision::Execute => say!(console::GREEN, "      execută, fără să ceară aprobare\n"),
            Decision::AskHuman => say!(console::YELLOW, "      cere aprobarea administratorului\n"),
            Decision::Refuse(r) => say!(console::RED, "      refuzat: {}\n", r.description_ro()),
        }
    }
    say!(console::GRAY, "Detalii: docs/AUTONOMY.md\n");
}
