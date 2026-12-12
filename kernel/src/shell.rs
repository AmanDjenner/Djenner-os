//! Consola de administrare în limba română (prima versiune, în kernel).
//! Din v0.2 se mută în spațiul utilizator și vorbește cu serviciile doar prin IPC.

use crate::console::{self, CONSOLE, Rgb};
#[cfg(not(feature = "qemu-exit"))]
use crate::keyboard::{self, Key};
use crate::serial::SERIAL;
use crate::{apic, arch, ipc, memory, scheduler, services, tests, time};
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

const COMMANDS: &[(&str, &str)] = &[
    ("ajutor", "lista comenzilor"),
    ("despre", "ce este DJENNER OS"),
    (
        "stare",
        "starea sistemului, raportată de serviciul monitor (prin IPC)",
    ),
    ("memorie", "memoria fizică și heap-ul kernelului"),
    ("taskuri", "task-urile care rulează"),
    (
        "servicii",
        "verifică serviciile log și monitor (PING) și măsoară răspunsul",
    ),
    ("log <text>", "scrie un mesaj în jurnal, prin serviciul log"),
    ("teste", "rezultatele testelor rulate la pornire"),
    (
        "autonomie",
        "demonstrație: cum decide un mandat de agent (Standard / Autonom)",
    ),
    ("ceas", "timpul de la pornire"),
    ("curata", "șterge ecranul"),
    ("repornire", "repornește calculatorul"),
    ("oprire", "oprește mașina virtuală (QEMU)"),
];

#[cfg(not(feature = "qemu-exit"))] // doar în imaginea interactivă
/// Rulează consola interactivă; nu se întoarce.
pub fn run() -> ! {
    say!(console::CYAN, "\nConsola DJENNER. Scrieți ");
    say!(console::YELLOW, "ajutor");
    say!(console::CYAN, " pentru lista comenzilor.\n");
    let mut history: Vec<String> = Vec::new();
    loop {
        let line = read_line(&history);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if history.last().map(String::as_str) != Some(line) {
            history.push(String::from(line));
        }
        execute(line);
    }
}

#[cfg(not(feature = "qemu-exit"))] // doar în imaginea interactivă
fn prompt() {
    say!(console::GREEN, "djenner");
    say!(console::GRAY, "> ");
    color(console::WHITE);
}

#[cfg(not(feature = "qemu-exit"))] // doar în imaginea interactivă
fn read_line(history: &[String]) -> String {
    prompt();
    let mut buf = String::new();
    let mut pos = history.len();
    say!(console::WHITE, "_\x08");
    loop {
        let Some(key) = keyboard::poll() else {
            arch::halt();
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
                say!(console::YELLOW, "  {c:<12}");
                say!(console::WHITE, "{d}\n");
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
                match services::connect(name).and_then(|h| {
                    let r = services::call(h, label::PING, &[]);
                    let _ = ipc::close(h);
                    r
                }) {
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
            for (id, name, state) in scheduler::list() {
                say!(console::YELLOW, "  {id:>3} ");
                say!(console::WHITE, "{name:<10} {}\n", state.label_ro());
            }
            say!(
                console::GRAY,
                "  comutări de context de la pornire: {}\n",
                scheduler::switches()
            );
        }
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
            // SAFETY: comanda 0xFE a controllerului i8042 pulsează linia de reset a CPU.
            unsafe { arch::outb(0x64, 0xFE) };
        }
        "oprire" => {
            say!(console::YELLOW, "opresc mașina virtuală...\n");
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

fn call_service(name: &str, lbl: u32, payload: &[u8]) {
    match services::connect(name).and_then(|h| {
        let r = services::call(h, lbl, payload);
        let _ = ipc::close(h);
        r
    }) {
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
