//! Jurnalul kernelului: fiecare linie merge pe serial și pe consola grafică,
//! în formatul definit de `djenner_abi::log`.

use crate::console::{self, CONSOLE};
use crate::serial::SERIAL;
use crate::sync::SpinLock;
use crate::time;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use djenner_abi::log::{LogLevel, Subsystem, write_prefix};

/// O linie păstrată în memorie (pentru comenzile `jurnal` și `urmareste`).
pub struct Line {
    pub seq: u64,
    pub time_ns: u64,
    pub level: LogLevel,
    pub text: String,
}

const RING_CAPACITY: usize = 256;

static RING: SpinLock<VecDeque<Line>> = SpinLock::new(VecDeque::new());
static SEQ: AtomicU64 = AtomicU64::new(0);
/// Consola interactivă rulează: liniile obișnuite nu mai sunt desenate pe ecran
/// (ar acoperi textul tastat), ci păstrate pentru `jurnal` / `urmareste`.
static QUIET: AtomicBool = AtomicBool::new(false);

/// Un anunț a fost desenat peste prompt: consola trebuie să-l redeseneze.
static REDRAW: AtomicBool = AtomicBool::new(false);

/// `true` (o singură dată) dacă promptul trebuie redesenat după un anunț.
pub fn take_redraw() -> bool {
    REDRAW.swap(false, Ordering::Relaxed)
}

/// Activează sau dezactivează modul liniștit al ecranului.
pub fn set_quiet(on: bool) {
    QUIET.store(on, Ordering::Relaxed);
}

/// Numărul de ordine al ultimei linii scrise.
pub fn last_seq() -> u64 {
    SEQ.load(Ordering::Relaxed)
}

/// Liniile cu numărul de ordine mai mare decât `after` (cel mult ultimele 256).
pub fn since(after: u64) -> Vec<(u64, u64, LogLevel, String)> {
    RING.lock()
        .iter()
        .filter(|l| l.seq > after)
        .map(|l| (l.seq, l.time_ns, l.level, l.text.clone()))
        .collect()
}

/// Neutralizează textul venit de la un proces (G1): fără caractere de control, deci fără
/// linii noi care să imite liniile kernelului. `\n` devine `⏎`, restul devin `·`.
pub fn sanitize(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\n' | '\r' => '⏎',
            c if c.is_control() => '·',
            // Caractere de control ale direcției textului (pot inversa vizual o linie).
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => '·',
            c => c,
        })
        .collect()
}

pub fn log(level: LogLevel, subsystem: Subsystem, args: fmt::Arguments<'_>) {
    write_line(level, subsystem, args, false);
}

/// Ca [`log`], dar linia apare pe ecran și în modul liniștit (ex. cererile de aprobare).
pub fn announce(level: LogLevel, subsystem: Subsystem, args: fmt::Arguments<'_>) {
    write_line(level, subsystem, args, true);
}

fn write_line(level: LogLevel, subsystem: Subsystem, args: fmt::Arguments<'_>, force: bool) {
    let now = time::uptime_ns();
    {
        let mut s = SERIAL.lock();
        let _ = write_prefix(&mut *s, now, level, subsystem);
        let _ = s.write_fmt(args);
        let _ = s.write_str("\n");
    }
    if crate::memory::heap_ready() {
        let mut text = String::new();
        let _ = text.write_fmt(args);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed) + 1;
        let mut r = RING.lock();
        if r.len() == RING_CAPACITY {
            r.pop_front();
        }
        r.push_back(Line {
            seq,
            time_ns: now,
            level,
            text,
        });
    }
    let quiet = QUIET.load(Ordering::Relaxed);
    if quiet && !force && level != LogLevel::Error {
        return;
    }
    let mut guard = CONSOLE.lock();
    let Some(c) = guard.as_mut() else { return };
    if quiet {
        // Consola interactivă: anunțul începe pe un rând nou, iar promptul se redesenează.
        let _ = c.write_str("\n");
        REDRAW.store(true, Ordering::Relaxed);
    }
    let level_color = match level {
        LogLevel::Error => console::RED,
        LogLevel::Warn => console::YELLOW,
        LogLevel::Info => console::GREEN,
        _ => console::GRAY,
    };
    let (secs, micros) = (now / 1_000_000_000, (now % 1_000_000_000) / 1_000);
    c.set_fg(console::GRAY);
    let _ = write!(c, "[{secs:>4}.{micros:06}] ");
    c.set_fg(level_color);
    let _ = write!(c, "{:<8} ", level.label_ro());
    c.set_fg(console::CYAN);
    let _ = write!(c, "{:<5} ", subsystem.tag());
    c.set_fg(console::WHITE);
    let _ = c.write_fmt(args);
    let _ = c.write_str("\n");
}

/// `kannounce!(Warn, Services, "...")`: apare pe ecran chiar și în modul liniștit.
#[macro_export]
macro_rules! kannounce {
    ($level:ident, $sub:ident, $($arg:tt)*) => {
        $crate::log::announce(
            djenner_abi::log::LogLevel::$level,
            djenner_abi::log::Subsystem::$sub,
            format_args!($($arg)*),
        )
    };
}

/// `klog!(Info, Memory, "{} MiB", n)`
#[macro_export]
macro_rules! klog {
    ($level:ident, $sub:ident, $($arg:tt)*) => {
        $crate::log::log(
            djenner_abi::log::LogLevel::$level,
            djenner_abi::log::Subsystem::$sub,
            format_args!($($arg)*),
        )
    };
}
