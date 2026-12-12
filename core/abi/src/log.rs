//! Jurnalizare de diagnostic: niveluri, subsisteme și formatul liniilor.
//!
//! Format linie (serial, consolă, fișier):
//!
//! ```text
//! [    0.001234] INFO     mem: 254 MiB disponibili
//! ```
//!
//! Etichetele de nivel sunt în limba română. Subsistemele folosesc
//! identificatori scurți ASCII, ușor de filtrat de unelte.

use core::fmt;

/// Nivelul de severitate. Valoare mai mică = mai grav.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    /// Eroare; operația a eșuat.
    Error = 1,
    /// Situație neobișnuită, dar sistemul continuă.
    Warn = 2,
    /// Eveniment normal, relevant pentru administrator.
    Info = 3,
    /// Detalii pentru depanare.
    Debug = 4,
    /// Urmărire foarte detaliată.
    Trace = 5,
}

impl LogLevel {
    /// Conversie din valoarea brută (de exemplu din syscall-ul `Log`).
    pub const fn from_raw(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Error,
            2 => Self::Warn,
            3 => Self::Info,
            4 => Self::Debug,
            5 => Self::Trace,
            _ => return None,
        })
    }

    /// Eticheta în limba română.
    pub const fn label_ro(self) -> &'static str {
        match self {
            Self::Error => "EROARE",
            Self::Warn => "AVERTIZ",
            Self::Info => "INFO",
            Self::Debug => "DEPANARE",
            Self::Trace => "DETALIU",
        }
    }

    /// `true` dacă un mesaj de acest nivel trece de pragul `max`.
    pub fn enabled(self, max: LogLevel) -> bool {
        self <= max
    }
}

/// Subsistemul care emite mesajul.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subsystem {
    /// Bootloader și predarea controlului.
    Boot = 1,
    /// Inițializarea procesorului (GDT, TSS, CPUID).
    Cpu = 2,
    /// Managerul de memorie.
    Memory = 3,
    /// Întreruperi și excepții.
    Interrupts = 4,
    /// Planificatorul.
    Scheduler = 5,
    /// Comunicare între procese.
    Ipc = 6,
    /// Drivere.
    Drivers = 7,
    /// Nucleul de securitate și auditul.
    Security = 8,
    /// Servicii de sistem.
    Services = 9,
    /// Infrastructura AI.
    Ai = 10,
}

impl Subsystem {
    /// Conversie din valoarea brută.
    pub const fn from_raw(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Boot,
            2 => Self::Cpu,
            3 => Self::Memory,
            4 => Self::Interrupts,
            5 => Self::Scheduler,
            6 => Self::Ipc,
            7 => Self::Drivers,
            8 => Self::Security,
            9 => Self::Services,
            10 => Self::Ai,
            _ => return None,
        })
    }

    /// Identificatorul scurt folosit în loguri.
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Boot => "boot",
            Self::Cpu => "cpu",
            Self::Memory => "mem",
            Self::Interrupts => "int",
            Self::Scheduler => "sched",
            Self::Ipc => "ipc",
            Self::Drivers => "drv",
            Self::Security => "sec",
            Self::Services => "svc",
            Self::Ai => "ai",
        }
    }
}

/// Scrie prefixul standard al unei linii de log.
pub fn write_prefix<W: fmt::Write>(
    out: &mut W,
    uptime_ns: u64,
    level: LogLevel,
    subsystem: Subsystem,
) -> fmt::Result {
    let secs = uptime_ns / 1_000_000_000;
    let micros = (uptime_ns % 1_000_000_000) / 1_000;
    write!(
        out,
        "[{secs:>5}.{micros:06}] {:<8} {}: ",
        level.label_ro(),
        subsystem.tag()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;

    #[test]
    fn prefix_format_stabil() {
        let mut s = String::new();
        write_prefix(&mut s, 1_234_000, LogLevel::Info, Subsystem::Memory).unwrap();
        assert_eq!(s, "[    0.001234] INFO     mem: ");

        let mut s = String::new();
        write_prefix(&mut s, 75_000_000_001, LogLevel::Error, Subsystem::Ai).unwrap();
        assert_eq!(s, "[   75.000000] EROARE   ai: ");
    }

    #[test]
    fn filtrare_dupa_nivel() {
        assert!(LogLevel::Error.enabled(LogLevel::Info));
        assert!(LogLevel::Info.enabled(LogLevel::Info));
        assert!(!LogLevel::Debug.enabled(LogLevel::Info));
    }

    #[test]
    fn round_trip_valori_brute() {
        for v in 1..=5 {
            assert_eq!(LogLevel::from_raw(v).map(|l| l as u8), Some(v));
        }
        for v in 1..=10 {
            assert_eq!(Subsystem::from_raw(v).map(|s| s as u8), Some(v));
        }
        assert_eq!(LogLevel::from_raw(0), None);
        assert_eq!(Subsystem::from_raw(11), None);
    }
}
