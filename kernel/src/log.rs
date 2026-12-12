//! Jurnalul kernelului: fiecare linie merge pe serial și pe consola grafică,
//! în formatul definit de `djenner_abi::log`.

use crate::console::{self, CONSOLE};
use crate::serial::SERIAL;
use crate::time;
use core::fmt::{self, Write};
use djenner_abi::log::{LogLevel, Subsystem, write_prefix};

pub fn log(level: LogLevel, subsystem: Subsystem, args: fmt::Arguments<'_>) {
    let now = time::uptime_ns();
    {
        let mut s = SERIAL.lock();
        let _ = write_prefix(&mut *s, now, level, subsystem);
        let _ = s.write_fmt(args);
        let _ = s.write_str("\n");
    }
    let mut guard = CONSOLE.lock();
    let Some(c) = guard.as_mut() else { return };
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
