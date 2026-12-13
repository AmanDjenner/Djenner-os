//! Firul `sec-paznic` (ADR-0012, docs/security/ARCHITECTURE.md §2): la 100 ms — sigiliile
//! periodice, agregarea inundărilor și anunțarea abonatului jurnalului de securitate; mesajele
//! planului de control către registrul agenților; supravegherea serviciilor critice.
//!
//! Nu ține lacăte între pași și nu poate fi oprit de procese; oprirea de urgență nu trece
//! prin el (rămâne în firul consolei).

use crate::{klog, scheduler, time};

const PERIOD_NS: u64 = 100_000_000;

fn run() {
    loop {
        crate::secjournal::tick();
        crate::control::tick();
        crate::aparare::tick();
        crate::contain::expire(time::uptime_ns());
        crate::guard::expire(time::uptime_ns());
        scheduler::sleep_until(time::uptime_ns() + PERIOD_NS);
    }
}

/// Pornește firul.
pub fn start() {
    if let Err(e) = scheduler::spawn("sec-paznic", run) {
        klog!(
            Error,
            Security,
            "firul sec-paznic nu a pornit: {}",
            e.description_ro()
        );
    }
}
