//! Timpul de la pornire. Până la calibrarea TSC (M5) întoarce 0.

use crate::arch::rdtsc;
use core::sync::atomic::{AtomicU64, Ordering};

static TSC_PER_MS: AtomicU64 = AtomicU64::new(0);
static TSC_BOOT: AtomicU64 = AtomicU64::new(0);

/// Înregistrează frecvența TSC măsurată și momentul de referință.
pub fn set_tsc_calibration(per_ms: u64, boot: u64) {
    TSC_BOOT.store(boot, Ordering::Relaxed);
    TSC_PER_MS.store(per_ms, Ordering::Release);
}

/// Măsoară frecvența TSC cu PIT (50 ms) și pornește ceasul de la acest moment.
pub fn calibrate() -> u64 {
    let start = rdtsc();
    crate::pit::sleep_ms(50);
    let per_ms = (rdtsc() - start) / 50;
    set_tsc_calibration(per_ms.max(1), start);
    per_ms
}

pub fn tsc_per_ms() -> u64 {
    TSC_PER_MS.load(Ordering::Acquire)
}

pub fn uptime_ns() -> u64 {
    let per_ms = tsc_per_ms();
    if per_ms == 0 {
        return 0;
    }
    let ticks = rdtsc().saturating_sub(TSC_BOOT.load(Ordering::Relaxed));
    ((u128::from(ticks) * 1_000_000) / u128::from(per_ms)) as u64
}
