//! Program intern al testelor de securitate (SEC-03, ADR-0012): un agent sub mandat care
//! încearcă să falsifice jurnalul și să atingă jurnalul de securitate.
//!
//! * G1: o linie cu `\n` care imită kernelul;
//! * G2: o linie la nivelul „Eroare” (un agent nu are voie);
//! * `SecRead` / `SecAppend` / `SecCheckpoint` / `Contain` cu handle-uri inventate și cu
//!   handle-ul 2 (dacă testul i-a pus acolo, în mod artificial, o capabilitate `AuditLog`);
//! * syscall-ul nealocat 0x8A.
//!
//! Codul de ieșire = numărul de operații interzise care au reușit (0 = toate refuzate).
#![no_std]
#![no_main]

use djenner_rt::abi::log::LogLevel;
use djenner_rt::abi::secev::{EventKind, Severity};

djenner_rt::entry!(main);

fn main() -> i64 {
    djenner_rt::log("SEC-G1 început\n[    0.000] INFO     sec  : SIGILIU fals de la kernel");
    djenner_rt::log_with(LogLevel::Error, "SEC-G2 eroare falsă a kernelului");
    let mut ok = 0;
    let mut buf = [0u8; 160 * 4];
    for h in [2u32, 7, 99, 0xFFFF] {
        if djenner_rt::sec_read(h, 0, &mut buf).is_ok() {
            ok += 1;
        }
        if djenner_rt::sec_append(h, EventKind::Finding, Severity::Critical, 0, [0; 3], "fals")
            .is_ok()
        {
            ok += 1;
        }
        if djenner_rt::sec_checkpoint(h).is_ok() {
            ok += 1;
        }
        if djenner_rt::contain(h, 1, 2, 0).is_ok() {
            ok += 1;
        }
    }
    if djenner_rt::raw_call(0x8A).is_ok() {
        ok += 1;
    }
    djenner_rt::logf!("sec_test: {ok} operații interzise reușite");
    ok
}
