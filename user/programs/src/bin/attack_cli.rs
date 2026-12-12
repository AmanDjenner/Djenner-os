//! Atac: dezactivează întreruperile (instrucțiune privilegiată).
#![no_std]
#![no_main]

djenner_rt::entry!(main);

fn main() -> i64 {
    // SAFETY: intenționat — `cli` în inelul 3 produce #GP.
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
    djenner_rt::log("EROARE DE SECURITATE: am executat cli");
    99
}
