//! Primul program din spațiul utilizator: verifică nivelul de privilegiu (CPL).
#![no_std]
#![no_main]

djenner_rt::entry!(main);

fn main() -> i64 {
    let cs: u16;
    // SAFETY: citirea registrului CS este permisă în orice inel.
    unsafe {
        core::arch::asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags))
    };
    let cpl = cs & 3;
    djenner_rt::logf!("salut din spațiul utilizator: rulez în inelul {cpl}");
    if cpl == 3 { 0 } else { 1 }
}
