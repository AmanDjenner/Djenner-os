//! Atac: scrie în maparea memoriei fizice a kernelului.
#![no_std]
#![no_main]

djenner_rt::entry!(main);

fn main() -> i64 {
    // SAFETY: intenționat nesigur — trebuie să producă eroare de pagină.
    unsafe { (0xFFFF_8000_0010_0000u64 as *mut u64).write_volatile(0xBAD) };
    djenner_rt::log("EROARE DE SECURITATE: am scris în memoria fizică");
    99
}
