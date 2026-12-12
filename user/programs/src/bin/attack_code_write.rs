//! Atac: își modifică propriul cod (paginile de cod sunt doar citire, W^X).
#![no_std]
#![no_main]

djenner_rt::entry!(main);

fn main() -> i64 {
    let code = main as *const () as u64;
    // SAFETY: intenționat — scrierea în .text trebuie să producă eroare de pagină.
    unsafe { (code as *mut u8).write_volatile(0xCC) };
    djenner_rt::log("EROARE DE SECURITATE: am modificat codul");
    99
}
