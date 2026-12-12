//! Atac: citește memoria kernelului. Kernelul trebuie să oprească procesul.
#![no_std]
#![no_main]

djenner_rt::entry!(main);

fn main() -> i64 {
    // SAFETY: intenționat nesigur — testăm că protecția paginilor îl oprește.
    let v = unsafe { (0xFFFF_FFFF_8000_0000u64 as *const u64).read_volatile() };
    djenner_rt::logf!("EROARE DE SECURITATE: am citit memoria kernelului: {v:x}");
    99
}
