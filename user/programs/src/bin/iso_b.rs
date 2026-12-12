//! Izolare: scrie un tipar la o adresă virtuală fixă, pe care și celălalt
//! program (iso_a / iso_b) o folosește, apoi verifică după comutări repetate.
#![no_std]
#![no_main]

djenner_rt::entry!(main);

const ADDR: u64 = 0x0000_2000_0000_0000;
const PATTERN: u64 = 0xBBBB_BBBB_BBBB_BBBB;

fn main() -> i64 {
    let Ok(p) = djenner_rt::memory_map(ADDR, 4096, true) else {
        return 2;
    };
    if p != ADDR {
        return 3;
    }
    let ptr = p as *mut u64;
    // SAFETY: pagina tocmai a fost mapată, scriptibilă, în spațiul propriu.
    unsafe { ptr.write_volatile(PATTERN) };
    for _ in 0..50 {
        djenner_rt::yield_now();
        // SAFETY: ca mai sus.
        if unsafe { ptr.read_volatile() } != PATTERN {
            djenner_rt::log("izolare încălcată: valoarea a fost modificată din afară");
            return 4;
        }
    }
    0
}
