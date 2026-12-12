//! Memorie: alocare, scriere/citire, eliberare, realocare și cota per proces.
#![no_std]
#![no_main]

use djenner_rt::abi::error::ErrorCode;

djenner_rt::entry!(main);

fn main() -> i64 {
    const LEN: u64 = 1 << 20;
    let Ok(a) = djenner_rt::memory_map(0, LEN, true) else {
        return 1;
    };
    let words = (LEN / 8) as usize;
    // SAFETY: regiunea de 1 MiB tocmai a fost mapată, scriptibilă.
    let s = unsafe { core::slice::from_raw_parts_mut(a as *mut u64, words) };
    if s.iter().any(|&w| w != 0) {
        return 2; // memoria nouă trebuie să fie zero (nu scurgem date de la alte procese)
    }
    for (i, w) in s.iter_mut().enumerate() {
        *w = i as u64 ^ 0x5A5A;
    }
    if s.iter().enumerate().any(|(i, &w)| w != i as u64 ^ 0x5A5A) {
        return 3;
    }
    if djenner_rt::memory_unmap(a, LEN).is_err() {
        return 4;
    }
    if djenner_rt::memory_unmap(a, 4096) != Err(ErrorCode::InvalidArgument) {
        return 5; // eliberare dublă
    }
    // Peste cota implicită a unui proces (64 MiB): refuzat.
    if djenner_rt::memory_map(0, 128 << 20, true) != Err(ErrorCode::NoMemory) {
        return 6;
    }
    let Ok(b) = djenner_rt::memory_map(0, 8192, false) else {
        return 7;
    };
    // SAFETY: mapat doar pentru citire; citirea e permisă.
    if unsafe { (b as *const u64).read_volatile() } != 0 {
        return 8;
    }
    0
}
