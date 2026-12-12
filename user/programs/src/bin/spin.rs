//! Proces care nu se termină singur (pentru testele de preempție și oprire).
#![no_std]
#![no_main]

djenner_rt::entry!(main);

fn main() -> i64 {
    let mut n: u64 = 0;
    loop {
        n = n.wrapping_add(1);
        core::hint::black_box(n);
    }
}
