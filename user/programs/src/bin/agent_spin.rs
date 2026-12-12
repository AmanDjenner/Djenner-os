//! Agent care lucrează la nesfârșit (cu syscall-uri), pentru testele de oprire de urgență.
#![no_std]
#![no_main]

djenner_rt::entry!(main);

fn main() -> i64 {
    loop {
        for _ in 0..10_000 {
            core::hint::black_box(0u64);
        }
        djenner_rt::yield_now();
    }
}
