//! Serviciu defect intenționat: la prima cerere accesează o adresă nulă.
#![no_std]
#![no_main]

djenner_rt::entry!(main);

fn main() -> i64 {
    djenner_rt::service::serve(1, |_, _, _| {
        // SAFETY: intenționat greșit — kernelul trebuie să oprească doar acest proces.
        let v = unsafe { core::ptr::read_volatile(0x10 as *const u64) };
        core::hint::black_box(v);
        Ok(())
    })
}
