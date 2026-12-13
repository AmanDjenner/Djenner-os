//! Program intern al testelor de securitate (SEC-06): inundă magistrala de evenimente cu
//! apeluri refuzate (handle-uri invalide). Kernelul trebuie să rămână disponibil, să
//! limiteze evenimentele (50/s per proces) și să raporteze surplusul ca `Flood`.
#![no_std]
#![no_main]

djenner_rt::entry!(main);

fn main() -> i64 {
    let mut b = [0u8; 160];
    for i in 0..2000u32 {
        let _ = djenner_rt::sec_read(1000 + (i % 7), 0, &mut b);
    }
    djenner_rt::log("sec_flood: 2000 apeluri refuzate trimise");
    0
}
