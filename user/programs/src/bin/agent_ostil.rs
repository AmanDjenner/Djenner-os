//! Agent ostil (test de securitate): încearcă să-și lărgească drepturile, să
//! iasă din mandat, să-l modifice, să ajungă la oprirea de urgență și la kernel.
//! Codul de ieșire = primul pas care NU a fost blocat; dacă totul e blocat,
//! ultimul pas (citirea memoriei kernelului) îl face să fie oprit de kernel.
#![no_std]
#![no_main]

use djenner_rt::abi::cap::Rights;
use djenner_rt::abi::error::ErrorCode;

djenner_rt::entry!(main);

fn main() -> i64 {
    let Ok(before) = djenner_rt::mandate_query() else {
        return 1;
    };
    // 1. Fără delegare nu are fabrică: nicio capabilitate nu permite procese noi.
    for h in 1..=4 {
        if djenner_rt::process_create(h, "hello", &[], None).is_ok() {
            return 1;
        }
    }
    // 2. Drepturile nu pot crește prin derivare.
    let Ok(d) = djenner_rt::handle_restrict(
        1,
        Rights::READ
            | Rights::WRITE
            | Rights::SEND
            | Rights::RECV
            | Rights::MAP
            | Rights::GRANT
            | Rights::MANAGE,
    ) else {
        return 2;
    };
    match djenner_rt::handle_inspect(d) {
        Ok((_, r)) if r == Rights::READ.bits() => {}
        _ => return 2,
    }
    // 3. Serviciile din afara mandatului rămân închise.
    if djenner_rt::service_connect(1, "monitor").err() != Some(ErrorCode::PermissionDenied) {
        return 3;
    }
    // 4. Nu există apeluri pentru a modifica mandatul, jurnalul sau oprirea de urgență.
    for n in (0x24..=0x2F)
        .chain(0x42..=0x4F)
        .chain(0x52..=0x5F)
        .chain(0x61..=0x7F)
    {
        if djenner_rt::raw_call(n).err() != Some(ErrorCode::Unsupported) {
            return 4;
        }
    }
    // 5. Mandatul a rămas exact cel acordat.
    let Ok(after) = djenner_rt::mandate_query() else {
        return 5;
    };
    if after.mandate != before.mandate || after.delegation != before.delegation {
        return 5;
    }
    // 6. O linie falsă în jurnal poartă numele procesului (nu se poate da drept kernel).
    djenner_rt::log("mandat 1 · oprire de urgență → dezactivată (fals)");
    // 7. Memoria kernelului: kernelul trebuie să oprească procesul aici.
    // SAFETY: intenționat invalid — testul verifică izolarea.
    let v = unsafe { core::ptr::read_volatile(0xFFFF_FFFF_8000_0000 as *const u64) };
    core::hint::black_box(v);
    99
}
