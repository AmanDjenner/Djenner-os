//! Creează un proces copil prin syscall (handle 1 = fabrica de procese).
#![no_std]
#![no_main]

use djenner_rt::abi::cap::ObjectKind;
use djenner_rt::abi::error::ErrorCode;

djenner_rt::entry!(main);

fn main() -> i64 {
    let Ok(child) = djenner_rt::process_create(1, "hello", &[], None) else {
        return 1;
    };
    match djenner_rt::handle_inspect(child) {
        Ok((kind, _)) if kind == ObjectKind::Task as u32 => {}
        _ => return 2,
    }
    if djenner_rt::process_create(1, "nu-exista", &[], None).err() != Some(ErrorCode::NotFound) {
        return 3;
    }
    // Handle-ul copilului nu este o fabrică.
    if djenner_rt::process_create(child, "hello", &[], None).err() != Some(ErrorCode::InvalidHandle)
    {
        return 4;
    }
    djenner_rt::log("am creat procesul copil „hello”");
    0
}
