//! Ține un handle primit de la kernel (handle 1) până când acesta este revocat.
#![no_std]
#![no_main]

use djenner_rt::abi::error::ErrorCode;

djenner_rt::entry!(main);

fn main() -> i64 {
    loop {
        match djenner_rt::handle_inspect(1) {
            Ok(_) => djenner_rt::sleep_ns(5_000_000),
            Err(ErrorCode::InvalidHandle) => {
                djenner_rt::log("capabilitatea mea a fost revocată");
                return 0;
            }
            Err(_) => return 2,
        }
    }
}
