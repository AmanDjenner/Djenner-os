//! Revocare în același proces: handle-urile derivate dispar, rădăcina rămâne.
#![no_std]
#![no_main]

use djenner_rt::abi::cap::Rights;
use djenner_rt::abi::error::ErrorCode;

djenner_rt::entry!(main);

fn main() -> i64 {
    let Ok((a, _b)) = djenner_rt::channel_create() else {
        return 1;
    };
    let Ok(d1) = djenner_rt::handle_restrict(a, Rights::SEND | Rights::GRANT) else {
        return 2;
    };
    let Ok(d2) = djenner_rt::handle_restrict(d1, Rights::SEND) else {
        return 3;
    };
    match djenner_rt::handle_inspect(d2) {
        Ok((_, r)) if r == Rights::SEND.bits() => {}
        _ => return 4,
    }
    // Drepturile nu cresc la derivare.
    match djenner_rt::handle_restrict(d2, Rights::SEND | Rights::RECV | Rights::GRANT) {
        Ok(d3) => match djenner_rt::handle_inspect(d3) {
            Ok((_, r)) if r == Rights::SEND.bits() => {}
            _ => return 5,
        },
        Err(_) => return 5,
    }
    if djenner_rt::handle_revoke(a).is_err() {
        return 6;
    }
    if djenner_rt::handle_inspect(d1).err() != Some(ErrorCode::InvalidHandle)
        || djenner_rt::handle_inspect(d2).err() != Some(ErrorCode::InvalidHandle)
    {
        return 7;
    }
    if djenner_rt::handle_inspect(a).is_err() {
        return 8;
    }
    0
}
