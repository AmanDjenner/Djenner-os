//! Client de test: 1000 de apeluri RPC către echo_server (alt proces), cu
//! verificarea conținutului; apoi verifică drepturile handle-ului (doar SEND).
#![no_std]
#![no_main]

use core::fmt::Write;
use djenner_rt::abi::error::ErrorCode;
use djenner_rt::abi::ipc::{MESSAGE_MAX, MessageFlags, label};

djenner_rt::entry!(main);

const ECHO: u32 = label::SERVICE_BASE + 0x100;

fn main() -> i64 {
    let mut reply = [0u8; MESSAGE_MAX];
    let t0 = djenner_rt::clock_ns();
    for i in 0..1000u32 {
        let mut msg = djenner_rt::Text::<32>::new();
        let _ = write!(msg, "mesajul {i}");
        let Ok(h) = djenner_rt::call(1, ECHO, msg.as_str().as_bytes(), &mut reply) else {
            return 1;
        };
        let n = h.payload_len as usize;
        if !h.flags.contains(MessageFlags::REPLY) || &reply[16..16 + n] != msg.as_str().as_bytes() {
            return 2;
        }
    }
    let us = (djenner_rt::clock_ns() - t0) / 1000;
    djenner_rt::logf!(
        "1000 de apeluri RPC între procese în {us} µs ({} µs/apel)",
        us / 1000
    );
    // Handle-ul primit are doar SEND: primirea trebuie refuzată.
    let mut buf = [0u8; MESSAGE_MAX];
    if djenner_rt::recv(1, &mut buf).err() != Some(ErrorCode::PermissionDenied) {
        return 3;
    }
    // Și nu poate fi dat mai departe (fără GRANT).
    if djenner_rt::send(1, ECHO, MessageFlags::NONE, b"x", &[1]).err()
        != Some(ErrorCode::InvalidArgument)
    {
        return 4;
    }
    0
}
