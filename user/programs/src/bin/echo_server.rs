//! Server de test: răspunde la ECHO cu același payload. Handle 1 = ascultare.
#![no_std]
#![no_main]

use core::fmt::Write;
use djenner_rt::abi::ipc::label;

djenner_rt::entry!(main);

const ECHO: u32 = label::SERVICE_BASE + 0x100;

fn main() -> i64 {
    djenner_rt::service::serve(1, |m, payload, reply| match m.label {
        ECHO => {
            let text = core::str::from_utf8(payload).map_err(|_| "nu e UTF-8")?;
            let _ = reply.write_str(text);
            Ok(())
        }
        _ => Err("etichetă necunoscută"),
    })
}
