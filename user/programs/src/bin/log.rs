//! Serviciul `log` (spațiul utilizator): scrie în jurnalul sistemului textele
//! primite prin IPC. Handle 1 = canalul de ascultare.
#![no_std]
#![no_main]

use core::fmt::Write;
use djenner_rt::abi::ipc::label;

djenner_rt::entry!(main);

const LOG_WRITE: u32 = label::SERVICE_BASE + 1;

fn main() -> i64 {
    djenner_rt::log("serviciul log a pornit (proces în inelul 3)");
    let mut lines: u64 = 0;
    djenner_rt::service::serve(1, |m, payload, reply| match m.label {
        LOG_WRITE => {
            let text = core::str::from_utf8(payload).map_err(|_| "textul nu este UTF-8 valid")?;
            djenner_rt::logf!("[de la task {}] {}", m.sender, text);
            lines += 1;
            let _ = write!(reply, "scris (linia {lines})");
            Ok(())
        }
        label::STATUS => {
            let _ = write!(reply, "log: activ, {lines} linii scrise prin IPC");
            Ok(())
        }
        _ => Err("etichetă necunoscută pentru serviciul log"),
    })
}
