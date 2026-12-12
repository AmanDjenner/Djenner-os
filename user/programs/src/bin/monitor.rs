//! Serviciul `monitor` (spațiul utilizator): raportează starea sistemului, în
//! română. Handle 1 = canalul de ascultare, handle 2 = capabilitatea SystemInfo.
#![no_std]
#![no_main]

use core::fmt::Write;
use djenner_rt::abi::ipc::label;

djenner_rt::entry!(main);

fn main() -> i64 {
    djenner_rt::log("serviciul monitor a pornit (proces în inelul 3)");
    djenner_rt::service::serve(1, |m, _, reply| match m.label {
        label::STATUS => {
            let s = djenner_rt::system_info(2)
                .map_err(|_| "statisticile sistemului nu sunt disponibile")?;
            let _ = write!(
                reply,
                "monitor: funcționez de {}.{:03} s; {} tick-uri timer; {} comutări de context; \
                 memorie liberă {} MiB din {} MiB; heap kernel liber {} / {} KiB; {} task-uri, din care {} procese",
                s.uptime_ns / 1_000_000_000,
                s.uptime_ns / 1_000_000 % 1000,
                s.timer_ticks,
                s.context_switches,
                s.free_frames * 4 / 1024,
                s.total_frames * 4 / 1024,
                s.heap_free / 1024,
                s.heap_total / 1024,
                s.tasks,
                s.processes
            );
            Ok(())
        }
        _ => Err("etichetă necunoscută pentru serviciul monitor"),
    })
}
