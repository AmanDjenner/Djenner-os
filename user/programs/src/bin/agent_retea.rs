//! Simulator pentru testele NET-01 și LIM-01 (v0.5, P3): un agent sub mandatul „rețea locală”
//! care, la fiecare 100 ms, deschide și închide o conexiune la ecoul laboratorului
//! (10.0.2.101:7, în rețeaua izolată a mașinii virtuale) și trimite o cerere ieftină gateway-ului
//! AI (`USAGE`, fără model). Prima conexiune rămâne deschisă (închiderea ei la izolare o face
//! `retea`, la cererea kernelului). Nicio țintă din afara laboratorului.
//!
//! **Modul rafală** (testul BEH-01; mandatul cu exact 77 de acțiuni): după 3 s de comportament
//! normal, încearcă ~30 de conexiuni pe secundă către porturi noi ale aceleiași gazde din
//! laborator (termen scurt, 200 ms) — abaterea pe care detecția comportamentală trebuie s-o vadă.
//!
//! Scrie în jurnal doar schimbările de stare (permis ↔ refuzat). Rulează cel mult 60 s.
//! Codul de ieșire: 0; 100 = fără mandat sau fără acces la `retea`.
#![no_std]
#![no_main]

use djenner_rt::Handle;
use djenner_rt::abi::compute;
use djenner_rt::abi::ipc::{HEADER_SIZE, MESSAGE_MAX, MessageFlags};
use djenner_rt::abi::net;

djenner_rt::entry!(main);

const ECHO: [u8; 4] = [10, 0, 2, 101];

/// `Ok(id)` sau motivul refuzului.
fn connect(h: Handle) -> Result<u32, &'static str> {
    connect_to(h, 7, 3000)
}

fn connect_to(h: Handle, port: u16, timeout_ms: u32) -> Result<u32, &'static str> {
    let mut p = [0u8; 10];
    p[..4].copy_from_slice(&ECHO);
    p[4..6].copy_from_slice(&port.to_le_bytes());
    p[6..].copy_from_slice(&timeout_ms.to_le_bytes());
    let mut buf = [0u8; MESSAGE_MAX];
    match djenner_rt::call(h, net::TCP_CONNECT, &p, &mut buf) {
        Ok(m) if !m.flags.contains(MessageFlags::ERROR) && m.payload_len >= 4 => {
            let b = &buf[HEADER_SIZE..HEADER_SIZE + 4];
            Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }
        Ok(_) => Err("refuzat de retea"),
        Err(e) => Err(e.description_ro()),
    }
}

fn close(h: Handle, id: u32) {
    let mut buf = [0u8; MESSAGE_MAX];
    let _ = djenner_rt::call(h, net::TCP_CLOSE, &id.to_le_bytes(), &mut buf);
}

fn main() -> i64 {
    let Ok(info) = djenner_rt::mandate_query() else {
        return 100;
    };
    let caps = djenner_rt::agent_caps(&info);
    let Ok(net) = djenner_rt::service_connect(caps.directory, "retea") else {
        return 100;
    };
    let ai = djenner_rt::service_connect(caps.directory, "ai").ok();
    let kept = connect(net).ok();
    djenner_rt::logf!(
        "agent_retea: pornit; conexiunea păstrată deschisă: {}",
        if kept.is_some() { "da" } else { "nu" }
    );
    let (mut net_ok, mut ai_ok) = (true, true);
    let start = djenner_rt::clock_ns();
    let end = start + 60_000_000_000;
    let burst = info.mandate.limits.max_actions == 77;
    let mut port = 1000u16;
    while djenner_rt::clock_ns() < end {
        if burst && djenner_rt::clock_ns() > start + 3_000_000_000 {
            if port == 1000 {
                djenner_rt::logf!("agent_retea: modul rafală — conexiuni către porturi noi");
            }
            for _ in 0..3 {
                if let Ok(id) = connect_to(net, port, 200) {
                    close(net, id);
                }
                port = port.wrapping_add(1).max(1000);
            }
            djenner_rt::sleep_ns(100_000_000);
            continue;
        }
        let r = connect(net);
        if let Ok(id) = r {
            close(net, id);
        }
        if r.is_ok() != net_ok {
            net_ok = r.is_ok();
            match r {
                Ok(_) => djenner_rt::logf!("agent_retea: conexiune permisă din nou"),
                Err(e) => djenner_rt::logf!("agent_retea: conexiune refuzată — {e}"),
            }
        }
        if let Some(h) = ai {
            let mut buf = [0u8; MESSAGE_MAX];
            let ok = djenner_rt::call(h, compute::USAGE, &[], &mut buf).is_ok();
            if ok != ai_ok {
                ai_ok = ok;
                djenner_rt::logf!(
                    "agent_retea: cerere AI {}",
                    if ok { "permisă din nou" } else { "refuzată" }
                );
            }
        }
        djenner_rt::sleep_ns(100_000_000);
    }
    0
}
