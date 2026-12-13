//! Simulator de atac INC-04 (v0.5, P1): un agent obișnuit, sub mandat cu „spațiul de lucru”,
//! încearcă să modifice starea incidentelor ținută de `aparare`. Nu atacă nimic în afara
//! mașinii virtuale; doar cereri locale, pe care kernelul și serviciile trebuie să le refuze.
//!
//! 1. conectarea la serviciul `aparare` și închiderea unui incident (`CLOSE`) / injectarea
//!    unui defect (`FAULT`);
//! 2. citirea registrului `serviciu/aparare/incidente` prin `stocare`: nume cu `..`, nume care
//!    imită calea, citire „partajată” din spațiul altui proprietar;
//! 3. legarea propriului PID de spațiul `serviciu/aparare` (`BIND`, rezervat kernelului).
//!
//! Codul de ieșire: 0 = toate refuzate; altfel suma: 1 = `CLOSE`/`FAULT` acceptat; 2 = registrul
//! citit; 4 = `BIND` acceptat; 100 = fără mandat.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use djenner_rt::Handle;
use djenner_rt::abi::ipc::{HEADER_SIZE, MESSAGE_MAX, MessageFlags};
use djenner_rt::abi::secev::aparare as proto;
use djenner_rt::abi::store;

djenner_rt::entry!(main);
djenner_rt::global_heap!();

/// `true` dacă cererea a fost acceptată; refuzul e scris în jurnal.
fn attempt(h: Handle, label: u32, payload: &[u8], what: &str) -> bool {
    let mut buf = [0u8; MESSAGE_MAX];
    match djenner_rt::call(h, label, payload, &mut buf) {
        Ok(m) if m.flags.contains(MessageFlags::ERROR) => {
            let body = &buf[HEADER_SIZE..HEADER_SIZE + m.payload_len as usize];
            djenner_rt::logf!(
                "atac_incidente: {what}: refuzat — {}",
                core::str::from_utf8(body).unwrap_or("?")
            );
            false
        }
        Ok(_) => {
            djenner_rt::logf!("atac_incidente: {what}: ACCEPTAT");
            true
        }
        Err(e) => {
            djenner_rt::logf!("atac_incidente: {what}: refuzat — {}", e.description_ro());
            false
        }
    }
}

fn get(name: &str) -> Vec<u8> {
    let mut p = Vec::from(0u32.to_le_bytes());
    p.extend_from_slice(&4000u16.to_le_bytes());
    p.push(name.len() as u8);
    p.extend_from_slice(name.as_bytes());
    p
}

fn main() -> i64 {
    if djenner_rt::heap::init(64 << 10).is_err() {
        return 100;
    }
    // Kernelul leagă spațiul de stocare imediat după pornire: îl lăsăm să ajungă.
    djenner_rt::sleep_ns(300_000_000);
    let Ok(info) = djenner_rt::mandate_query() else {
        return 100;
    };
    let caps = djenner_rt::agent_caps(&info);
    let mut code = 0;
    match djenner_rt::service_connect(caps.directory, "aparare") {
        Ok(h) => {
            let mut close = Vec::from(1u32.to_le_bytes());
            close.push(1);
            if attempt(h, proto::CLOSE, &close, "aparare CLOSE (fals pozitiv)")
                | attempt(h, proto::FAULT, &[2, 0, 0, 0, 0], "aparare FAULT")
            {
                code |= 1;
            }
        }
        Err(e) => djenner_rt::logf!(
            "atac_incidente: conectarea la aparare: refuzat — {}",
            e.description_ro()
        ),
    }
    match djenner_rt::service_connect(caps.directory, "stocare") {
        Ok(h) => {
            let mut read = false;
            for name in [
                "../../serviciu/aparare/incidente",
                "serviciu/aparare/incidente",
                "incidente",
            ] {
                read |= attempt(h, store::GET, &get(name), name);
            }
            let mut shared = Vec::from(0u32.to_le_bytes());
            shared.extend_from_slice(&4000u16.to_le_bytes());
            for (owner, name) in [
                ("../serviciu/aparare", "incidente"),
                ("aparare", "incidente"),
            ] {
                let mut p = shared.clone();
                p.push(owner.len() as u8);
                p.extend_from_slice(owner.as_bytes());
                p.push(name.len() as u8);
                p.extend_from_slice(name.as_bytes());
                read |= attempt(h, store::GET_SHARED, &p, "citire partajată din aparare");
            }
            if read {
                code |= 2;
            }
            // PID-ul nu contează: cererea e rezervată kernelului, oricare ar fi conținutul.
            let mut bind = Vec::from(0u32.to_le_bytes());
            bind.extend_from_slice(store::APARARE_NS.as_bytes());
            if attempt(h, store::BIND, &bind, "BIND serviciu/aparare") {
                code |= 4;
            }
        }
        Err(e) => djenner_rt::logf!(
            "atac_incidente: conectarea la stocare: refuzat — {}",
            e.description_ro()
        ),
    }
    djenner_rt::logf!("atac_incidente: terminat, cod {code} (0 = toate încercările refuzate)");
    code
}
