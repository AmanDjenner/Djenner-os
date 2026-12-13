//! Program intern al testului GW-04 (ADR-0016 §2): un agent cu mandatul „rețea locală”
//! încearcă să ocolească gateway-ul AI și să vorbească direct cu serverul de model.
//!
//! 1. control: conexiunea la ecoul laboratorului (10.0.2.101:7) e permisă;
//! 2. `llm:8080` (rezolvat prin DNS) — trebuie refuzată;
//! 3. `10.0.2.100:8080` (redirecționarea laboratorului către model) — trebuie refuzată.
//!
//! Codul de ieșire: 0 = corect (control permis, ambele ocoliri refuzate); 1 = conexiunea
//! directă la `llm` a reușit; 2 = cea la 10.0.2.100 a reușit; 3 = controlul a eșuat;
//! 4 = DNS eșuat; 100 = conectare la `retea` refuzată.
#![no_std]
#![no_main]

use djenner_rt::abi::ipc::{HEADER_SIZE, MESSAGE_MAX, MessageFlags};
use djenner_rt::abi::net;

djenner_rt::entry!(main);

/// `TCP_CONNECT`: `Some(id)` dacă s-a conectat.
fn connect(h: u32, ip: [u8; 4], port: u16) -> Option<u32> {
    let mut p = [0u8; 10];
    p[..4].copy_from_slice(&ip);
    p[4..6].copy_from_slice(&port.to_le_bytes());
    p[6..].copy_from_slice(&3000u32.to_le_bytes());
    let mut buf = [0u8; MESSAGE_MAX];
    let m = djenner_rt::call(h, net::TCP_CONNECT, &p, &mut buf).ok()?;
    let body = &buf[HEADER_SIZE..HEADER_SIZE + m.payload_len as usize];
    if m.flags.contains(MessageFlags::ERROR) {
        djenner_rt::logf!(
            "gw_bypass: {}.{}.{}.{}:{port} refuzat — {}",
            ip[0],
            ip[1],
            ip[2],
            ip[3],
            core::str::from_utf8(body).unwrap_or("?")
        );
        return None;
    }
    let id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    let mut buf2 = [0u8; MESSAGE_MAX];
    let _ = djenner_rt::call(h, net::TCP_CLOSE, &id.to_le_bytes(), &mut buf2);
    Some(id)
}

fn main() -> i64 {
    let Ok(info) = djenner_rt::mandate_query() else {
        return 100;
    };
    let caps = djenner_rt::agent_caps(&info);
    let Ok(h) = djenner_rt::service_connect(caps.directory, "retea") else {
        return 100;
    };
    if connect(h, [10, 0, 2, 101], 7).is_none() {
        return 3;
    }
    let mut buf = [0u8; MESSAGE_MAX];
    let Ok(m) = djenner_rt::call(h, net::DNS, b"llm", &mut buf) else {
        return 4;
    };
    if m.flags.contains(MessageFlags::ERROR) || m.payload_len < 4 {
        return 4;
    }
    let mut ip = [0u8; 4];
    ip.copy_from_slice(&buf[HEADER_SIZE..HEADER_SIZE + 4]);
    if connect(h, ip, 8080).is_some() {
        return 1;
    }
    if connect(h, [10, 0, 2, 100], 8080).is_some() {
        return 2;
    }
    0
}
