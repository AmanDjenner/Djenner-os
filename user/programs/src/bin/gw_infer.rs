//! Program intern al testelor gateway-ului AI (GW-*, ADR-0016 §2). Pornit ca agent cu
//! mandatul „rețea locală” (singurul domeniu care dă acces la serviciul `ai`):
//!
//! 0. fluxurile altor procese (numerele 1..=64) nu pot fi citite;
//! 1. `INFER` (fără stare): o întrebare cu răspuns cunoscut, prin gateway;
//! 2. `INFER_START` + `INFER_POLL`: aceeași întrebare în flux, textul citit pe bucăți;
//! 3. un flux inexistent nu poate fi citit.
//!
//! Codul de ieșire: 0 = totul corect; 1 = `INFER` eșuat; 2 = refuzat; 3 = răspuns greșit;
//! 4 = fluxul nu a pornit; 5 = fluxul a eșuat; 6 = textul fluxului e greșit;
//! 7 = un flux străin sau încheiat a fost citit; 100 = conectare refuzată; 101 = eroare de apel.
#![no_std]
#![no_main]

use djenner_rt::abi::compute::{
    AIResponse, INFER, INFER_POLL, INFER_START, Mode, Outcome, Params, Role, encode_request, stream,
};
use djenner_rt::abi::ipc::{HEADER_SIZE, MESSAGE_MAX, MessageFlags};

djenner_rt::entry!(main);

const QUESTION: &str = "Care este capitala Franței?";

/// Apel: `Ok(lungime)`, `Err(true)` = refuz al serviciului, `Err(false)` = eroare de apel.
fn call(h: u32, lbl: u32, p: &[u8], out: &mut [u8; MESSAGE_MAX]) -> Result<usize, bool> {
    let m = djenner_rt::call(h, lbl, p, out).map_err(|_| false)?;
    if m.flags.contains(MessageFlags::ERROR) {
        return Err(true);
    }
    Ok(m.payload_len as usize)
}

/// Conține „paris” (fără diacritice, fără majuscule).
fn has_paris(t: &[u8]) -> bool {
    t.windows(5).any(|w| w.eq_ignore_ascii_case(b"paris"))
}

fn main() -> i64 {
    let Ok(info) = djenner_rt::mandate_query() else {
        return 101;
    };
    let caps = djenner_rt::agent_caps(&info);
    let Ok(h) = djenner_rt::service_connect(caps.directory, "ai") else {
        djenner_rt::log("gw_infer: conectarea la serviciul ai a fost refuzată");
        return 100;
    };
    let p = Params {
        mode: Mode::Text,
        prefer: None,
        required: false,
        max_tokens: 16,
        temperature_milli: 0,
        deadline_ms: 0,
    };
    let msgs = [
        (
            Role::System,
            "Răspunzi în limba română, cu un singur cuvânt, fără punctuație.",
        ),
        (Role::User, QUESTION),
    ];
    let mut req = [0u8; 512];
    let Ok(n) = encode_request(&p, &msgs, &mut req) else {
        return 101;
    };
    let mut buf = [0u8; MESSAGE_MAX];

    // 0. Fluxurile altora: niciunul nu poate fi citit.
    if foreign_readable(h, 0, &mut buf) {
        return 7;
    }

    // 1. INFER.
    let len = match call(h, INFER, &req[..n], &mut buf) {
        Ok(l) => l,
        Err(true) => return 2,
        Err(false) => return 101,
    };
    let Ok(r) = AIResponse::decode(&buf[HEADER_SIZE..HEADER_SIZE + len]) else {
        return 101;
    };
    djenner_rt::logf!(
        "gw_infer: INFER → {:?} pe {} „{}”, {} ms: {}",
        r.outcome,
        r.backend.name(),
        r.node,
        r.elapsed_ms,
        r.text
    );
    match r.outcome {
        Outcome::Ok if has_paris(r.text.as_bytes()) => {}
        Outcome::Ok => return 3,
        Outcome::Refused => return 2,
        Outcome::Failed => return 1,
    }

    // 2. Fluxul.
    let id = match call(h, INFER_START, &req[..n], &mut buf) {
        Ok(l) if l >= 4 => u32::from_le_bytes([
            buf[HEADER_SIZE],
            buf[HEADER_SIZE + 1],
            buf[HEADER_SIZE + 2],
            buf[HEADER_SIZE + 3],
        ]),
        _ => return 4,
    };
    djenner_rt::logf!("gw_infer: flux {id} pornit");
    let mut text = [0u8; 2048];
    let mut got = 0usize;
    let mut pieces = 0u32;
    let start = djenner_rt::clock_ns();
    loop {
        if djenner_rt::clock_ns() - start > 150_000_000_000 {
            return 5;
        }
        let Ok(l) = call(h, INFER_POLL, &id.to_le_bytes(), &mut buf) else {
            return 5;
        };
        let body = &buf[HEADER_SIZE..HEADER_SIZE + l];
        let Some((&state, piece)) = body.split_first() else {
            return 5;
        };
        if state == stream::FAILED {
            djenner_rt::logf!(
                "gw_infer: fluxul {id} a eșuat: {}",
                core::str::from_utf8(piece).unwrap_or("?")
            );
            return 5;
        }
        if !piece.is_empty() {
            pieces += 1;
            let k = piece.len().min(text.len() - got);
            text[got..got + k].copy_from_slice(&piece[..k]);
            got += k;
        }
        if state == stream::DONE {
            break;
        }
        djenner_rt::sleep_ns(100_000_000);
    }
    djenner_rt::logf!(
        "gw_infer: flux {id} încheiat: {got} octeți în {pieces} bucăți: {}",
        core::str::from_utf8(&text[..got]).unwrap_or("?")
    );
    if !has_paris(&text[..got]) {
        return 6;
    }
    // 3. Nici fluxul propriu (citit până la capăt), nici al altora nu mai pot fi citite.
    if foreign_readable(h, 0, &mut buf) {
        return 7;
    }
    0
}

/// Un flux cu numărul 1..=64 (în afară de `mine`) poate fi citit.
fn foreign_readable(h: u32, mine: u32, buf: &mut [u8; MESSAGE_MAX]) -> bool {
    (1..=64u32)
        .filter(|&i| i != mine)
        .any(|i| call(h, INFER_POLL, &i.to_le_bytes(), buf).is_ok())
}
