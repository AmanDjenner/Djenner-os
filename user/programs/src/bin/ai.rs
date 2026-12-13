//! Serviciul `ai` (ADR-0011): singura componentă care vorbește cu modelul de limbaj.
//!
//! Handle 1 = canalul de ascultare, handle 2 = directorul de servicii (pentru `retea`).
//! Modelul: un server compatibil OpenAI (llama.cpp) din laborator, `llm:8080` implicit.
//! Conversațiile sunt separate pe (PID pus de kernel, număr). Protocolul: `djenner_abi::ai`.
//!
//! Abstracția de calcul (ADR-0015): `INFER` (cerere fără stare `AIRequest` → `AIResponse`,
//! independentă de motor) și `BACKENDS` (backend-urile CPU/GPU/NPU cu starea lor reală).
//!
//! Gateway-ul AI (ADR-0016 §2, modulul `gateway` de mai jos): un singur server de model
//! servește mai mulți agenți simultan — fiecare cerere e o mașină de stări asincronă (tichet
//! de la `resurse` → DNS → conexiune → trimitere → primire), cu termen, o singură reîncercare
//! pe alt nod (doar dacă nu s-a primit nimic), flux SSE (`INFER_START`/`INFER_POLL`) și
//! evidența consumului pe proces (`USAGE`, raportată registrului). Agenții nu pot ocoli
//! gateway-ul: `retea` refuză conexiunile lor directe la punctele de inferență.
//! Furnizori: `openai-compat-http` (orice server compatibil OpenAI; azi llama.cpp pe CPU,
//! la distanță) și `cpu-nativ` (nuclee int8 verificate la pornire, fără model). GPU și NPU
//! nu au furnizor: raportate „neimplementat”, cererile „GPU obligatoriu” sunt refuzate.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use djenner_compute::cpu::{self, NativeCpu};
use djenner_compute::provider::{InferenceProvider, ProviderInfo};
use djenner_rt::Handle;
use djenner_rt::abi::ai;
use djenner_rt::abi::compute::{self as cmp, BackendInfo, BackendKind, BackendStatus, Location};
use djenner_rt::abi::ipc::{MESSAGE_MAX, MessageFlags, PAYLOAD_MAX, label};
use djenner_rt::abi::net;
use serde_json::Value;

djenner_rt::entry!(main);
djenner_rt::global_heap!();

const LISTEN: Handle = 1;
const DIRECTORY: Handle = 2;
/// Contextul trimis modelului: ultimele mesaje, cel mult atâtea caractere.
const CONTEXT_CHARS: usize = 6000;
const MAX_CONVS_PER_OWNER: usize = 4;
const MAX_CONVS: usize = 64;
const MAX_RESPONSE: usize = 64 * 1024;
const REQUEST_TIMEOUT_NS: u64 = 120_000_000_000;

// Modulul stă în `ai/` ca să nu fie descoperit ca program separat (cargo și imaginea de boot).
#[path = "ai/gateway.rs"]
mod gateway;

struct Conv {
    system: String,
    messages: Vec<(&'static str, String)>,
}

struct Ai {
    net: Option<Handle>,
    host: String,
    port: u16,
    convs: BTreeMap<(u32, u32), Conv>,
    next_conv: u32,
    requests: u64,
    ok: u64,
    errors: u64,
    last_ms: u64,
    model: String,
    /// Backend-ul CPU nativ (nucleele verificate la pornire).
    native: NativeCpu,
    /// Performanța nucleelor în inelul 3 (milioane de operații int8 pe secundă).
    native_mops: u64,
    /// Ultima stare cunoscută a serverului de model.
    http_ok: bool,
    /// AI dezactivat de administrator (`cmp::DISABLE`): cererile sunt refuzate explicit.
    disabled: bool,
    refused_disabled: u64,
    /// Gateway-ul: cererile în curs, fluxurile, evidența.
    gw: gateway::State,
}

fn answer(to: Handle, lbl: u32, ok: bool, data: &[u8]) {
    let flags = if ok {
        MessageFlags::REPLY
    } else {
        MessageFlags::REPLY.with(MessageFlags::ERROR)
    };
    let mut n = data.len().min(PAYLOAD_MAX);
    while n > 0 && n < data.len() && (data[n] & 0xC0) == 0x80 {
        n -= 1; // nu tăiem un caracter UTF-8 la jumătate
    }
    let _ = djenner_rt::send(to, lbl, flags, &data[..n], &[]);
    let _ = djenner_rt::handle_close(to);
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

impl Ai {
    /// Apel către serviciul `retea`; `Err` cu explicația în română.
    fn net_call(&mut self, lbl: u32, payload: &[u8]) -> Result<Vec<u8>, String> {
        let h = match self.net {
            Some(h) => h,
            None => {
                let h = djenner_rt::service_connect(DIRECTORY, "retea")
                    .map_err(|_| "serviciul de rețea nu este disponibil".to_string())?;
                self.net = Some(h);
                h
            }
        };
        let mut reply = [0u8; MESSAGE_MAX];
        let m = djenner_rt::call(h, lbl, payload, &mut reply)
            .map_err(|e| format!("rețeaua nu răspunde ({})", e.description_ro()))?;
        let body = &reply[djenner_rt::abi::ipc::HEADER_SIZE..][..m.payload_len as usize];
        if m.flags.contains(MessageFlags::ERROR) {
            return Err(String::from_utf8_lossy(body).into_owned());
        }
        Ok(body.to_vec())
    }

    fn resolve(&mut self) -> Result<[u8; 4], String> {
        if let Some(ip) = net::parse_ipv4(&self.host) {
            return Ok(ip);
        }
        let host = self.host.clone();
        let b = self
            .net_call(net::DNS, host.as_bytes())
            .map_err(|e| format!("adresa modelului „{host}” nu a putut fi rezolvată: {e}"))?;
        b.get(..4)
            .and_then(|x| x.try_into().ok())
            .ok_or_else(|| "răspuns DNS invalid".to_string())
    }

    /// O cerere HTTP/1.1 completă (cu `Connection: close`); întoarce corpul răspunsului.
    fn http(&mut self, method: &str, path: &str, body: &[u8]) -> Result<Vec<u8>, String> {
        let ip = self.resolve()?;
        let mut req = Vec::from(ip);
        req.extend_from_slice(&self.port.to_le_bytes());
        req.extend_from_slice(&5000u32.to_le_bytes());
        let id = self.net_call(net::TCP_CONNECT, &req).map_err(|e| {
            format!(
                "modelul nu poate fi contactat la {}:{} — {e}",
                self.host, self.port
            )
        })?;
        let id = u32_at(&id, 0);
        let r = self.exchange(id, method, path, body);
        let _ = self.net_call(net::TCP_CLOSE, &id.to_le_bytes());
        r
    }

    fn exchange(
        &mut self,
        id: u32,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, String> {
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            self.host,
            self.port,
            body.len()
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(body);
        let deadline = djenner_rt::clock_ns() + REQUEST_TIMEOUT_NS;
        let mut sent = 0;
        while sent < out.len() {
            if djenner_rt::clock_ns() > deadline {
                return Err("trimiterea cererii către model a expirat".to_string());
            }
            let end = (sent + PAYLOAD_MAX - 8).min(out.len());
            let mut p = Vec::from(id.to_le_bytes());
            p.extend_from_slice(&out[sent..end]);
            let n = u32_at(&self.net_call(net::TCP_SEND, &p)?, 0) as usize;
            if n == 0 {
                djenner_rt::sleep_ns(10_000_000);
            }
            sent += n;
        }
        let mut resp = Vec::new();
        loop {
            let left = deadline.saturating_sub(djenner_rt::clock_ns()) / 1_000_000;
            if left == 0 {
                return Err("modelul nu a răspuns în 120 s".to_string());
            }
            let mut p = Vec::from(id.to_le_bytes());
            p.extend_from_slice(&((PAYLOAD_MAX - 8) as u16).to_le_bytes());
            p.extend_from_slice(&(left.min(30_000) as u32).to_le_bytes());
            let r = self.net_call(net::TCP_RECV, &p)?;
            match r.first() {
                Some(&net::TCP_DATA) => resp.extend_from_slice(&r[1..]),
                Some(&net::TCP_CLOSED) => break,
                _ => return Err("răspuns invalid de la rețea".to_string()),
            }
            if resp.len() > MAX_RESPONSE {
                return Err("răspunsul modelului depășește 64 KiB".to_string());
            }
        }
        parse_http(&resp)
    }

    fn status_text(&mut self) -> String {
        if self.disabled {
            // Fără nicio cerere către model.
            return format!(
                "ai: DEZACTIVAT de administrator — nicio cerere nu ajunge la model (refuzate \
                 explicit: {}); detecția și răspunsul deterministe (aparare) funcționează fără AI \
                 · server configurat {}:{} (necontactat)",
                self.refused_disabled, self.host, self.port
            );
        }
        let probe = self.http("GET", "/v1/models", &[]);
        self.http_ok = probe.is_ok();
        let model = match probe {
            Ok(b) => match serde_json::from_slice::<Value>(&b) {
                Ok(v) => {
                    let id = v["data"][0]["id"].as_str().unwrap_or("?");
                    let name = id.rsplit('/').next().unwrap_or(id).to_string();
                    self.model = name.clone();
                    format!("model disponibil: {name}")
                }
                Err(_) => "modelul a răspuns cu JSON invalid".to_string(),
            },
            Err(e) => format!("model indisponibil — {e}"),
        };
        format!(
            "ai: {model} · server {}:{} · cereri {} (reușite {}, erori {}) · ultima durată {} ms · \
             conversații {}",
            self.host,
            self.port,
            self.requests,
            self.ok,
            self.errors,
            self.last_ms,
            self.convs.len()
        )
    }

    fn conv_for(&mut self, owner: u32, conv: u32) -> Result<u32, &'static str> {
        if conv != 0 {
            return if self.convs.contains_key(&(owner, conv)) {
                Ok(conv)
            } else {
                Err("conversația nu există sau aparține altui proces")
            };
        }
        let mine = self.convs.keys().filter(|(o, _)| *o == owner).count();
        if mine >= MAX_CONVS_PER_OWNER || self.convs.len() >= MAX_CONVS {
            return Err("prea multe conversații deschise");
        }
        let id = self.next_conv;
        self.next_conv += 1;
        self.convs.insert(
            (owner, id),
            Conv {
                system: String::new(),
                messages: Vec::new(),
            },
        );
        Ok(id)
    }

    /// Furnizorii, în ordinea fixă: 0 = `openai-compat-http`, 1 = `cpu-nativ`, apoi GPU și
    /// NPU (fără furnizor: neimplementat).
    fn providers(&self) -> Vec<ProviderInfo> {
        let none = |kind: BackendKind| ProviderInfo {
            kind,
            status: BackendStatus::NotImplemented,
            verified: false,
            location: Location::Local,
            provider: "-".into(),
            node: "-".into(),
            detail: format!(
                "nicio implementare {} în DJENNER OS; cererile care îl cer obligatoriu sunt refuzate",
                kind.name()
            ),
        };
        let mut native = self.native.info();
        native.detail = format!("{}; {} Mop/s în inelul 3", native.detail, self.native_mops);
        alloc::vec![
            ProviderInfo {
                kind: BackendKind::Cpu,
                status: if self.http_ok {
                    BackendStatus::Available
                } else {
                    BackendStatus::Unavailable
                },
                verified: true,
                location: Location::Remote,
                provider: "openai-compat-http".into(),
                node: self.host.clone(),
                detail: format!(
                    "server compatibil OpenAI la {}:{} (motorul din laborator: llama.cpp, CPU){}",
                    self.host,
                    self.port,
                    if self.model.is_empty() {
                        String::new()
                    } else {
                        format!("; model {}", self.model)
                    }
                ),
            },
            native,
            none(BackendKind::Gpu),
            none(BackendKind::Npu),
        ]
    }

    fn backends(&mut self) -> Vec<u8> {
        // Starea reală a serverului: o interogare scurtă.
        let _ = self.status_text();
        let infos = self.providers();
        let mut out = alloc::vec![0u8; PAYLOAD_MAX];
        out[0] = infos.len() as u8;
        let mut at = 1;
        for i in &infos {
            let b = BackendInfo {
                kind: i.kind,
                status: i.status,
                verified: i.verified,
                location: i.location,
                provider: &i.provider,
                node: &i.node,
                detail: &i.detail,
            };
            if b.encode(&mut out, &mut at).is_err() {
                break;
            }
        }
        out.truncate(at);
        out
    }

    /// `CONFIG` de la kernel (expeditor 0): adresa modelului.
    fn configure(&mut self, p: &[u8]) {
        if p.len() < 3 {
            return;
        }
        let port = u16::from_le_bytes([p[0], p[1]]);
        let Ok(host) = core::str::from_utf8(&p[2..]) else {
            return;
        };
        let host = host.trim();
        let valid = !host.is_empty()
            && host.len() <= 64
            && host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-');
        if port == 0 || !valid {
            djenner_rt::log("ai: configurație refuzată (adresă invalidă)");
            return;
        }
        self.host = host.to_string();
        self.port = port;
        djenner_rt::logf!("ai: adresa modelului este acum {host}:{port}");
    }
}

/// Corpul unui răspuns HTTP 200 (acceptă `Content-Length` și `chunked`).
fn parse_http(resp: &[u8]) -> Result<Vec<u8>, String> {
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("răspuns HTTP incomplet (lipsesc antetele)")?;
    let head = core::str::from_utf8(&resp[..split]).map_err(|_| "antete HTTP invalide")?;
    let body = &resp[split + 4..];
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let code = status.split(' ').nth(1).unwrap_or("");
    let mut length: Option<usize> = None;
    let mut chunked = false;
    for l in lines {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        if k == "content-length" {
            length = v.parse().ok();
        } else if k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked") {
            chunked = true;
        }
    }
    let body = if chunked {
        dechunk(body)?
    } else if let Some(n) = length {
        if body.len() < n {
            return Err(format!(
                "răspuns incomplet de la model ({} din {n} octeți)",
                body.len()
            ));
        }
        body[..n].to_vec()
    } else {
        body.to_vec()
    };
    if code != "200" {
        let msg = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v["error"]["message"].as_str().map(ToString::to_string))
            .unwrap_or_default();
        return Err(format!("serverul modelului a răspuns {status} {msg}"));
    }
    Ok(body)
}

fn dechunk(mut b: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let eol = b
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("răspuns „chunked” incomplet")?;
        let size_txt = core::str::from_utf8(&b[..eol]).map_err(|_| "răspuns „chunked” invalid")?;
        let size = usize::from_str_radix(size_txt.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "răspuns „chunked” invalid")?;
        b = &b[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if b.len() < size + 2 {
            return Err("răspuns „chunked” incomplet".to_string());
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

impl Ai {
    fn handle(&mut self, lbl: u32, sender: u32, p: &[u8], reply: Handle) {
        if self.disabled && matches!(lbl, ai::CHAT | cmp::INFER | cmp::INFER_START) {
            self.refused_disabled += 1;
            return answer(
                reply,
                lbl,
                false,
                "AI dezactivat de administrator: cererea nu a fost trimisă modelului (niciun \
                 răspuns simulat)"
                    .as_bytes(),
            );
        }
        match lbl {
            label::PING => answer(reply, lbl, true, b"pong"),
            label::STATUS | ai::STATUS => {
                // Interogarea sincronă a serverului (scurtă): în acest timp gateway-ul nu
                // avansează alte cereri (limitare documentată, ADR-0016).
                let t = self.status_text();
                answer(reply, lbl, true, t.as_bytes());
            }
            ai::SYSTEM => {
                if p.len() < 4 {
                    return answer(reply, lbl, false, "cerere invalidă".as_bytes());
                }
                let Ok(text) = core::str::from_utf8(&p[4..]) else {
                    return answer(reply, lbl, false, "textul nu este UTF-8 valid".as_bytes());
                };
                match self.conv_for(sender, u32_at(p, 0)) {
                    Ok(conv) => {
                        if let Some(c) = self.convs.get_mut(&(sender, conv)) {
                            c.system = text.to_string();
                        }
                        answer(reply, lbl, true, &conv.to_le_bytes());
                    }
                    Err(why) => answer(reply, lbl, false, why.as_bytes()),
                }
            }
            ai::CHAT => self.start_chat(sender, p, reply),
            ai::CLOSE => {
                if p.len() < 4 {
                    return answer(reply, lbl, false, "cerere invalidă".as_bytes());
                }
                match self.convs.remove(&(sender, u32_at(p, 0))) {
                    Some(_) => answer(reply, lbl, true, &[]),
                    None => answer(
                        reply,
                        lbl,
                        false,
                        "conversația nu există sau aparține altui proces".as_bytes(),
                    ),
                }
            }
            cmp::BACKENDS => {
                let b = self.backends();
                answer(reply, lbl, true, &b);
            }
            cmp::INFER => self.start_infer(sender, p, reply),
            cmp::INFER_START => self.start_stream(sender, p, reply),
            cmp::INFER_POLL => self.poll_stream(sender, p, reply),
            cmp::USAGE => {
                let t = self.usage_text();
                answer(reply, lbl, true, t.as_bytes());
            }
            cmp::SET_TIMEOUT | cmp::DISABLE => answer(
                reply,
                lbl,
                false,
                "doar kernelul (consola) schimbă termenul cererilor sau starea AI".as_bytes(),
            ),
            _ => answer(reply, lbl, false, "cerere necunoscută".as_bytes()),
        }
    }
}

fn main() -> i64 {
    if djenner_rt::heap::init(4 << 20).is_err() {
        djenner_rt::log("ai: memorie insuficientă");
        return 1;
    }
    djenner_rt::logf!(
        "serviciul ai a pornit (proces în inelul 3); modelul: llm:8080; gateway: {} cereri simultane, {} pe proces",
        gateway::MAX_JOBS,
        gateway::MAX_PER_OWNER
    );
    let mut s = Ai {
        net: None,
        host: "llm".to_string(),
        port: 8080,
        convs: BTreeMap::new(),
        next_conv: 1,
        requests: 0,
        ok: 0,
        errors: 0,
        last_ms: 0,
        model: String::new(),
        native: NativeCpu {
            self_test: cpu::self_test(),
        },
        native_mops: 0,
        http_ok: true,
        disabled: false,
        refused_disabled: 0,
        gw: gateway::State::default(),
    };
    // Backend-ul CPU nativ: autotestul nucleelor și performanța lor, măsurate aici, în
    // inelul 3 al DJENNER (fără SSE).
    let t0 = djenner_rt::clock_ns();
    let mut sum = 0u64;
    for _ in 0..20 {
        sum = sum.wrapping_add(cpu::self_test());
    }
    let ns = (djenner_rt::clock_ns() - t0).max(1);
    s.native_mops = 20 * cpu::SELF_TEST_OPS * 1000 / ns;
    let ok = s.native.self_test == cpu::SELF_TEST && sum == cpu::SELF_TEST.wrapping_mul(20);
    djenner_rt::logf!(
        "ai: backend CPU nativ — nuclee int8 {} (autotest {:016x}), {} Mop/s; niciun model nativ",
        if ok { "verificate" } else { "GREȘITE" },
        s.native.self_test,
        s.native_mops
    );
    let mut buf = [0u8; MESSAGE_MAX];
    loop {
        s.pump();
        // Cu cereri în curs: așteptare scurtă, apoi gateway-ul avansează din nou.
        let r = if s.busy() {
            djenner_rt::recv_timeout(LISTEN, &mut buf, 5_000_000)
        } else {
            djenner_rt::recv(LISTEN, &mut buf).map(Some)
        };
        let m = match r {
            Ok(Some(m)) => m,
            Ok(None) => continue,
            Err(_) => {
                djenner_rt::log("ai: canalul de ascultare s-a închis; serviciul se oprește");
                return 2;
            }
        };
        let n = m.header.cap_count as usize;
        if m.header.sender == 0 && m.header.label == ai::CONFIG {
            let p = m.payload(&buf).to_vec();
            s.configure(&p);
            s.configured_changed();
            continue;
        }
        let call = m.header.flags.contains(MessageFlags::CALL) && n > 0;
        if m.header.sender == 0 && m.header.label == cmp::DISABLE {
            let off = m.payload(&buf).first().copied().unwrap_or(0) != 0;
            s.disabled = off;
            djenner_rt::log(if off {
                "ai: AI dezactivat de administrator — cererile sunt refuzate explicit, modelul nu \
                 mai e contactat"
            } else {
                "ai: AI reactivat de administrator"
            });
            if call {
                answer(m.caps[n - 1], cmp::DISABLE, true, &[]);
            }
            continue;
        }
        if m.header.sender == 0 && m.header.label == cmp::SET_TIMEOUT {
            let p = m.payload(&buf).to_vec();
            s.set_timeout(&p);
            djenner_rt::logf!(
                "ai: termenul implicit al cererilor este acum {} ms",
                if p.len() >= 4 { u32_at(&p, 0) } else { 0 }
            );
            if call {
                answer(m.caps[n - 1], cmp::SET_TIMEOUT, true, &[]);
            }
            continue;
        }
        for &c in &m.caps[..n.saturating_sub(usize::from(call))] {
            let _ = djenner_rt::handle_close(c);
        }
        if !call {
            continue;
        }
        let p = m.payload(&buf).to_vec();
        s.handle(m.header.label, m.header.sender, &p, m.caps[n - 1]);
    }
}
