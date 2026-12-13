//! Serviciul `ai` (ADR-0011): singura componentă care vorbește cu modelul de limbaj.
//!
//! Handle 1 = canalul de ascultare, handle 2 = directorul de servicii (pentru `retea`).
//! Modelul: un server compatibil OpenAI (llama.cpp) din laborator, `llm:8080` implicit.
//! Conversațiile sunt separate pe (PID pus de kernel, număr). Protocolul: `djenner_abi::ai`.
//!
//! Abstracția de calcul (ADR-0015): `INFER` (cerere fără stare `AIRequest` → `AIResponse`,
//! independentă de motor) și `BACKENDS` (backend-urile CPU/GPU/NPU cu starea lor reală).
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
use djenner_compute::provider::{InferenceProvider, ProviderInfo, RouteError, candidates};
use djenner_rt::Handle;
use djenner_rt::abi::ai;
use djenner_rt::abi::compute::{
    self as cmp, AIRequest, AIResponse, BackendInfo, BackendKind, BackendStatus, Location,
};
use djenner_rt::abi::ipc::{MESSAGE_MAX, MessageFlags, PAYLOAD_MAX, label};
use djenner_rt::abi::net;
use serde_json::{Value, json};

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

    fn chat(
        &mut self,
        owner: u32,
        conv: u32,
        max_tokens: u16,
        mode: u8,
        text: &str,
    ) -> Result<String, String> {
        let c = self
            .convs
            .get_mut(&(owner, conv))
            .ok_or("conversația nu există")?;
        c.messages.push(("user", text.to_string()));
        // Contextul: instrucțiunile de sistem + ultimele mesaje, în limita de caractere.
        let mut msgs: Vec<Value> = Vec::new();
        let mut used = 0;
        for (role, m) in c.messages.iter().rev() {
            used += m.chars().count();
            if used > CONTEXT_CHARS && !msgs.is_empty() {
                break;
            }
            msgs.push(json!({"role": role, "content": m}));
        }
        if !c.system.is_empty() {
            msgs.push(json!({"role": "system", "content": c.system}));
        }
        msgs.reverse();
        // Pașii de plan: determinist; conversația: puțină variație.
        let temperature = if mode == ai::MODE_STEP { 0 } else { 200 };
        let start = djenner_rt::clock_ns();
        let r = self.complete(msgs, max_tokens, mode == ai::MODE_STEP, temperature);
        self.last_ms = (djenner_rt::clock_ns() - start) / 1_000_000;
        let c = self
            .convs
            .get_mut(&(owner, conv))
            .ok_or("conversația a dispărut")?;
        match r {
            Ok(text) => {
                c.messages.push(("assistant", text.clone()));
                djenner_rt::logf!(
                    "ai: procesul {owner}, conversația {conv}: răspuns în {} ms ({} caractere)",
                    self.last_ms,
                    text.chars().count()
                );
                Ok(text)
            }
            Err(e) => {
                c.messages.pop(); // mesajul fără răspuns nu rămâne în context
                djenner_rt::logf!("ai: procesul {owner}, conversația {conv}: eroare — {e}");
                Err(e)
            }
        }
    }

    /// O completare prin serverul compatibil OpenAI (furnizorul `openai-compat-http`).
    fn complete(
        &mut self,
        msgs: Vec<Value>,
        max_tokens: u16,
        step: bool,
        temperature_milli: u16,
    ) -> Result<String, String> {
        let mut req = json!({
            "messages": msgs,
            "max_tokens": max_tokens.clamp(16, 1024),
            "temperature": f64::from(temperature_milli.min(2000)) / 1000.0,
            "stream": false,
        });
        let mode = if step { ai::MODE_STEP } else { ai::MODE_TEXT };
        if mode == ai::MODE_STEP {
            let mut schema = String::new();
            let _ = ai::step_schema(&mut schema);
            let schema: Value =
                serde_json::from_str(&schema).map_err(|_| "schema internă invalidă")?;
            req["response_format"] = json!({
                "type": "json_schema",
                "json_schema": {"name": "pas", "schema": schema},
            });
        }
        let body = serde_json::to_vec(&req).map_err(|_| "cererea nu a putut fi codificată")?;
        self.requests += 1;
        let r = self
            .http("POST", "/v1/chat/completions", &body)
            .and_then(|b| {
                let v: Value = serde_json::from_slice(&b)
                    .map_err(|_| "modelul a răspuns cu JSON invalid".to_string())?;
                if let Some(e) = v["error"]["message"].as_str() {
                    return Err(format!("serverul modelului a raportat o eroare: {e}"));
                }
                let content = v["choices"][0]["message"]["content"]
                    .as_str()
                    .ok_or("răspunsul modelului nu conține text")?;
                if v["choices"][0]["finish_reason"].as_str() == Some("length")
                    && mode == ai::MODE_STEP
                {
                    return Err(
                        "răspunsul modelului a fost trunchiat (limita de tokeni)".to_string()
                    );
                }
                Ok(content.trim().to_string())
            });
        match &r {
            Ok(_) => {
                self.ok += 1;
                self.http_ok = true;
            }
            Err(e) => {
                self.errors += 1;
                if e.contains("contactat") || e.contains("nu a răspuns") {
                    self.http_ok = false;
                }
            }
        }
        r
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

    /// `INFER`: cerere fără stare, rutată după backend-ul cerut (ADR-0015).
    fn infer(&mut self, sender: u32, p: &[u8]) -> Result<Vec<u8>, String> {
        let req = AIRequest::decode(p).map_err(|_| "cerere AIRequest invalidă".to_string())?;
        let params = req.params;
        let infos = self.providers();
        let order = candidates(&infos, params.prefer, params.required);
        let mut out = alloc::vec![0u8; PAYLOAD_MAX];
        let refuse = |why: String, out: &mut Vec<u8>| {
            let n = AIResponse {
                outcome: cmp::Outcome::Refused,
                backend: params.prefer.unwrap_or(BackendKind::Cpu),
                fallback: false,
                elapsed_ms: 0,
                provider: "-",
                node: "-",
                text: &why,
            }
            .encode(out)
            .unwrap_or(0);
            out.truncate(n);
        };
        let order = match order {
            Ok(o) => o,
            Err(e @ RouteError::RequiredUnavailable(_)) => {
                djenner_rt::logf!("ai: INFER de la procesul {sender} refuzată — {}", e.ro());
                refuse(e.ro(), &mut out);
                return Ok(out);
            }
            Err(e) => {
                refuse(e.ro(), &mut out);
                return Ok(out);
            }
        };
        let mut last = String::new();
        for (i, fallback) in order {
            let start = djenner_rt::clock_ns();
            let r = match i {
                0 => {
                    let msgs: Vec<Value> = req
                        .messages()
                        .map(|(role, text)| json!({"role": role.api_name(), "content": text}))
                        .collect();
                    self.complete(
                        msgs,
                        params.max_tokens,
                        params.mode == cmp::Mode::Step,
                        params.temperature_milli,
                    )
                }
                _ => match self.native.infer(&req) {
                    Ok(x) => Ok(x.text),
                    Err(_) => Err("niciun model nativ".to_string()),
                },
            };
            let ms = ((djenner_rt::clock_ns() - start) / 1_000_000) as u32;
            match r {
                Ok(text) => {
                    let info = &infos[i];
                    djenner_rt::logf!(
                        "ai: INFER de la procesul {sender}: {} pe nodul {} ({}{}), {ms} ms",
                        info.provider,
                        info.node,
                        info.kind.name(),
                        if fallback {
                            ", cădere pe CPU: backend-ul preferat lipsește"
                        } else {
                            ""
                        }
                    );
                    let n = AIResponse {
                        outcome: cmp::Outcome::Ok,
                        backend: info.kind,
                        fallback,
                        elapsed_ms: ms,
                        provider: &info.provider,
                        node: &info.node,
                        text: &text,
                    }
                    .encode(&mut out)
                    .map_err(|_| "răspuns prea mare".to_string())?;
                    out.truncate(n);
                    return Ok(out);
                }
                Err(e) => last = format!("{}: {e}", infos[i].provider),
            }
        }
        let n = AIResponse {
            outcome: cmp::Outcome::Failed,
            backend: BackendKind::Cpu,
            fallback: false,
            elapsed_ms: 0,
            provider: "-",
            node: "-",
            text: &format!("toate backend-urile au eșuat: {last}"),
        }
        .encode(&mut out)
        .unwrap_or(0);
        out.truncate(n);
        Ok(out)
    }

    fn handle(&mut self, lbl: u32, sender: u32, p: &[u8], reply: Handle) {
        match lbl {
            label::PING => answer(reply, lbl, true, b"pong"),
            label::STATUS | ai::STATUS => {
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
            ai::CHAT => {
                if p.len() < 8 {
                    return answer(reply, lbl, false, "cerere invalidă".as_bytes());
                }
                let Ok(text) = core::str::from_utf8(&p[7..]) else {
                    return answer(reply, lbl, false, "textul nu este UTF-8 valid".as_bytes());
                };
                if text.trim().is_empty() {
                    return answer(reply, lbl, false, "mesajul este gol".as_bytes());
                }
                let conv = match self.conv_for(sender, u32_at(p, 0)) {
                    Ok(c) => c,
                    Err(why) => return answer(reply, lbl, false, why.as_bytes()),
                };
                let max_tokens = u16::from_le_bytes([p[4], p[5]]);
                match self.chat(sender, conv, max_tokens, p[6], text) {
                    Ok(t) => {
                        let mut out = Vec::from(conv.to_le_bytes());
                        out.extend_from_slice(t.as_bytes());
                        answer(reply, lbl, true, &out);
                    }
                    Err(e) => answer(reply, lbl, false, e.as_bytes()),
                }
            }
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
            cmp::INFER => match self.infer(sender, p) {
                Ok(b) => answer(reply, lbl, true, &b),
                Err(e) => answer(reply, lbl, false, e.as_bytes()),
            },
            _ => answer(reply, lbl, false, "cerere necunoscută".as_bytes()),
        }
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

fn main() -> i64 {
    if djenner_rt::heap::init(4 << 20).is_err() {
        djenner_rt::log("ai: memorie insuficientă");
        return 1;
    }
    djenner_rt::log("serviciul ai a pornit (proces în inelul 3); modelul: llm:8080");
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
        let Ok(m) = djenner_rt::recv(LISTEN, &mut buf) else {
            djenner_rt::log("ai: canalul de ascultare s-a închis; serviciul se oprește");
            return 2;
        };
        let n = m.header.cap_count as usize;
        if m.header.sender == 0 && m.header.label == ai::CONFIG {
            let p = m.payload(&buf).to_vec();
            s.configure(&p);
            continue;
        }
        let call = m.header.flags.contains(MessageFlags::CALL) && n > 0;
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
