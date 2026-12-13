//! Gateway-ul AI (ADR-0016 §2): cererile către model ca mașini de stări asincrone.
//!
//! O cerere (`CHAT`, `INFER`, `INFER_START`) devine un [`Job`]:
//!
//! 1. **tichet** de la `resurse` (`ACQUIRE`): nodul cu încărcarea relativă cea mai mică care
//!    are backend-ul cerut; „GPU preferat” fără GPU → CPU (marcat), „GPU obligatoriu” fără
//!    GPU → refuz; toate sloturile ocupate → cererea așteaptă (până la termen);
//! 2. **DNS → conexiune → trimitere → primire**, fiecare pas un apel asincron către `retea`
//!    (canal de răspuns propriu), deci serviciul nu se blochează și servește mai mulți agenți;
//! 3. **termen**: depășit → conexiunea se închide, tichetul se eliberează, eroare explicită;
//! 4. **o singură reîncercare**, pe alt nod, doar dacă nu s-a primit niciun octet (cererea
//!    nu are efecte); nodul care nu răspunde e raportat (`NODE_DOWN`);
//! 5. **evidența**: cereri, erori, tokeni (raportați de server), durată — pe proces, trimise
//!    registrului agenților (`AI_USAGE`) și afișate de `USAGE`.
//!
//! Fluxul (`INFER_START` / `INFER_POLL`, model „pull”): cererea cere serverului SSE; textul
//! sosește pe măsură ce e generat și e citit doar de procesul care a pornit cererea.
//!
//! Fără `resurse`, gateway-ul folosește punctul configurat (`ai model`), fără tichete.

use super::{Ai, MAX_RESPONSE, answer, parse_http, u32_at};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use djenner_compute::provider::RouteError;
use djenner_rt::Handle;
use djenner_rt::abi::ai;
use djenner_rt::abi::compute::{self as cmp, AIRequest, AIResponse, BackendKind, stream};
use djenner_rt::abi::ipc::{HEADER_SIZE, MESSAGE_MAX, MessageFlags, PAYLOAD_MAX};
use djenner_rt::abi::net;
use djenner_rt::abi::registry as reg;
use djenner_rt::abi::resource::{self as res, Ticket, acquire_error};
use serde_json::{Value, json};

/// Cereri în curs, în total.
pub const MAX_JOBS: usize = 16;
/// Cereri în curs ale aceluiași proces.
pub const MAX_PER_OWNER: usize = 2;
/// Termenul implicit al unei cereri (ms).
pub const DEFAULT_TIMEOUT_MS: u64 = 120_000;
/// Fluxuri păstrate (încheiate, încă necitite).
const MAX_STREAMS: usize = 32;
/// Un flux încheiat și necitit dispare după atât (ns).
const STREAM_KEEP_NS: u64 = 120_000_000_000;
/// Nod fictiv: punctul configurat, folosit fără `resurse` (fără tichet).
const NO_NODE: u16 = u16::MAX;

/// Ce a cerut clientul.
enum What {
    Chat { conv: u32, step: bool },
    Infer { step: bool },
    Stream { id: u32 },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Acquire,
    Resolve,
    Connect,
    Send,
    Recv,
}

/// Unde merge cererea.
#[derive(Clone)]
struct Route {
    ticket: u32,
    node: u16,
    backend: BackendKind,
    fallback: bool,
    host: String,
    port: u16,
    name: String,
}

/// Rezultatul unei cereri.
enum Outcome {
    Ok { text: String },
    Refused(String),
    Failed(String),
}

/// Decodorul incremental al unui răspuns HTTP în flux (SSE, de obicei „chunked”).
#[derive(Default)]
struct Incr {
    raw: Vec<u8>,
    pos: usize,
    head: bool,
    status: u16,
    chunked: bool,
    body: Vec<u8>,
    line_at: usize,
}

impl Incr {
    /// Adaugă octeți; decodifică tot ce e complet în `body`.
    fn feed(&mut self, data: &[u8]) {
        self.raw.extend_from_slice(data);
        if !self.head {
            let Some(split) = self.raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                return;
            };
            let head = String::from_utf8_lossy(&self.raw[..split]).into_owned();
            let mut lines = head.split("\r\n");
            self.status = lines
                .next()
                .and_then(|l| l.split(' ').nth(1))
                .and_then(|c| c.parse().ok())
                .unwrap_or(0);
            self.chunked = lines.any(|l| {
                l.split_once(':').is_some_and(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("transfer-encoding")
                        && v.trim().eq_ignore_ascii_case("chunked")
                })
            });
            self.head = true;
            self.pos = split + 4;
        }
        if !self.chunked {
            self.body.extend_from_slice(&self.raw[self.pos..]);
            self.pos = self.raw.len();
            return;
        }
        loop {
            let rest = &self.raw[self.pos..];
            let Some(eol) = rest.windows(2).position(|w| w == b"\r\n") else {
                return;
            };
            let size = core::str::from_utf8(&rest[..eol])
                .ok()
                .and_then(|t| usize::from_str_radix(t.split(';').next()?.trim(), 16).ok());
            let Some(size) = size else {
                // Format invalid: restul rămâne nedecodificat (cererea va eșua la închidere).
                return;
            };
            if size == 0 || rest.len() < eol + 2 + size + 2 {
                return;
            }
            self.body.extend_from_slice(&rest[eol + 2..eol + 2 + size]);
            self.pos += eol + 2 + size + 2;
        }
    }

    /// Liniile complete noi din corp.
    fn lines(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(nl) = self.body[self.line_at..].iter().position(|&c| c == b'\n') {
            let l = &self.body[self.line_at..self.line_at + nl];
            out.push(
                String::from_utf8_lossy(l)
                    .trim_end_matches('\r')
                    .to_string(),
            );
            self.line_at += nl + 1;
        }
        out
    }
}

/// O cerere în curs.
struct Job {
    owner: u32,
    what: What,
    reply: Option<Handle>,
    body: Vec<u8>,
    stream: bool,
    prefer: Option<BackendKind>,
    required: bool,
    started: u64,
    deadline: u64,
    timeout_ms: u64,
    route: Option<Route>,
    excluded: Vec<u16>,
    retried: bool,
    phase: Phase,
    pending: Option<Handle>,
    wait_until: u64,
    conn: Option<u32>,
    ip: [u8; 4],
    out: Vec<u8>,
    sent: usize,
    resp: Vec<u8>,
    got: bool,
    incr: Incr,
    tokens: u64,
    last_err: String,
}

/// Un flux (`INFER_START`).
struct Stream {
    owner: u32,
    text: String,
    sent: usize,
    state: u8,
    error: String,
    ended: u64,
}

/// Consumul unui proces.
#[derive(Default, Clone, Copy)]
struct Usage {
    requests: u32,
    errors: u32,
    tokens: u64,
    ms: u64,
}

/// Starea gateway-ului.
#[derive(Default)]
pub struct State {
    jobs: BTreeMap<u32, Job>,
    next_job: u32,
    streams: BTreeMap<u32, Stream>,
    next_stream: u32,
    usage: BTreeMap<u32, Usage>,
    timeout_ms: u64,
    resurse: Option<Handle>,
    registru: Option<Handle>,
    /// Nodul din `resurse` care reprezintă punctul configurat (`ai model`).
    cfg_node: Option<u16>,
    retries: u64,
    timeouts: u64,
    refused: u64,
    peak: usize,
}

enum Step {
    Continue,
    Finished(Outcome),
}

fn now() -> u64 {
    djenner_rt::clock_ns()
}

/// Corpul unui răspuns de la `retea` sau eroarea lui.
fn poll(h: Handle) -> Option<Result<Vec<u8>, String>> {
    let mut buf = [0u8; MESSAGE_MAX];
    match djenner_rt::try_recv(h, &mut buf) {
        Ok(Some(m)) => {
            let _ = djenner_rt::handle_close(h);
            let body = buf[HEADER_SIZE..HEADER_SIZE + m.header.payload_len as usize].to_vec();
            Some(if m.header.flags.contains(MessageFlags::ERROR) {
                Err(String::from_utf8_lossy(&body).into_owned())
            } else {
                Ok(body)
            })
        }
        Ok(None) => None,
        Err(e) => {
            let _ = djenner_rt::handle_close(h);
            Some(Err(format!("rețeaua nu răspunde ({})", e.description_ro())))
        }
    }
}

impl Ai {
    fn net_handle(&mut self) -> Result<Handle, String> {
        if let Some(h) = self.net {
            return Ok(h);
        }
        let h = djenner_rt::service_connect(super::DIRECTORY, "retea")
            .map_err(|_| "serviciul de rețea nu este disponibil".to_string())?;
        self.net = Some(h);
        Ok(h)
    }

    /// Pornește un apel asincron către `retea`; răspunsul vine pe canalul întors.
    fn net_start(&mut self, lbl: u32, p: &[u8]) -> Result<Handle, String> {
        let net = self.net_handle()?;
        djenner_rt::call_start(net, lbl, p)
            .map_err(|e| format!("rețeaua nu răspunde ({})", e.description_ro()))
    }

    fn service(&mut self, name: &str) -> Option<Handle> {
        let slot = if name == "resurse" {
            &mut self.gw.resurse
        } else {
            &mut self.gw.registru
        };
        if slot.is_none() {
            *slot = djenner_rt::service_connect(super::DIRECTORY, name).ok();
        }
        *slot
    }

    /// Mesaj fără răspuns către `resurse` / `registru`.
    fn post(&mut self, name: &str, lbl: u32, p: &[u8]) {
        if let Some(h) = self.service(name)
            && djenner_rt::send(h, lbl, MessageFlags::NONE, p, &[]).is_err()
        {
            // Serviciul a fost repornit: reconectare la următorul mesaj.
            let _ = djenner_rt::handle_close(h);
            if name == "resurse" {
                self.gw.resurse = None;
            } else {
                self.gw.registru = None;
            }
        }
    }

    /// `ACQUIRE`: `Ok(tichet)`, `Err(Some((cod, text)))` = refuz, `Err(None)` = fără `resurse`.
    fn acquire(&mut self, job: &Job) -> Result<Route, Option<(u8, String)>> {
        let h = self.service("resurse").ok_or(None)?;
        let mut p = alloc::vec![
            job.prefer.map_or(0, |k| k as u8),
            u8::from(job.required),
            job.excluded.len().min(32) as u8,
        ];
        for n in job.excluded.iter().take(32) {
            p.extend_from_slice(&n.to_le_bytes());
        }
        let mut buf = [0u8; MESSAGE_MAX];
        let Ok(m) = djenner_rt::call(h, res::ACQUIRE, &p, &mut buf) else {
            let _ = djenner_rt::handle_close(h);
            self.gw.resurse = None;
            return Err(None);
        };
        let body = &buf[HEADER_SIZE..HEADER_SIZE + m.payload_len as usize];
        if m.flags.contains(MessageFlags::ERROR) {
            let code = body.first().copied().unwrap_or(acquire_error::OTHER);
            let text = String::from_utf8_lossy(body.get(1..).unwrap_or(&[])).into_owned();
            return Err(Some((code, text)));
        }
        let t = Ticket::decode(body)
            .map_err(|_| Some((acquire_error::OTHER, "tichet invalid".into())))?;
        // Gazdă goală: punctul configurat al gateway-ului (`ai model`).
        let configured = t.host.is_empty();
        if configured {
            self.gw.cfg_node = Some(t.node);
        }
        Ok(Route {
            ticket: t.id,
            node: t.node,
            backend: BackendKind::from_u8(t.backend).unwrap_or(BackendKind::Cpu),
            fallback: t.fallback,
            host: if configured {
                self.host.clone()
            } else {
                t.host.into()
            },
            port: if configured { self.port } else { t.port },
            name: if configured {
                self.host.clone()
            } else {
                t.name.into()
            },
        })
    }

    /// Eliberarea tichetului (o singură dată).
    fn release_route(&mut self, job: &mut Job, ok: bool, node_down: bool) {
        let Some(r) = job.route.take() else { return };
        if r.node == NO_NODE {
            return;
        }
        let ms = ((now() - job.started) / 1_000_000) as u32;
        let mut p = Vec::with_capacity(13);
        p.extend_from_slice(&r.ticket.to_le_bytes());
        p.push(u8::from(ok));
        p.extend_from_slice(&ms.to_le_bytes());
        p.extend_from_slice(&(job.tokens.min(u64::from(u32::MAX)) as u32).to_le_bytes());
        self.post("resurse", res::DONE, &p);
        if node_down {
            self.post("resurse", res::NODE_DOWN, &r.node.to_le_bytes());
        }
    }

    fn close_conn(&mut self, job: &mut Job) {
        if let Some(h) = job.pending.take() {
            let _ = djenner_rt::handle_close(h);
        }
        if let Some(id) = job.conn.take()
            && let Ok(h) = self.net_start(net::TCP_CLOSE, &id.to_le_bytes())
        {
            // Răspunsul nu interesează: canalul se închide imediat.
            let _ = djenner_rt::handle_close(h);
        }
    }

    /// Încercarea curentă a eșuat. Se reîncearcă o singură dată, pe alt nod, dacă nu s-a
    /// primit nimic de la model.
    fn fail_attempt(&mut self, job: &mut Job, err: String, node_down: bool) -> Step {
        self.close_conn(job);
        let node = job.route.as_ref().map(|r| r.node);
        self.release_route(job, false, node_down);
        job.last_err = err.clone();
        match node {
            Some(n) if n != NO_NODE && !job.retried && !job.got => {
                job.retried = true;
                job.excluded.push(n);
                job.phase = Phase::Acquire;
                job.resp.clear();
                job.incr = Incr::default();
                self.gw.retries += 1;
                djenner_rt::logf!(
                    "ai: cererea procesului {} a eșuat pe nodul {n} ({err}); reîncerc o dată pe alt nod",
                    job.owner
                );
                Step::Continue
            }
            _ => Step::Finished(Outcome::Failed(err)),
        }
    }

    fn advance(&mut self, job: &mut Job) -> Step {
        let t = now();
        if t > job.deadline {
            self.gw.timeouts += 1;
            return Step::Finished(Outcome::Failed(format!(
                "modelul nu a răspuns în {} s (termenul cererii); cererea a fost anulată",
                job.timeout_ms / 1000
            )));
        }
        if let Some(h) = job.pending {
            let Some(r) = poll(h) else {
                return Step::Continue;
            };
            job.pending = None;
            return self.on_result(job, r);
        }
        if t < job.wait_until {
            return Step::Continue;
        }
        let left_ms = (job.deadline - t) / 1_000_000;
        let started = match job.phase {
            Phase::Acquire => return self.on_acquire(job),
            Phase::Resolve => {
                let route = job.route.clone().unwrap_or_else(|| self.configured_route());
                if let Some(ip) = net::parse_ipv4(&route.host) {
                    job.ip = ip;
                    job.phase = Phase::Connect;
                    return Step::Continue;
                }
                self.net_start(net::DNS, route.host.as_bytes())
            }
            Phase::Connect => {
                let port = job.route.as_ref().map_or(self.port, |r| r.port);
                let mut p = Vec::from(job.ip);
                p.extend_from_slice(&port.to_le_bytes());
                p.extend_from_slice(&(left_ms.min(5000) as u32).to_le_bytes());
                self.net_start(net::TCP_CONNECT, &p)
            }
            Phase::Send => {
                let id = job.conn.unwrap_or(0);
                let end = (job.sent + PAYLOAD_MAX - 8).min(job.out.len());
                let mut p = Vec::from(id.to_le_bytes());
                p.extend_from_slice(&job.out[job.sent..end]);
                self.net_start(net::TCP_SEND, &p)
            }
            Phase::Recv => {
                let id = job.conn.unwrap_or(0);
                let mut p = Vec::from(id.to_le_bytes());
                p.extend_from_slice(&((PAYLOAD_MAX - 8) as u16).to_le_bytes());
                p.extend_from_slice(&(left_ms.clamp(1, 1000) as u32).to_le_bytes());
                self.net_start(net::TCP_RECV, &p)
            }
        };
        match started {
            Ok(h) => {
                job.pending = Some(h);
                Step::Continue
            }
            Err(e) => self.fail_attempt(job, e, false),
        }
    }

    fn configured_route(&self) -> Route {
        Route {
            ticket: 0,
            node: NO_NODE,
            backend: BackendKind::Cpu,
            fallback: false,
            host: self.host.clone(),
            port: self.port,
            name: self.host.clone(),
        }
    }

    fn on_acquire(&mut self, job: &mut Job) -> Step {
        match self.acquire(job) {
            Ok(r) => {
                job.route = Some(r);
                job.phase = Phase::Resolve;
                Step::Continue
            }
            // Fără `resurse`: punctul configurat (CPU, o singură încercare).
            Err(None) if job.required && job.prefer.is_some_and(|k| k != BackendKind::Cpu) => {
                let k = job.prefer.unwrap_or(BackendKind::Gpu);
                Step::Finished(Outcome::Refused(RouteError::RequiredUnavailable(k).ro()))
            }
            Err(None) if !job.retried => {
                let mut r = self.configured_route();
                r.fallback = job.prefer.is_some_and(|k| k != BackendKind::Cpu);
                job.route = Some(r);
                job.phase = Phase::Resolve;
                Step::Continue
            }
            Err(None) => Step::Finished(Outcome::Failed(job.last_err.clone())),
            Err(Some((acquire_error::BUSY, _))) => {
                // Toate sloturile ocupate: cererea așteaptă un slot liber (până la termen).
                job.wait_until = now() + 50_000_000;
                Step::Continue
            }
            Err(Some((acquire_error::REQUIRED_UNAVAILABLE, why))) => {
                let k = job.prefer.unwrap_or(BackendKind::Gpu);
                Step::Finished(Outcome::Refused(format!(
                    "{} ({why})",
                    RouteError::RequiredUnavailable(k).ro()
                )))
            }
            Err(Some((_, why))) if !job.last_err.is_empty() => Step::Finished(Outcome::Failed(
                format!("{} (nicio altă replică: {why})", job.last_err),
            )),
            Err(Some((_, why))) => Step::Finished(Outcome::Failed(why)),
        }
    }

    fn on_result(&mut self, job: &mut Job, r: Result<Vec<u8>, String>) -> Step {
        let (host, port) = job
            .route
            .as_ref()
            .map_or((self.host.clone(), self.port), |r| (r.host.clone(), r.port));
        match (job.phase, r) {
            (Phase::Resolve, Ok(b)) if b.len() >= 4 => {
                job.ip.copy_from_slice(&b[..4]);
                job.phase = Phase::Connect;
                Step::Continue
            }
            (Phase::Resolve, r) => {
                let e = r.err().unwrap_or_else(|| "răspuns DNS invalid".into());
                let down = remote_fault(&e);
                self.fail_attempt(
                    job,
                    format!("adresa modelului „{host}” nu a putut fi rezolvată: {e}"),
                    down,
                )
            }
            (Phase::Connect, Ok(b)) if b.len() >= 4 => {
                job.conn = Some(u32_at(&b, 0));
                let head = format!(
                    "POST /v1/chat/completions HTTP/1.1\r\nHost: {host}:{port}\r\n\
                     Content-Type: application/json\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    job.body.len()
                );
                job.out = head.into_bytes();
                job.out.extend_from_slice(&job.body);
                job.sent = 0;
                job.phase = Phase::Send;
                Step::Continue
            }
            (Phase::Connect, r) => {
                let e = r.err().unwrap_or_else(|| "răspuns invalid".into());
                let down = remote_fault(&e);
                self.fail_attempt(
                    job,
                    format!("modelul nu poate fi contactat la {host}:{port} — {e}"),
                    down,
                )
            }
            (Phase::Send, Ok(b)) if b.len() >= 4 => {
                let n = u32_at(&b, 0) as usize;
                if n == 0 {
                    job.wait_until = now() + 10_000_000;
                }
                job.sent += n;
                if job.sent >= job.out.len() {
                    job.phase = Phase::Recv;
                }
                Step::Continue
            }
            (Phase::Send, r) => {
                let e = r.err().unwrap_or_else(|| "răspuns invalid".into());
                self.fail_attempt(job, format!("trimiterea către model a eșuat: {e}"), false)
            }
            (Phase::Recv, Ok(b)) => match b.first() {
                Some(&net::TCP_DATA) => {
                    let data = &b[1..];
                    if !data.is_empty() {
                        job.got = true;
                        job.resp.extend_from_slice(data);
                        if job.stream {
                            self.stream_feed(job, data);
                        }
                    }
                    // Fluxul SSE are un înveliș JSON pentru fiecare fragment: limită mai mare.
                    let limit = if job.stream {
                        MAX_RESPONSE * 4
                    } else {
                        MAX_RESPONSE
                    };
                    if job.resp.len() > limit {
                        return Step::Finished(Outcome::Failed(format!(
                            "răspunsul modelului depășește {} KiB",
                            limit / 1024
                        )));
                    }
                    Step::Continue
                }
                Some(&net::TCP_CLOSED) if !job.got => self.fail_attempt(
                    job,
                    "modelul a închis conexiunea fără răspuns".into(),
                    false,
                ),
                // Conexiunea rămâne în `job.conn`: `finish` o închide și în `retea`.
                Some(&net::TCP_CLOSED) => Step::Finished(self.complete(job)),
                _ => Step::Finished(Outcome::Failed("răspuns invalid de la rețea".into())),
            },
            (Phase::Recv, Err(e)) if !job.got => self.fail_attempt(job, e, false),
            (Phase::Recv, Err(e)) => Step::Finished(Outcome::Failed(e)),
            (Phase::Acquire, _) => Step::Continue,
        }
    }

    /// Răspunsul complet (fără flux): textul și tokenii raportați de server.
    fn complete(&mut self, job: &mut Job) -> Outcome {
        if job.stream {
            let st = self.gw.streams.get(&stream_id(job));
            if job.incr.status != 200 {
                let msg = serde_json::from_slice::<Value>(&job.incr.body)
                    .ok()
                    .and_then(|v| v["error"]["message"].as_str().map(ToString::to_string))
                    .unwrap_or_default();
                return Outcome::Failed(format!(
                    "serverul modelului a răspuns HTTP {} {msg}",
                    job.incr.status
                ));
            }
            return Outcome::Ok {
                text: st.map(|s| s.text.clone()).unwrap_or_default(),
            };
        }
        let step = matches!(
            job.what,
            What::Chat { step: true, .. } | What::Infer { step: true }
        );
        let r = parse_http(&job.resp).and_then(|b| {
            let v: Value = serde_json::from_slice(&b)
                .map_err(|_| "modelul a răspuns cu JSON invalid".to_string())?;
            if let Some(e) = v["error"]["message"].as_str() {
                return Err(format!("serverul modelului a raportat o eroare: {e}"));
            }
            let content = v["choices"][0]["message"]["content"]
                .as_str()
                .ok_or("răspunsul modelului nu conține text")?;
            if v["choices"][0]["finish_reason"].as_str() == Some("length") && step {
                return Err("răspunsul modelului a fost trunchiat (limita de tokeni)".to_string());
            }
            Ok((
                content.trim().to_string(),
                v["usage"]["total_tokens"].as_u64(),
            ))
        });
        match r {
            Ok((text, tokens)) => {
                job.tokens = tokens.unwrap_or(0);
                Outcome::Ok { text }
            }
            Err(e) => Outcome::Failed(e),
        }
    }

    /// Liniile SSE noi: textul generat intră în flux pe măsură ce sosește.
    fn stream_feed(&mut self, job: &mut Job, data: &[u8]) {
        job.incr.feed(data);
        let id = stream_id(job);
        for l in job.incr.lines() {
            let Some(payload) = l.strip_prefix("data:") else {
                continue;
            };
            let payload = payload.trim();
            if payload == "[DONE]" {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(payload) else {
                continue;
            };
            if let Some(t) = v["usage"]["total_tokens"].as_u64() {
                job.tokens = t;
            }
            if let Some(piece) = v["choices"][0]["delta"]["content"].as_str()
                && let Some(s) = self.gw.streams.get_mut(&id)
            {
                s.text.push_str(piece);
            }
        }
    }

    /// Cererea s-a încheiat: tichetul, evidența, răspunsul către client.
    fn finish(&mut self, mut job: Job, outcome: Outcome) {
        self.close_conn(&mut job);
        let ok = matches!(outcome, Outcome::Ok { .. });
        let route = job.route.clone();
        self.release_route(&mut job, ok, false);
        let ms = (now() - job.started) / 1_000_000;
        self.last_ms = ms;
        self.requests += 1;
        if ok {
            self.ok += 1;
            self.http_ok = true;
        } else {
            self.errors += 1;
        }
        let u = self.gw.usage.entry(job.owner).or_default();
        u.requests += 1;
        u.errors += u32::from(!ok);
        u.tokens += job.tokens;
        u.ms += ms;
        let u = *u;
        if job.owner != 0 {
            let mut p = Vec::with_capacity(28);
            p.extend_from_slice(&job.owner.to_le_bytes());
            p.extend_from_slice(&u.requests.to_le_bytes());
            p.extend_from_slice(&u.errors.to_le_bytes());
            p.extend_from_slice(&u.tokens.to_le_bytes());
            p.extend_from_slice(&u.ms.to_le_bytes());
            self.post("registru", reg::AI_USAGE, &p);
        }
        let (backend, fallback) = route
            .as_ref()
            .map_or((job.prefer.unwrap_or(BackendKind::Cpu), false), |r| {
                (r.backend, r.fallback)
            });
        match job.what {
            What::Chat { conv, .. } => {
                let Some(reply) = job.reply else { return };
                let c = self.convs.get_mut(&(job.owner, conv));
                match (outcome, c) {
                    (Outcome::Ok { text, .. }, Some(c)) => {
                        c.messages.push(("assistant", text.clone()));
                        djenner_rt::logf!(
                            "ai: procesul {}, conversația {conv}: răspuns în {ms} ms ({} caractere)",
                            job.owner,
                            text.chars().count()
                        );
                        let mut out = Vec::from(conv.to_le_bytes());
                        out.extend_from_slice(text.as_bytes());
                        answer(reply, ai::CHAT, true, &out);
                    }
                    (Outcome::Ok { .. }, None) => {
                        answer(reply, ai::CHAT, false, b"conversatia a fost inchisa");
                    }
                    (Outcome::Refused(e) | Outcome::Failed(e), c) => {
                        if let Some(c) = c {
                            c.messages.pop(); // mesajul fără răspuns nu rămâne în context
                        }
                        djenner_rt::logf!(
                            "ai: procesul {}, conversația {conv}: eroare — {e}",
                            job.owner
                        );
                        answer(reply, ai::CHAT, false, e.as_bytes());
                    }
                }
            }
            What::Infer { .. } => {
                let Some(reply) = job.reply else { return };
                let (oc, text, b) = match &outcome {
                    Outcome::Ok { text, .. } => (cmp::Outcome::Ok, text.as_str(), backend),
                    Outcome::Refused(e) => (
                        cmp::Outcome::Refused,
                        e.as_str(),
                        job.prefer.unwrap_or(BackendKind::Cpu),
                    ),
                    Outcome::Failed(e) => (cmp::Outcome::Failed, e.as_str(), backend),
                };
                let name = route.as_ref().map_or("-", |r| r.name.as_str());
                match &outcome {
                    Outcome::Ok { .. } => djenner_rt::logf!(
                        "ai: INFER de la procesul {}: openai-compat-http pe nodul {name} ({}{}), {ms} ms",
                        job.owner,
                        b.name(),
                        if fallback {
                            ", cădere pe CPU: backend-ul preferat lipsește"
                        } else {
                            ""
                        }
                    ),
                    Outcome::Refused(e) | Outcome::Failed(e) => {
                        djenner_rt::logf!("ai: INFER de la procesul {} — {e}", job.owner);
                    }
                }
                let mut out = alloc::vec![0u8; PAYLOAD_MAX];
                let n = AIResponse {
                    outcome: oc,
                    backend: b,
                    fallback: fallback && oc == cmp::Outcome::Ok,
                    elapsed_ms: ms as u32,
                    provider: if oc == cmp::Outcome::Refused {
                        "-"
                    } else {
                        "openai-compat-http"
                    },
                    node: name,
                    text,
                }
                .encode(&mut out)
                .unwrap_or(0);
                answer(reply, cmp::INFER, true, &out[..n]);
            }
            What::Stream { id } => {
                if let Some(s) = self.gw.streams.get_mut(&id) {
                    s.ended = now();
                    match outcome {
                        Outcome::Ok { .. } => s.state = stream::DONE,
                        Outcome::Refused(e) | Outcome::Failed(e) => {
                            s.state = stream::FAILED;
                            s.error = e;
                        }
                    }
                }
            }
        }
    }

    /// Avansează toate cererile.
    pub fn pump(&mut self) {
        let ids: Vec<u32> = self.gw.jobs.keys().copied().collect();
        for id in ids {
            let Some(mut job) = self.gw.jobs.remove(&id) else {
                continue;
            };
            // Mai mulți pași într-o trecere, cât timp avansează fără să aștepte rețeaua.
            let mut step = Step::Continue;
            for _ in 0..4 {
                step = self.advance(&mut job);
                if matches!(step, Step::Finished(_))
                    || job.pending.is_some()
                    || job.wait_until > now()
                {
                    break;
                }
            }
            match step {
                Step::Continue => {
                    self.gw.jobs.insert(id, job);
                }
                Step::Finished(o) => self.finish(job, o),
            }
        }
        // Fluxurile încheiate și necitite nu rămân la nesfârșit.
        let t = now();
        self.gw
            .streams
            .retain(|_, s| s.state == stream::RUNNING || t - s.ended < STREAM_KEEP_NS);
    }

    /// Există cereri în curs.
    pub fn busy(&self) -> bool {
        !self.gw.jobs.is_empty()
    }

    fn admit(&mut self, owner: u32) -> Result<(), String> {
        if self.gw.jobs.len() >= MAX_JOBS {
            self.gw.refused += 1;
            return Err(format!(
                "gateway-ul AI este ocupat ({MAX_JOBS} cereri în curs); încercați din nou"
            ));
        }
        let mine = self.gw.jobs.values().filter(|j| j.owner == owner).count();
        if mine >= MAX_PER_OWNER {
            self.gw.refused += 1;
            return Err(format!(
                "prea multe cereri AI simultane pentru acest proces (maxim {MAX_PER_OWNER})"
            ));
        }
        Ok(())
    }

    fn new_job(
        &mut self,
        owner: u32,
        what: What,
        reply: Option<Handle>,
        body: Vec<u8>,
        (prefer, required, timeout_ms): (Option<BackendKind>, bool, u64),
    ) {
        let t = now();
        let timeout_ms = if timeout_ms == 0 {
            self.timeout_ms()
        } else {
            timeout_ms.clamp(1_000, 600_000)
        };
        let stream = matches!(what, What::Stream { .. });
        let job = Job {
            owner,
            what,
            reply,
            body,
            stream,
            prefer,
            required,
            started: t,
            deadline: t + timeout_ms * 1_000_000,
            timeout_ms,
            route: None,
            excluded: Vec::new(),
            retried: false,
            phase: Phase::Acquire,
            pending: None,
            wait_until: 0,
            conn: None,
            ip: [0; 4],
            out: Vec::new(),
            sent: 0,
            resp: Vec::new(),
            got: false,
            incr: Incr::default(),
            tokens: 0,
            last_err: String::new(),
        };
        let id = self.gw.next_job;
        self.gw.next_job = self.gw.next_job.wrapping_add(1);
        self.gw.jobs.insert(id, job);
        self.gw.peak = self.gw.peak.max(self.gw.jobs.len());
    }

    fn timeout_ms(&self) -> u64 {
        if self.gw.timeout_ms == 0 {
            DEFAULT_TIMEOUT_MS
        } else {
            self.gw.timeout_ms
        }
    }

    /// Corpul JSON al unei completări (compatibil OpenAI: llama.cpp, vLLM).
    fn body(
        msgs: Vec<Value>,
        max_tokens: u16,
        step: bool,
        temperature_milli: u16,
        stream: bool,
    ) -> Result<Vec<u8>, String> {
        let mut req = json!({
            "messages": msgs,
            "max_tokens": max_tokens.clamp(16, 1024),
            "temperature": f64::from(temperature_milli.min(2000)) / 1000.0,
            "stream": stream,
        });
        if stream {
            req["stream_options"] = json!({"include_usage": true});
        }
        if step {
            let mut schema = String::new();
            let _ = ai::step_schema(&mut schema);
            let schema: Value =
                serde_json::from_str(&schema).map_err(|_| "schema internă invalidă")?;
            req["response_format"] = json!({
                "type": "json_schema",
                "json_schema": {"name": "pas", "schema": schema},
            });
        }
        serde_json::to_vec(&req).map_err(|_| "cererea nu a putut fi codificată".to_string())
    }

    /// `CHAT`: mesajul intră în conversație; răspunsul vine când modelul termină.
    pub fn start_chat(&mut self, owner: u32, p: &[u8], reply: Handle) {
        if p.len() < 8 {
            return answer(reply, ai::CHAT, false, "cerere invalidă".as_bytes());
        }
        let Ok(text) = core::str::from_utf8(&p[7..]) else {
            return answer(
                reply,
                ai::CHAT,
                false,
                "textul nu este UTF-8 valid".as_bytes(),
            );
        };
        if text.trim().is_empty() {
            return answer(reply, ai::CHAT, false, "mesajul este gol".as_bytes());
        }
        let conv = match self.conv_for(owner, u32_at(p, 0)) {
            Ok(c) => c,
            Err(why) => return answer(reply, ai::CHAT, false, why.as_bytes()),
        };
        let busy_conv =
            self.gw.jobs.values().any(|j| {
                j.owner == owner && matches!(j.what, What::Chat { conv: c, .. } if c == conv)
            });
        if busy_conv {
            return answer(
                reply,
                ai::CHAT,
                false,
                "conversația are deja o cerere în curs".as_bytes(),
            );
        }
        if let Err(e) = self.admit(owner) {
            return answer(reply, ai::CHAT, false, e.as_bytes());
        }
        let (max_tokens, mode) = (u16::from_le_bytes([p[4], p[5]]), p[6]);
        let Some(c) = self.convs.get_mut(&(owner, conv)) else {
            return answer(reply, ai::CHAT, false, "conversația nu există".as_bytes());
        };
        c.messages.push(("user", text.to_string()));
        // Contextul: instrucțiunile de sistem + ultimele mesaje, în limita de caractere.
        let mut msgs: Vec<Value> = Vec::new();
        let mut used = 0;
        for (role, m) in c.messages.iter().rev() {
            used += m.chars().count();
            if used > super::CONTEXT_CHARS && !msgs.is_empty() {
                break;
            }
            msgs.push(json!({"role": role, "content": m}));
        }
        if !c.system.is_empty() {
            msgs.push(json!({"role": "system", "content": c.system}));
        }
        msgs.reverse();
        let step = mode == ai::MODE_STEP;
        // Pașii de plan: determinist; conversația: puțină variație.
        let temperature = if step { 0 } else { 200 };
        match Self::body(msgs, max_tokens, step, temperature, false) {
            Ok(body) => self.new_job(
                owner,
                What::Chat { conv, step },
                Some(reply),
                body,
                (None, false, 0),
            ),
            Err(e) => {
                if let Some(c) = self.convs.get_mut(&(owner, conv)) {
                    c.messages.pop();
                }
                answer(reply, ai::CHAT, false, e.as_bytes());
            }
        }
    }

    fn request_body(req: &AIRequest<'_>, stream: bool) -> Result<Vec<u8>, String> {
        let p = req.params;
        let msgs: Vec<Value> = req
            .messages()
            .map(|(role, text)| json!({"role": role.api_name(), "content": text}))
            .collect();
        Self::body(
            msgs,
            p.max_tokens,
            p.mode == cmp::Mode::Step,
            p.temperature_milli,
            stream,
        )
    }

    /// `INFER`: cerere fără stare; răspunsul (`AIResponse`) vine când modelul termină.
    pub fn start_infer(&mut self, owner: u32, p: &[u8], reply: Handle) {
        let Ok(req) = AIRequest::decode(p) else {
            return answer(
                reply,
                cmp::INFER,
                false,
                "cerere AIRequest invalidă".as_bytes(),
            );
        };
        if let Err(e) = self.admit(owner) {
            return answer(reply, cmp::INFER, false, e.as_bytes());
        }
        let params = req.params;
        match Self::request_body(&req, false) {
            Ok(body) => self.new_job(
                owner,
                What::Infer {
                    step: params.mode == cmp::Mode::Step,
                },
                Some(reply),
                body,
                (
                    params.prefer,
                    params.required,
                    u64::from(params.deadline_ms),
                ),
            ),
            Err(e) => answer(reply, cmp::INFER, false, e.as_bytes()),
        }
    }

    /// `INFER_START`: pornește o cerere în flux; întoarce numărul fluxului.
    pub fn start_stream(&mut self, owner: u32, p: &[u8], reply: Handle) {
        let lbl = cmp::INFER_START;
        let Ok(req) = AIRequest::decode(p) else {
            return answer(reply, lbl, false, "cerere AIRequest invalidă".as_bytes());
        };
        if self.gw.streams.len() >= MAX_STREAMS {
            return answer(reply, lbl, false, "prea multe fluxuri deschise".as_bytes());
        }
        if let Err(e) = self.admit(owner) {
            return answer(reply, lbl, false, e.as_bytes());
        }
        let body = match Self::request_body(&req, true) {
            Ok(b) => b,
            Err(e) => return answer(reply, lbl, false, e.as_bytes()),
        };
        self.gw.next_stream = self.gw.next_stream.wrapping_add(1).max(1);
        let id = self.gw.next_stream;
        self.gw.streams.insert(
            id,
            Stream {
                owner,
                text: String::new(),
                sent: 0,
                state: stream::RUNNING,
                error: String::new(),
                ended: 0,
            },
        );
        let params = req.params;
        self.new_job(
            owner,
            What::Stream { id },
            None,
            body,
            (
                params.prefer,
                params.required,
                u64::from(params.deadline_ms),
            ),
        );
        answer(reply, lbl, true, &id.to_le_bytes());
    }

    /// `INFER_POLL`: starea fluxului + textul nou. Doar procesul care l-a pornit.
    pub fn poll_stream(&mut self, owner: u32, p: &[u8], reply: Handle) {
        let lbl = cmp::INFER_POLL;
        if p.len() < 4 {
            return answer(reply, lbl, false, "cerere invalidă".as_bytes());
        }
        let id = u32_at(p, 0);
        let Some(s) = self.gw.streams.get_mut(&id) else {
            return answer(reply, lbl, false, "fluxul nu există".as_bytes());
        };
        if s.owner != owner {
            return answer(reply, lbl, false, "fluxul aparține altui proces".as_bytes());
        }
        let mut out = alloc::vec![s.state];
        if s.state == stream::FAILED && s.sent >= s.text.len() {
            out.extend_from_slice(s.error.as_bytes());
            self.gw.streams.remove(&id);
            return answer(reply, lbl, true, &out);
        }
        let mut end = s.text.len().min(s.sent + PAYLOAD_MAX - 16);
        while !s.text.is_char_boundary(end) {
            end -= 1;
        }
        let state = if end < s.text.len() {
            stream::RUNNING
        } else {
            s.state
        };
        out[0] = if state == stream::FAILED {
            stream::RUNNING
        } else {
            state
        };
        out.extend_from_slice(&s.text.as_bytes()[s.sent..end]);
        s.sent = end;
        if out[0] == stream::DONE {
            self.gw.streams.remove(&id);
        }
        answer(reply, lbl, true, &out);
    }

    /// `USAGE`: evidența gateway-ului (text).
    pub fn usage_text(&self) -> String {
        let mut t = format!(
            "gateway AI: {} cereri în curs (maxim {MAX_JOBS}, {MAX_PER_OWNER} pe proces; vârf {}), {} fluxuri, termen implicit {} s; {} reîncercări pe alt nod, {} termene depășite, {} cereri refuzate (limită)\n",
            self.gw.jobs.len(),
            self.gw.peak,
            self.gw.streams.len(),
            self.timeout_ms() / 1000,
            self.gw.retries,
            self.gw.timeouts,
            self.gw.refused
        );
        for (pid, u) in &self.gw.usage {
            t.push_str(&format!(
                "  procesul {pid}: {} cereri, {} erori, {} tokeni, {} ms\n",
                u.requests, u.errors, u.tokens, u.ms
            ));
        }
        for j in self.gw.jobs.values() {
            t.push_str(&format!(
                "  în curs: procesul {} — {:?}{}, {} ms{}\n",
                j.owner,
                j.phase,
                j.route
                    .as_ref()
                    .map(|r| format!(" pe nodul {} „{}”", r.node, r.name))
                    .unwrap_or_default(),
                (now() - j.started) / 1_000_000,
                if j.retried { " (reîncercare)" } else { "" }
            ));
        }
        t
    }

    /// `SET_TIMEOUT` (doar kernelul): termenul implicit; 0 = implicit (120 s).
    pub fn set_timeout(&mut self, p: &[u8]) {
        if p.len() >= 4 {
            self.gw.timeout_ms = u64::from(u32_at(p, 0));
        }
    }

    /// După `ai model`: punctul configurat redevine utilizabil în `resurse`.
    pub fn configured_changed(&mut self) {
        if let Some(n) = self.gw.cfg_node {
            self.post("resurse", res::NODE_UP, &n.to_le_bytes());
        }
    }
}

/// Eroarea arată că nodul nu răspunde (nu o limită locală a gateway-ului sau a rețelei):
/// doar atunci nodul e raportat căzut.
fn remote_fault(e: &str) -> bool {
    [
        "conexiune refuzată",
        "timp expirat",
        "nu s-a stabilit",
        "domeniul nu",
        "serverul DNS",
        "conexiunea a fost închisă",
        "adresa nu poate fi contactată",
    ]
    .iter()
    .any(|k| e.contains(k))
}

fn stream_id(job: &Job) -> u32 {
    match job.what {
        What::Stream { id } => id,
        _ => 0,
    }
}
