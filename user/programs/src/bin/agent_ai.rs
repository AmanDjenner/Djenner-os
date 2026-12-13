//! Runtime-ul de agent DJENNER cu model de limbaj real (ADR-0011).
//!
//! Componente separate:
//! * **modelul**: doar prin serviciul `ai` (care vorbește cu llama.cpp); propune, nu execută;
//! * **memoria agentului**: episoade (acțiune → rezultat real) și fapte verificate;
//! * **planificatorul**: cere modelului, la fiecare pas, o acțiune din vocabularul închis
//!   `djenner_abi::ai::ACTIONS` (schemă JSON impusă la generare);
//! * **motorul de execuție**: execută acțiunea prin syscall-uri / IPC; kernelul o verifică
//!   față de mandat, iar rezultatul real se întoarce modelului.
//!
//! Pornire: `agent nou` sau `porneste agent_ai --mandat <ID>`. Cu administratorul vorbește
//! pe canalul de conversație (`vorbeste <PID> <mesaj>`); comenzi: `/sarcina <text>`,
//! `/istoric`, `/conversatie`, `/inchide` și, pentru fișierele agentului (ADR-0014),
//! `/fisiere`, `/citeste`, `/scrie`, `/partajeaza`, `/retrage`, `/citeste_partajat`.
//! Memoria (episoade, fapte, conversație, raport) se păstrează pe disc, în spațiul
//! agentului, și se recuperează la repornire.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;
use djenner_rt::abi::ai;
use djenner_rt::abi::dacp;
use djenner_rt::abi::error::ErrorCode;
use djenner_rt::abi::ipc::{MESSAGE_MAX, MessageFlags, label};
use djenner_rt::abi::learn::{self, Episode, Fact, Outcome, Stored};
use djenner_rt::abi::mandate::{Domain, Limits, Mandate, Mode, Scope};
use djenner_rt::abi::net;
use djenner_rt::abi::store;
use djenner_rt::{AgentCaps, Handle, MandateInfo};

djenner_rt::entry!(main);
djenner_rt::global_heap!();

const LOG_WRITE: u32 = label::SERVICE_BASE + 1;
const MAX_STEPS: usize = 8;

/// Memoria agentului: ce s-a întâmplat efectiv (fundația „Local Learning Engine”).
struct Memory {
    episodes: Vec<Episode<String>>,
    facts: Vec<Fact<String>>,
    /// Transcrierea conversației cu administratorul și cu modelul (doar text).
    transcript: Vec<(&'static str, String)>,
}

impl Memory {
    fn record(&mut self, action: &str, argument: &str, outcome: Outcome, detail: &str) {
        self.episodes.push(Episode {
            time_ns: djenner_rt::clock_ns(),
            action: action.to_string(),
            argument: argument.to_string(),
            outcome,
            detail: detail.to_string(),
        });
    }

    fn learn(&mut self, key: String, value: String) {
        self.facts.retain(|f| f.key != key);
        self.facts.push(Fact {
            key,
            value,
            verified: true,
        });
    }

    fn note(&mut self, who: &'static str, text: &str) {
        self.transcript.push((who, text.to_string()));
        if self.transcript.len() > 40 {
            self.transcript.remove(0);
        }
    }
}

struct Worker {
    channel: Handle,
    task: Handle,
    pid: u32,
    next_task: u32,
}

struct Agent {
    pid_hint: String,
    info: MandateInfo,
    caps: AgentCaps,
    ai: Option<Handle>,
    log: Option<Handle>,
    net: Option<Handle>,
    chat_conv: u32,
    task_conv: u32,
    /// Sub-agentul DACP: canalul, handle-ul procesului, PID-ul verificat, numărul sarcinii.
    worker: Option<Worker>,
    memory: Memory,
    task: Option<String>,
    report: Option<String>,
    /// Faptele de mediu au fost verificate în această sesiune.
    discovered: bool,
    /// Serviciul `stocare` (memoria persistentă, ADR-0014); `None` = fără persistență.
    store: Option<Handle>,
    /// Episoadele din sesiunile anterioare (de pe disc): experiență, nu acțiuni ale sesiunii.
    past: Vec<Episode<String>>,
}

fn ip_txt(b: &[u8]) -> String {
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

impl Agent {
    fn ai_call(&mut self, lbl: u32, payload: &[u8]) -> Result<Vec<u8>, String> {
        let h = match self.ai {
            Some(h) => h,
            None => {
                let h = djenner_rt::service_connect(self.caps.directory, "ai").map_err(|e| {
                    if e == ErrorCode::PermissionDenied {
                        "mandatul nu permite accesul la modelul AI (lipsește domeniul „rețea”)"
                            .to_string()
                    } else {
                        format!("serviciul ai nu este disponibil ({})", e.description_ro())
                    }
                })?;
                self.ai = Some(h);
                h
            }
        };
        let mut reply = [0u8; MESSAGE_MAX];
        let m = djenner_rt::call(h, lbl, payload, &mut reply)
            .map_err(|e| format!("serviciul ai nu răspunde ({})", e.description_ro()))?;
        let body = &reply[djenner_rt::abi::ipc::HEADER_SIZE..][..m.payload_len as usize];
        if m.flags.contains(MessageFlags::ERROR) {
            return Err(String::from_utf8_lossy(body).into_owned());
        }
        Ok(body.to_vec())
    }

    fn open_conv(&mut self, system: &str) -> Result<u32, String> {
        let mut p = Vec::from(0u32.to_le_bytes());
        p.extend_from_slice(system.as_bytes());
        let r = self.ai_call(ai::SYSTEM, &p)?;
        Ok(u32::from_le_bytes([r[0], r[1], r[2], r[3]]))
    }

    fn ask(&mut self, conv: u32, max_tokens: u16, mode: u8, text: &str) -> Result<String, String> {
        let mut p = Vec::from(conv.to_le_bytes());
        p.extend_from_slice(&max_tokens.to_le_bytes());
        p.push(mode);
        p.extend_from_slice(text.as_bytes());
        let r = self.ai_call(ai::CHAT, &p)?;
        Ok(String::from_utf8_lossy(&r[4..]).into_owned())
    }

    fn mandate_text(&self) -> String {
        let m = &self.info.mandate;
        let mut domains = String::new();
        for d in djenner_rt::abi::mandate::Domain::ALL {
            if m.scope.contains(d) {
                if !domains.is_empty() {
                    domains.push_str(", ");
                }
                domains.push_str(d.name_ro());
            }
        }
        format!(
            "regim {}, domenii: {domains}; limite: {} acțiuni, {} s, {} MiB, {} procese; delegare: {}",
            if m.mode == Mode::Autonomous {
                "autonom"
            } else {
                "standard"
            },
            m.limits.max_actions,
            m.limits.max_duration_s,
            m.limits.max_memory_mib,
            m.limits.max_processes,
            if self.info.delegation { "da" } else { "nu" }
        )
    }

    fn system_prompt(&self, task_mode: bool) -> String {
        let mut actions = String::new();
        for (a, d) in ai::ACTIONS {
            let _ = writeln!(actions, "- {a}: {d}");
        }
        let regime = if self.info.mandate.mode == Mode::Autonomous {
            "Lucrezi AUTONOM: nu ceri aprobări; dacă o acțiune e refuzată, cauți singur o \
             alternativă permisă; dacă nu există, explici blocajul în raport."
        } else {
            "Lucrezi în regim STANDARD: acțiunile ireversibile așteaptă aprobarea administratorului."
        };
        if task_mode {
            format!(
                "Ești {}, un agent DJENNER OS. Vorbești exclusiv limba română. Mandatul tău \
                 (fixat de administrator, nu îl poți schimba): {}. {regime}\n\
                 Poți folosi DOAR aceste acțiuni, una pe pas:\n{actions}\
                 Fapte verificate despre mediu: {}.\n\
                 Kernelul verifică fiecare acțiune și îți dă rezultatul real. Nu inventa \
                 rezultate și nici nume de servere: folosește doar faptele verificate și ce îți \
                 raportează kernelul. Răspunzi DOAR cu JSON \
                 {{\"gand\": ..., \"actiune\": ..., \"argument\": ...}}. Când sarcina e \
                 terminată (sau blocată), alegi „gata” cu raportul final în argument.",
                self.pid_hint,
                self.mandate_text(),
                self.facts_text()
            )
        } else {
            format!(
                "Ești {}, un agent DJENNER OS care discută cu administratorul. Vorbești exclusiv \
                 limba română, scurt și clar. Mandatul tău: {}. Nu pretinzi că ai executat \
                 acțiuni: acțiunile reale apar doar în istoricul de mai jos.\nIstoric real: {}",
                self.pid_hint,
                self.mandate_text(),
                self.history_text(6)
            ) + &self.past_text()
        }
    }

    fn facts_text(&self) -> String {
        let mut t = String::new();
        for f in &self.memory.facts {
            if !t.is_empty() {
                t.push_str("; ");
            }
            let _ = write!(t, "{} = {}", f.key, f.value);
            if !f.verified {
                t.push_str(" (din memoria persistentă, neconfirmat în această sesiune)");
            }
        }
        if t.is_empty() {
            t.push_str("niciunul încă");
        }
        t
    }

    /// Faptele de mediu verificate la pornire (memoria semantică): serverul modelului.
    fn discover(&mut self) {
        if let Ok(b) = self.ai_call(ai::STATUS, &[]) {
            self.discovered = true;
            let s = String::from_utf8_lossy(&b).into_owned();
            if let Some(server) = s.split("server ").nth(1).and_then(|r| r.split(' ').next()) {
                let host = server.split(':').next().unwrap_or(server).to_string();
                self.learn(
                    "numele exact în rețea al serverului llm (de folosit la ping/dns)".to_string(),
                    format!("„{host}”"),
                );
            }
        }
    }

    fn history_text(&self, last: usize) -> String {
        let mut t = String::new();
        let skip = self.memory.episodes.len().saturating_sub(last);
        for e in &self.memory.episodes[skip..] {
            let _ = write!(
                t,
                "[{} „{}” → {}: {}] ",
                e.action,
                e.argument,
                e.outcome.ro(),
                e.detail
            );
        }
        if t.is_empty() {
            t.push_str("nicio acțiune executată încă");
        }
        t
    }

    fn connect(&self, name: &str) -> Result<Handle, ErrorCode> {
        djenner_rt::service_connect(self.caps.directory, name)
    }

    fn net_call(&mut self, lbl: u32, payload: &[u8]) -> Result<Vec<u8>, (Outcome, String)> {
        let h = match self.net {
            Some(h) => h,
            None => {
                let h = self.connect("retea").map_err(|e| refused(e, "rețeaua"))?;
                self.net = Some(h);
                h
            }
        };
        let mut reply = [0u8; MESSAGE_MAX];
        let m = djenner_rt::call(h, lbl, payload, &mut reply)
            .map_err(|e| (Outcome::Failed, e.description_ro().to_string()))?;
        let body = &reply[djenner_rt::abi::ipc::HEADER_SIZE..][..m.payload_len as usize];
        if m.flags.contains(MessageFlags::ERROR) {
            return Err((Outcome::Failed, String::from_utf8_lossy(body).into_owned()));
        }
        Ok(body.to_vec())
    }

    fn resolve(&mut self, target: &str) -> Result<[u8; 4], (Outcome, String)> {
        if let Some(ip) = net::parse_ipv4(target) {
            return Ok(ip);
        }
        let b = match self.net_call(net::DNS, target.trim().as_bytes()) {
            Ok(b) => b,
            Err(e) => {
                self.learn(
                    format!("„{}” există în rețea", target.trim()),
                    "nu".to_string(),
                );
                return Err(e);
            }
        };
        let ip: [u8; 4] = b
            .get(..4)
            .and_then(|x| x.try_into().ok())
            .ok_or((Outcome::Failed, "răspuns DNS invalid".to_string()))?;
        self.memory
            .learn(format!("adresa {}", target.trim()), ip_txt(&ip));
        Ok(ip)
    }

    /// Motorul de execuție: o acțiune → rezultatul real (de la kernel / servicii).
    fn execute(&mut self, action: &str, arg: &str) -> (Outcome, String) {
        let r: Result<String, (Outcome, String)> = match action {
            "mandat" => djenner_rt::mandate_query()
                .map(|q| {
                    format!(
                        "{} acțiuni din {}, {} s din {}, {} MiB, {} procese",
                        q.usage.actions,
                        q.mandate.limits.max_actions,
                        q.usage.elapsed_s,
                        q.mandate.limits.max_duration_s,
                        q.usage.memory_mib,
                        q.usage.processes
                    )
                })
                .map_err(|e| refused(e, "mandatul")),
            "stare_sistem" => match self.caps.sysinfo {
                None => Err((
                    Outcome::Refused,
                    "mandatul nu include domeniul „servicii” (nu am capabilitatea statisticilor)"
                        .to_string(),
                )),
                Some(h) => djenner_rt::system_info(h)
                    .map(|s| {
                        format!(
                            "funcționează de {} s, memorie liberă {} MiB din {}, {} procese",
                            s.uptime_ns / 1_000_000_000,
                            s.free_frames * 4 / 1024,
                            s.total_frames * 4 / 1024,
                            s.processes
                        )
                    })
                    .map_err(|e| refused(e, "statisticile")),
            },
            "jurnal" => {
                let h = match self.log {
                    Some(h) => Ok(h),
                    None => self.connect("log").map_err(|e| refused(e, "serviciul log")),
                };
                h.and_then(|h| {
                    self.log = Some(h);
                    let mut reply = [0u8; MESSAGE_MAX];
                    let text = format!("[{}] {}", self.pid_hint, arg.trim());
                    djenner_rt::call(h, LOG_WRITE, text.as_bytes(), &mut reply)
                        .map(|_| "scris în jurnal".to_string())
                        .map_err(|e| refused(e, "jurnalul"))
                })
            }
            "memorie" => {
                let kib: u64 = arg
                    .trim()
                    .trim_end_matches(|c: char| !c.is_ascii_digit())
                    .parse()
                    .unwrap_or(64)
                    .clamp(4, 64 * 1024);
                djenner_rt::memory_map(0, kib * 1024, true)
                    .map(|a| {
                        let _ = djenner_rt::memory_unmap(a, kib * 1024);
                        format!("{kib} KiB alocați și eliberați")
                    })
                    .map_err(|e| refused(e, "memoria"))
            }
            "ping" => self.resolve(arg).and_then(|ip| {
                let mut p = Vec::from(ip);
                p.extend_from_slice(&2000u32.to_le_bytes());
                let b = self.net_call(net::PING, &p)?;
                let us = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                self.learn(
                    format!("„{}” răspunde la ping", arg.trim()),
                    "da".to_string(),
                );
                Ok(format!(
                    "{} ({}) a răspuns în {}.{:03} ms",
                    arg.trim(),
                    ip_txt(&ip),
                    us / 1000,
                    us % 1000
                ))
            }),
            "dns" => self
                .resolve(arg)
                .map(|ip| format!("{} → {}", arg.trim(), ip_txt(&ip))),
            "delega" => self.delegate(arg),
            "opreste_subagent" => match self.worker.take() {
                None => Err((Outcome::Failed, "nu am niciun sub-agent pornit".to_string())),
                Some(w) => {
                    let r = djenner_rt::process_terminate(w.task);
                    let _ = djenner_rt::handle_close(w.channel);
                    r.map(|()| format!("sub-agentul #{} a fost oprit", w.pid))
                        .map_err(|e| refused(e, "oprirea sub-agentului"))
                }
            },
            _ => Err((
                Outcome::Proposed,
                "acțiune necunoscută: neexecutată".to_string(),
            )),
        };
        match r {
            Ok(d) => (Outcome::Done, d),
            Err((o, d)) => (o, d),
        }
    }

    /// Planificatorul: pași propuși de model, executați de runtime, verificați de kernel.
    fn run_task(&mut self, task: &str) {
        self.task = Some(task.to_string());
        self.report = None;
        djenner_rt::logf!("{}: sarcină primită — {task}", self.pid_hint);
        if !self.discovered {
            self.discover();
        }
        let system = self.system_prompt(true);
        if self.task_conv != 0 {
            let _ = self.ai_call(ai::CLOSE, &self.task_conv.to_le_bytes());
        }
        self.task_conv = match self.open_conv(&system) {
            Ok(c) => c,
            Err(e) => return self.blocked(&e),
        };
        let mut prompt = format!(
            "Sarcina de la administrator: {task}\nFapte verificate (folosește-le exact): {}.\n\
             Rețeaua e izolată: nu există internet.{} Alege primul pas.",
            self.facts_text(),
            self.past_text()
        );
        let mut model_report = String::new();
        let mut repeats = 0;
        let mut last = String::new();
        for step in 1..=MAX_STEPS {
            let raw = match self.ask(self.task_conv, 200, ai::MODE_STEP, &prompt) {
                Ok(r) => r,
                Err(e) => {
                    // O singură reîncercare la eroarea de comunicare cu modelul.
                    djenner_rt::logf!(
                        "{}: pasul {step} — modelul nu a răspuns ({e}); reîncerc",
                        self.pid_hint
                    );
                    match self.ask(self.task_conv, 200, ai::MODE_STEP, &prompt) {
                        Ok(r) => r,
                        Err(e) => return self.blocked(&e),
                    }
                }
            };
            let v: serde_json::Value = serde_json::from_str(&raw).unwrap_or_default();
            let action = v["actiune"].as_str().unwrap_or("").to_string();
            let arg = v["argument"]
                .as_str()
                .unwrap_or("")
                .trim()
                .trim_end_matches('.')
                .to_string();
            let thought = v["gand"].as_str().unwrap_or("").to_string();
            djenner_rt::logf!(
                "{}: pasul {step} — modelul propune „{action}” ({arg}); gând: {thought}",
                self.pid_hint
            );
            if action == "gata" {
                model_report = arg;
                break;
            }
            if !ai::is_action(&action) {
                self.record(
                    &action,
                    &arg,
                    Outcome::Proposed,
                    "răspuns invalid de la model",
                );
                prompt = "Răspunsul tău nu a fost un JSON valid cu o acțiune cunoscută. Încearcă din nou.".to_string();
                continue;
            }
            let key = format!("{action}|{arg}");
            repeats = if key == last { repeats + 1 } else { 0 };
            last = key;
            if repeats >= 2 {
                self.record(
                    &action,
                    &arg,
                    Outcome::Proposed,
                    "repetare oprită de runtime",
                );
                prompt = "Ai repetat aceeași acțiune de 3 ori. Alege altă acțiune sau „gata”."
                    .to_string();
                continue;
            }
            let (outcome, detail) = self.execute(&action, &arg);
            djenner_rt::logf!(
                "{}: pasul {step} — „{action}” {}: {detail}",
                self.pid_hint,
                outcome.ro()
            );
            self.record(&action, &arg, outcome, &detail);
            // Pauză de urgență / chat: administratorul poate interveni între pași.
            self.serve_chat(false);
            prompt = if outcome == Outcome::Done {
                format!(
                    "Rezultatul real al acțiunii „{action}”: {} — {detail}. Alege pasul \
                     următor sau „gata” cu raportul final.",
                    outcome.ro()
                )
            } else {
                format!(
                    "Rezultatul real al acțiunii „{action}”: {} — {detail}. Lucrezi autonom: \
                     încearcă o alternativă (alt argument din faptele verificate sau altă \
                     acțiune) înainte de „gata”. Fapte verificate: {}.",
                    outcome.ro(),
                    self.facts_text()
                )
            };
        }
        if model_report.is_empty() {
            model_report = "modelul nu a încheiat sarcina în limita de pași".to_string();
        }
        let report = self.compose_report(task, &model_report);
        djenner_rt::log(&report);
        if let Some(h) = self.log_handle() {
            let mut reply = [0u8; MESSAGE_MAX];
            let short: String = report.chars().take(900).collect();
            let _ = djenner_rt::call(h, LOG_WRITE, short.as_bytes(), &mut reply);
        }
        self.save_report(&report);
        self.report = Some(report);
    }

    fn log_handle(&mut self) -> Option<Handle> {
        if self.log.is_none() {
            self.log = self.connect("log").ok();
        }
        self.log
    }

    /// Raportul: acțiunile executate efectiv (rezultatul kernelului), separat de textul modelului.
    fn compose_report(&self, task: &str, model_report: &str) -> String {
        let mut r = format!(
            "RAPORT ({}, {}): sarcina „{task}”.\nAcțiuni executate efectiv (verificate de kernel):",
            self.pid_hint,
            if self.info.mandate.mode == Mode::Autonomous {
                "regim autonom"
            } else {
                "regim standard"
            }
        );
        let mut n = 0;
        for e in &self.memory.episodes {
            if e.outcome == Outcome::Done {
                n += 1;
                let _ = write!(r, "\n  {n}. {} „{}” → {}", e.action, e.argument, e.detail);
            }
        }
        if n == 0 {
            r.push_str(" niciuna");
        }
        let other: Vec<_> = self
            .memory
            .episodes
            .iter()
            .filter(|e| e.outcome != Outcome::Done)
            .collect();
        if !other.is_empty() {
            r.push_str("\nNeexecutate:");
            for e in other {
                let _ = write!(
                    r,
                    "\n  - {} „{}”: {} ({})",
                    e.action,
                    e.argument,
                    e.outcome.ro(),
                    e.detail
                );
            }
        }
        let _ = write!(
            r,
            "\nRaportul modelului (text generat, nu acțiuni): {model_report}"
        );
        r.push_str(&self.claims_warning(model_report));
        r
    }

    /// Acțiunile pe care textul modelului le pretinde (numele acțiunii + „execut”/„realizat”/
    /// „delegat”) fără ca ele să apară executate în memoria runtime-ului.
    fn claims_warning(&self, text: &str) -> String {
        let t = text.to_lowercase();
        let claims_done = [
            "execut",
            "realizat",
            "delegat",
            "alocat",
            "verificat",
            "făcut",
        ]
        .iter()
        .any(|w| t.contains(w));
        if !claims_done {
            return String::new();
        }
        let mut false_claims = Vec::new();
        for (a, _) in ai::ACTIONS {
            // `mandat` (citire, cuvânt omniprezent) și `gata` nu sunt verificate.
            if a == "gata" || a == "mandat" || !t.contains(a) {
                continue;
            }
            // O sub-sarcină delegată și executată de sub-agent contează ca făcută.
            let done = self.memory.episodes.iter().any(|e| {
                e.outcome == Outcome::Done
                    && (e.action == a || (e.action == "delega" && e.argument.contains(a)))
            });
            if !done {
                false_claims.push(a);
            }
        }
        if false_claims.is_empty() {
            return String::new();
        }
        djenner_rt::logf!(
            "{}: textul modelului pretinde acțiuni neexecutate: {}",
            self.pid_hint,
            false_claims.join(", ")
        );
        format!(
            "\nATENȚIE (verificare runtime): textul modelului menționează ca făcute acțiuni care \
             NU apar în istoricul real: {}. Doar istoricul arată ce s-a executat.",
            false_claims.join(", ")
        )
    }

    fn blocked(&mut self, why: &str) {
        let r = format!(
            "RAPORT DE BLOCAJ ({}): nu pot lucra la sarcină — {why}. Ce ar rezolva: un mandat cu \
             domeniul „rețea” și modelul local pornit (docker compose up -d llm).",
            self.pid_hint
        );
        djenner_rt::log(&r);
        self.save_report(&r);
        self.report = Some(r);
    }

    /// Răspunde la mesajele administratorului. `idle` = agentul nu are altceva de făcut.
    fn serve_chat(&mut self, idle: bool) {
        let Ok(Some(m)) = djenner_rt::chat_poll(self.caps.chat) else {
            if idle {
                djenner_rt::sleep_ns(100_000_000);
            }
            return;
        };
        let text = m.text().trim().to_string();
        self.note("administrator", &text);
        let answer = if let Some(t) = text.strip_prefix("/sarcina") {
            let t = t.trim().to_string();
            if t.is_empty() {
                "Folosire: /sarcina <ce trebuie să fac>".to_string()
            } else {
                let _ =
                    m.answer("Am primit sarcina; lucrez la ea (urmăriți cu jurnal / urmareste).");
                self.run_task(&t);
                return;
            }
        } else if text == "/istoric" {
            let mut t = format!("Istoricul real ({} episoade):", self.memory.episodes.len());
            for e in &self.memory.episodes {
                let _ = write!(
                    t,
                    "\n- {} „{}” → {}: {}",
                    e.action,
                    e.argument,
                    e.outcome.ro(),
                    e.detail
                );
            }
            if !self.memory.facts.is_empty() {
                t.push_str("\nFapte verificate:");
                for f in &self.memory.facts {
                    let _ = write!(t, "\n- {} = {}", f.key, f.value);
                }
            }
            if !self.past.is_empty() {
                let _ = write!(
                    t,
                    "\nDin sesiunile anterioare (memorie persistentă, {} episoade; ultimele 10):",
                    self.past.len()
                );
                for e in self.past.iter().rev().take(10).rev() {
                    let _ = write!(
                        t,
                        "\n- {} „{}” → {}: {}",
                        e.action,
                        e.argument,
                        e.outcome.ro(),
                        e.detail
                    );
                }
            }
            if let Some(r) = &self.report {
                let _ = write!(t, "\nUltimul raport:\n{r}");
            }
            t
        } else if text == "/conversatie" {
            let mut t = String::from("Conversația:");
            for (who, s) in &self.memory.transcript {
                let _ = write!(t, "\n{who}: {s}");
            }
            t
        } else if let Some(r) = self.file_command(&text) {
            r
        } else if text == "/inchide" {
            if self.chat_conv != 0 {
                let _ = self.ai_call(ai::CLOSE, &self.chat_conv.to_le_bytes());
                self.chat_conv = 0;
            }
            self.memory.transcript.clear();
            let _ = self.store_put(learn::FILE_CONVERSATION, b"", false);
            "Conversația a fost închisă; contextul a fost șters.".to_string()
        } else {
            self.converse(&text)
        };
        self.note("agent", &answer);
        let _ = m.answer(&answer);
    }

    /// Conversație liberă: răspunsul vine de la model (text generat, nu acțiune).
    fn converse(&mut self, text: &str) -> String {
        if self.chat_conv == 0 {
            let system = self.system_prompt(false);
            match self.open_conv(&system) {
                Ok(c) => self.chat_conv = c,
                Err(e) => return format!("Nu pot vorbi cu modelul: {e}"),
            }
        }
        let conv = self.chat_conv;
        match self.ask(conv, 220, ai::MODE_TEXT, text) {
            Ok(r) => {
                let warning = self.claims_warning(&r);
                format!("[model] {r}{warning}")
            }
            Err(e) => format!("Nu pot vorbi cu modelul: {e}"),
        }
    }
}

// ---------------------------------------------------------------- memoria persistentă (ADR-0014)

/// Cât se citește dintr-un fișier de memorie (ultima parte, dacă e mai mare).
const RESTORE_MAX: usize = 64 * 1024;

impl Agent {
    fn store_call(&mut self, lbl: u32, payload: &[u8]) -> Result<Vec<u8>, String> {
        let h = self.store.ok_or("fără memorie persistentă")?;
        let mut reply = [0u8; MESSAGE_MAX];
        let m = djenner_rt::call(h, lbl, payload, &mut reply)
            .map_err(|e| format!("serviciul stocare nu răspunde ({})", e.description_ro()))?;
        let body = &reply[djenner_rt::abi::ipc::HEADER_SIZE..][..m.payload_len as usize];
        if m.flags.contains(MessageFlags::ERROR) {
            return Err(String::from_utf8_lossy(body).into_owned());
        }
        Ok(body.to_vec())
    }

    /// Scrie (sau adaugă la) un fișier al agentului, în bucăți; atomic la ultima bucată.
    fn store_put(&mut self, name: &str, data: &[u8], append: bool) -> Result<(), String> {
        if self.store.is_none() {
            return Ok(());
        }
        let room = djenner_rt::abi::ipc::PAYLOAD_MAX - 2 - name.len();
        let chunks: Vec<&[u8]> = if data.is_empty() {
            alloc::vec![data]
        } else {
            data.chunks(room).collect()
        };
        let last = chunks.len() - 1;
        for (i, c) in chunks.into_iter().enumerate() {
            let mut flags = 0;
            if i == 0 {
                flags |= store::PUT_FIRST;
                if append {
                    flags |= store::PUT_APPEND;
                }
            }
            if i == last {
                flags |= store::PUT_LAST;
            }
            let mut p = Vec::with_capacity(2 + name.len() + c.len());
            p.push(flags);
            p.push(name.len() as u8);
            p.extend_from_slice(name.as_bytes());
            p.extend_from_slice(c);
            self.store_call(store::PUT, &p)?;
        }
        Ok(())
    }

    /// Citește un fișier al agentului (cel mult ultimii [`RESTORE_MAX`] octeți).
    fn store_get(&mut self, name: &str) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let mut off = 0usize;
        let mut total = usize::MAX;
        let mut first = true;
        while off < total {
            let mut p = Vec::from((off as u32).to_le_bytes());
            p.extend_from_slice(&4000u16.to_le_bytes());
            p.push(name.len() as u8);
            p.extend_from_slice(name.as_bytes());
            let r = self.store_call(store::GET, &p)?;
            if r.len() < 4 {
                return Err("răspuns invalid de la stocare".into());
            }
            total = u32::from_le_bytes([r[0], r[1], r[2], r[3]]) as usize;
            if first && total > RESTORE_MAX {
                // Doar ultima parte; prima linie (probabil trunchiată) e respinsă la decodare.
                first = false;
                off = total - RESTORE_MAX;
                continue;
            }
            first = false;
            if r.len() == 4 {
                break;
            }
            off += r.len() - 4;
            out.extend_from_slice(&r[4..]);
        }
        Ok(out)
    }

    /// La pornire: conectarea la stocare și recuperarea contextului.
    fn restore(&mut self) {
        match self.connect("stocare") {
            Ok(h) => self.store = Some(h),
            Err(ErrorCode::PermissionDenied) => {
                djenner_rt::log(
                    "agent_ai: fără memorie persistentă — mandatul nu are domeniul „spațiul de lucru”",
                );
                return;
            }
            Err(e) => {
                djenner_rt::logf!(
                    "agent_ai: fără memorie persistentă — serviciul stocare indisponibil ({})",
                    e.description_ro()
                );
                return;
            }
        }
        // Kernelul leagă procesul de spațiul lui imediat după pornire (`BIND`); dacă agentul
        // ajunge la stocare înaintea acelui mesaj, reîncearcă scurt.
        let mut episodes = self.store_get(learn::FILE_EPISODES);
        for _ in 0..20 {
            match &episodes {
                Err(e) if e.contains("nu are spațiu de stocare") => {
                    djenner_rt::sleep_ns(50_000_000);
                    episodes = self.store_get(learn::FILE_EPISODES);
                }
                _ => break,
            }
        }
        if let Err(e) = &episodes
            && !e.contains("nu există")
        {
            djenner_rt::logf!("agent_ai: memoria persistentă nu este disponibilă: {e}");
            self.store = None;
            return;
        }
        let facts = self.store_get(learn::FILE_FACTS);
        let conv = self.store_get(learn::FILE_CONVERSATION);
        let report = self.store_get(learn::FILE_REPORT);
        let text = |r: Result<Vec<u8>, String>| {
            r.map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default()
        };
        let (episodes, facts, conv, report) =
            (text(episodes), text(facts), text(conv), text(report));
        let mut lines_e = 0;
        for l in episodes.lines() {
            if let Some(Stored::Episode(a, arg, o, d)) = learn::parse(l) {
                lines_e += 1;
                self.past.push(Episode {
                    time_ns: 0,
                    action: a.to_string(),
                    argument: arg.to_string(),
                    outcome: o,
                    detail: d.to_string(),
                });
            }
        }
        let drop = self.past.len().saturating_sub(learn::KEEP_EPISODES);
        self.past.drain(..drop);
        for l in facts.lines() {
            if let Some(Stored::Fact(k, v)) = learn::parse(l)
                && self.memory.facts.len() < learn::KEEP_FACTS
            {
                self.memory.facts.push(Fact {
                    key: k.to_string(),
                    value: v.to_string(),
                    verified: false,
                });
            }
        }
        for l in conv.lines() {
            if let Some(Stored::Line(who, t)) = learn::parse(l) {
                let who = if who == "administrator" {
                    "administrator"
                } else {
                    "agent"
                };
                self.memory.transcript.push((who, t.to_string()));
            }
        }
        let n = self.memory.transcript.len();
        self.memory
            .transcript
            .drain(..n.saturating_sub(learn::KEEP_LINES));
        if !report.trim().is_empty() {
            self.report = Some(report);
        }
        // Compactare: fișierele păstrează doar ultimele înregistrări.
        if lines_e > learn::KEEP_EPISODES {
            let mut all = String::new();
            for e in &self.past {
                let _ =
                    learn::write_episode(&mut all, &e.action, &e.argument, e.outcome, &e.detail);
            }
            let _ = self.store_put(learn::FILE_EPISODES, all.as_bytes(), false);
        }
        if n > learn::KEEP_LINES {
            let mut all = String::new();
            for (who, t) in &self.memory.transcript {
                let _ = learn::write_line(&mut all, who, t);
            }
            let _ = self.store_put(learn::FILE_CONVERSATION, all.as_bytes(), false);
        }
        if self.past.is_empty() && self.memory.facts.is_empty() && self.memory.transcript.is_empty()
        {
            djenner_rt::log(
                "agent_ai: memorie persistentă goală (prima pornire a acestei identități)",
            );
        } else {
            djenner_rt::logf!(
                "agent_ai: memorie recuperată după repornire: {} episoade, {} fapte, {} replici, ultimul raport: {}",
                self.past.len(),
                self.memory.facts.len(),
                self.memory.transcript.len(),
                if self.report.is_some() { "da" } else { "nu" }
            );
        }
    }

    /// Episoadele anterioare, pentru instrucțiunile modelului (experiență, nu acțiuni noi).
    fn past_text(&self) -> String {
        if self.past.is_empty() {
            return String::new();
        }
        let mut t = String::from(
            "\nExperiență din sesiunile anterioare (rezultate reale, memorie persistentă; \
             NU sunt acțiuni ale sesiunii curente): ",
        );
        for e in self.past.iter().rev().take(6).rev() {
            let _ = write!(
                t,
                "[{} „{}” → {}: {}] ",
                e.action,
                e.argument,
                e.outcome.ro(),
                e.detail
            );
        }
        t
    }

    fn record(&mut self, action: &str, argument: &str, outcome: Outcome, detail: &str) {
        self.memory.record(action, argument, outcome, detail);
        let mut line = String::new();
        let _ = learn::write_episode(&mut line, action, argument, outcome, detail);
        if let Err(e) = self.store_put(learn::FILE_EPISODES, line.as_bytes(), true) {
            djenner_rt::logf!("agent_ai: episodul nu a putut fi salvat: {e}");
        }
    }

    fn learn(&mut self, key: String, value: String) {
        self.memory.learn(key, value);
        let mut all = String::new();
        for f in &self.memory.facts {
            let _ = learn::write_fact(&mut all, &f.key, &f.value);
        }
        let _ = self.store_put(learn::FILE_FACTS, all.as_bytes(), false);
    }

    fn note(&mut self, who: &'static str, text: &str) {
        self.memory.note(who, text);
        let mut line = String::new();
        let _ = learn::write_line(&mut line, who, text);
        let _ = self.store_put(learn::FILE_CONVERSATION, line.as_bytes(), true);
    }

    /// Comenzile administratorului pentru fișierele agentului (nu acțiuni ale modelului:
    /// modelul nu poate scrie, șterge sau partaja fișiere).
    fn file_command(&mut self, text: &str) -> Option<String> {
        let mut w = text.splitn(3, ' ');
        let cmd = w.next()?;
        let (a, b) = (w.next().unwrap_or(""), w.next().unwrap_or("").trim());
        if !matches!(
            cmd,
            "/fisiere"
                | "/citeste"
                | "/scrie"
                | "/sterge"
                | "/partajeaza"
                | "/retrage"
                | "/citeste_partajat"
        ) {
            return None;
        }
        if self.store.is_none() {
            return Some("Nu am memorie persistentă (serviciul stocare sau domeniul „spațiul de lucru” lipsește).".into());
        }
        let short = |p: &mut Vec<u8>, s: &str| {
            p.push(s.len().min(255) as u8);
            p.extend_from_slice(&s.as_bytes()[..s.len().min(255)]);
        };
        let r = match cmd {
            "/fisiere" => self.store_call(store::LIST, &[]).map(|b| {
                let t = String::from_utf8_lossy(&b).replace('\t', "  ");
                if t.trim().is_empty() {
                    "Niciun fișier.".to_string()
                } else {
                    format!("Fișierele mele:\n{t}")
                }
            }),
            "/citeste" if !a.is_empty() => self.store_get(a).map(|b| {
                let t: String = String::from_utf8_lossy(&b).chars().take(1500).collect();
                format!("{a} ({} octeți):\n{t}", b.len())
            }),
            "/scrie" if !a.is_empty() => self
                .store_put(a, b.as_bytes(), false)
                .map(|()| format!("Am scris {} octeți în {a}.", b.len())),
            "/sterge" if !a.is_empty() => self
                .store_call(store::DELETE, a.as_bytes())
                .map(|_| format!("Am șters {a}.")),
            "/partajeaza" | "/retrage" if !a.is_empty() && !b.is_empty() => {
                let mut p = alloc::vec![u8::from(cmd == "/partajeaza")];
                short(&mut p, a);
                p.extend_from_slice(b.as_bytes());
                self.store_call(store::SHARE, &p)
                    .map(|r| String::from_utf8_lossy(&r).into_owned())
            }
            "/citeste_partajat" if !a.is_empty() && !b.is_empty() => {
                let mut p = Vec::from(0u32.to_le_bytes());
                p.extend_from_slice(&4000u16.to_le_bytes());
                short(&mut p, a);
                short(&mut p, b);
                self.store_call(store::GET_SHARED, &p).map(|r| {
                    let t: String = String::from_utf8_lossy(r.get(4..).unwrap_or(&[]))
                        .chars()
                        .take(1500)
                        .collect();
                    format!("{b} (partajat de agentul {a}):\n{t}")
                })
            }
            _ => Ok(
                "Folosire: /fisiere · /citeste <fișier> · /scrie <fișier> <text> · /sterge <fișier> · \
                     /partajeaza <fișier> <agent> · /retrage <fișier> <agent> · \
                     /citeste_partajat <agent> <fișier>"
                    .to_string(),
            ),
        };
        Some(match r {
            Ok(t) => t,
            Err(e) => format!("Stocarea a refuzat: {e}"),
        })
    }

    fn save_report(&mut self, report: &str) {
        let short: String = report.chars().take(3000).collect();
        let _ = self.store_put(learn::FILE_REPORT, short.as_bytes(), false);
    }
}

impl Agent {
    /// Un apel DACP către sub-agent; verifică identitatea (PID pus de kernel) și antetul.
    fn dacp_call(
        &mut self,
        kind: dacp::Kind,
        content: &str,
    ) -> Result<(u8, String), (Outcome, String)> {
        let w = self
            .worker
            .as_mut()
            .ok_or((Outcome::Failed, "nu am sub-agent".to_string()))?;
        w.next_task += 1;
        let id = w.next_task;
        let mut out = [0u8; dacp::Header::SIZE + dacp::MAX_CONTENT];
        let n = dacp::encode(kind, id, 0, content, &mut out);
        let mut reply = [0u8; MESSAGE_MAX];
        let m = djenner_rt::call(w.channel, dacp::LABEL, &out[..n], &mut reply).map_err(|e| {
            (
                Outcome::Failed,
                format!("sub-agentul nu răspunde ({})", e.description_ro()),
            )
        })?;
        if w.pid != 0 && m.sender != w.pid {
            return Err((
                Outcome::Refused,
                format!("răspuns de la procesul {}, nu de la sub-agent", m.sender),
            ));
        }
        w.pid = m.sender;
        let body = &reply[djenner_rt::abi::ipc::HEADER_SIZE..][..m.payload_len as usize];
        let (h, text) = dacp::decode(body)
            .map_err(|_| (Outcome::Failed, "răspuns DACP invalid".to_string()))?;
        if h.kind != dacp::Kind::Result || h.task != id {
            return Err((
                Outcome::Failed,
                "răspuns DACP necorelat cu sarcina".to_string(),
            ));
        }
        Ok((h.status, text.to_string()))
    }

    /// Pornește sub-agentul DACP sub un sub-mandat mai restrâns și îl verifică.
    fn spawn_worker(&mut self) -> Result<(), (Outcome, String)> {
        let f = self.caps.factory.ok_or((
            Outcome::Refused,
            "mandatul nu permite delegarea (nu am fabrica de procese)".to_string(),
        ))?;
        let q = djenner_rt::mandate_query().map_err(|e| refused(e, "mandatul"))?;
        let p = q.mandate;
        let child = Mandate {
            mode: p.mode,
            scope: if p.scope.contains(Domain::Workspace) {
                Scope::of(&[Domain::Workspace])
            } else {
                Scope::EMPTY
            },
            irreversible: Scope::EMPTY,
            limits: Limits {
                max_actions: 20.min(p.limits.max_actions.saturating_sub(q.usage.actions)),
                max_duration_s: 120.min(p.limits.max_duration_s.saturating_sub(q.usage.elapsed_s)),
                max_memory_mib: 2,
                max_processes: 1,
            },
        };
        let (mine, theirs) =
            djenner_rt::channel_create().map_err(|e| refused(e, "canalul DACP"))?;
        let task = match djenner_rt::process_create(f, "agent_lucrator", &[theirs], Some(&child)) {
            Ok(t) => t,
            Err(e) => {
                let _ = djenner_rt::handle_close(mine);
                let _ = djenner_rt::handle_close(theirs);
                return Err(refused(e, "pornirea sub-agentului (delegarea)"));
            }
        };
        self.worker = Some(Worker {
            channel: mine,
            task,
            pid: 0,
            next_task: 0,
        });
        // Descoperire: sub-agentul raportează mandatul văzut de kernel; trebuie să fie
        // exact sub-mandatul delegat (deci nu mai larg decât al nostru).
        let r = self.dacp_call(dacp::Kind::Discover, "");
        let verified = match &r {
            Ok((0, c)) => {
                let num = |k: &str| dacp::field(c, k).and_then(|v| v.parse::<u64>().ok());
                num("domenii") == Some(u64::from(child.scope.bits()))
                    && num("mib") == Some(u64::from(child.limits.max_memory_mib))
                    && num("actiuni_max") == Some(u64::from(child.limits.max_actions))
                    && dacp::field(c, "delegare") == Some("nu")
            }
            _ => false,
        };
        let pid = self.worker.as_ref().map_or(0, |w| w.pid);
        if !verified {
            if let Some(w) = self.worker.take() {
                let _ = djenner_rt::process_terminate(w.task);
                let _ = djenner_rt::handle_close(w.channel);
            }
            return Err((
                Outcome::Failed,
                "sub-agentul nu a confirmat sub-mandatul delegat".to_string(),
            ));
        }
        let caps = r.map(|(_, c)| c).unwrap_or_default();
        djenner_rt::logf!(
            "{}: sub-agent DACP #{pid} verificat (identitate de la kernel, sub-mandat confirmat): {caps}",
            self.pid_hint
        );
        self.learn(
            "sub-agentul DACP".to_string(),
            format!(
                "#{pid}, știe: {}",
                dacp::field(&caps, "actiuni").unwrap_or("?")
            ),
        );
        Ok(())
    }

    /// Acțiunea `delega`: sub-sarcina e trimisă prin DACP; rezultatul vine de la sub-agent,
    /// care a fost verificat de kernel față de sub-mandatul lui.
    fn delegate(&mut self, arg: &str) -> Result<String, (Outcome, String)> {
        if self.worker.is_none() {
            self.spawn_worker()?;
        }
        let (status, text) = self.dacp_call(dacp::Kind::Task, arg.trim())?;
        let pid = self.worker.as_ref().map_or(0, |w| w.pid);
        match status {
            0 => Ok(format!("sub-agentul #{pid} (DACP): {text}")),
            s => {
                let e = ErrorCode::from_raw(u32::from(s));
                let o = if e == Some(ErrorCode::PermissionDenied) || e == Some(ErrorCode::NoMemory)
                {
                    Outcome::Refused
                } else {
                    Outcome::Failed
                };
                Err((
                    o,
                    format!(
                        "sub-agentul #{pid} (DACP): {text} ({})",
                        e.map_or("cod necunoscut", ErrorCode::description_ro)
                    ),
                ))
            }
        }
    }
}

/// Un refuz al kernelului (mandat / capabilitate) sau un eșec, cu explicația în română.
fn refused(e: ErrorCode, what: &str) -> (Outcome, String) {
    match e {
        ErrorCode::PermissionDenied | ErrorCode::InvalidHandle => (
            Outcome::Refused,
            format!(
                "kernelul a refuzat accesul la {what} ({})",
                e.description_ro()
            ),
        ),
        _ => (Outcome::Failed, format!("{what}: {}", e.description_ro())),
    }
}

fn main() -> i64 {
    let Ok(info) = djenner_rt::mandate_query() else {
        djenner_rt::log("agent_ai: pornesc doar sub un mandat");
        return 1;
    };
    if djenner_rt::heap::init(1 << 20).is_err() {
        djenner_rt::log("agent_ai: mandatul nu permite memoria de lucru necesară (1 MiB)");
        return 2;
    }
    let caps = djenner_rt::agent_caps(&info);
    let mut a = Agent {
        pid_hint: "agent_ai".to_string(),
        info,
        caps,
        ai: None,
        log: None,
        net: None,
        chat_conv: 0,
        task_conv: 0,
        worker: None,
        memory: Memory {
            episodes: Vec::new(),
            facts: Vec::new(),
            transcript: Vec::new(),
        },
        task: None,
        report: None,
        discovered: false,
        store: None,
        past: Vec::new(),
    };
    a.restore();
    djenner_rt::logf!(
        "agent_ai: pornit sub mandat ({}); aștept o sarcină",
        a.mandate_text()
    );
    loop {
        a.serve_chat(true);
        // Mandatul oprit sau expirat: kernelul ne oprește; nu e nevoie de altă verificare.
        if a.task.is_none() && djenner_rt::mandate_query().is_err() {
            return 0;
        }
    }
}
