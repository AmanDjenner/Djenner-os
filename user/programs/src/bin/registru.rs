//! Serviciul `registru` (inelul 3, ADR-0016 §3): registrul agenților.
//!
//! Sursa adevărului este kernelul: doar mesajele cu expeditorul 0 înregistrează, actualizează
//! sau elimină agenți. Identitatea (PID, mandat, program, spațiu de stocare, părinte) e
//! stabilită de kernel; un agent nu se poate înregistra singur, nu își poate schimba mandatul
//! și nu poate modifica înregistrarea altui agent. Un agent poate afla doar propria identitate
//! (`WHOAMI`) și agenții activi (`DISCOVER`, fără consumul lor). Consumul AI îl raportează doar
//! gateway-ul (PID comunicat de kernel). Fiecare refuz e scris în jurnalul sistemului și în
//! jurnalul de securitate (tipul „registru refuzat”).
//!
//! Handle 1 = canalul de ascultare; handle 2 = `AuditLog` cu dreptul `APPEND`.
//! Registrul e o vedere, nu o autoritate: drepturile rămân în kernel (capabilități, mandate).
#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use djenner_rt::Handle;
use djenner_rt::abi::ipc::{MESSAGE_MAX, MessageFlags, PAYLOAD_MAX};
use djenner_rt::abi::log::LogLevel;
use djenner_rt::abi::registry::{self as reg, AgentRecord, AgentState};
use djenner_rt::abi::secev::{EventKind, Severity};

djenner_rt::entry!(main);
djenner_rt::global_heap!();

const LISTEN: Handle = 1;
const AUDIT: Handle = 2;
/// Agenți opriți păstrați pentru `GET` / `LIST` (istoric scurt).
const STOPPED_KEEP: usize = 64;

struct Agent {
    pid: u32,
    parent: u32,
    mandate: u64,
    parent_mandate: u64,
    state: AgentState,
    node: u16,
    domains: u32,
    mem_pages: u32,
    cpu_ticks: u64,
    started_ns: u64,
    ai_requests: u32,
    ai_errors: u32,
    ai_tokens: u64,
    ai_ms: u64,
    program: String,
    mandate_name: String,
    namespace: String,
    reason: String,
}

impl Agent {
    fn record(&self, with_usage: bool) -> AgentRecord<'_> {
        AgentRecord {
            pid: self.pid,
            parent: self.parent,
            mandate: self.mandate,
            parent_mandate: self.parent_mandate,
            state: self.state,
            node: self.node,
            domains: self.domains,
            mem_pages: if with_usage { self.mem_pages } else { 0 },
            cpu_ticks: if with_usage { self.cpu_ticks } else { 0 },
            started_ns: self.started_ns,
            ai_requests: if with_usage { self.ai_requests } else { 0 },
            ai_tokens: if with_usage { self.ai_tokens } else { 0 },
            program: &self.program,
            mandate_name: &self.mandate_name,
            namespace: &self.namespace,
        }
    }
}

struct Registry {
    agents: BTreeMap<u32, Agent>,
    stopped: Vec<u32>,
    gateway: u32,
    refused: u64,
    updates: u64,
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(x)
}

fn label_name(l: u32) -> &'static str {
    match l {
        reg::AGENT_UP => "AGENT_UP",
        reg::AGENT_STATE => "AGENT_STATE",
        reg::AGENT_DOWN => "AGENT_DOWN",
        reg::USAGE => "USAGE",
        reg::AI_USAGE => "AI_USAGE",
        reg::CONFIG => "CONFIG",
        reg::REGISTER => "REGISTER",
        reg::LIST => "LIST",
        reg::GET => "GET",
        _ => "necunoscută",
    }
}

impl Registry {
    fn refuse(&mut self, sender: u32, lbl: u32, why: &str) -> String {
        self.refused += 1;
        let msg = format!(
            "registru: cerere refuzată — procesul {sender}, {} ({why})",
            label_name(lbl)
        );
        djenner_rt::log_with(LogLevel::Warn, &msg);
        let _ = djenner_rt::sec_append(
            AUDIT,
            EventKind::RegistryRefused,
            Severity::Medium,
            sender,
            [u64::from(lbl), 0, 0],
            why,
        );
        format!("refuzat: {why}")
    }

    fn handle(&mut self, lbl: u32, sender: u32, p: &[u8]) -> Result<Vec<u8>, String> {
        let kernel = sender == 0;
        match lbl {
            reg::AGENT_UP | reg::AGENT_STATE | reg::AGENT_DOWN | reg::USAGE | reg::CONFIG
                if !kernel =>
            {
                Err(self.refuse(
                    sender,
                    lbl,
                    "doar kernelul înregistrează și actualizează agenți",
                ))
            }
            reg::REGISTER => Err(self.refuse(
                sender,
                lbl,
                "un agent nu se poate înregistra singur; identitatea o stabilește kernelul",
            )),
            reg::LIST | reg::GET if !kernel => Err(self.refuse(
                sender,
                lbl,
                "lista completă și detaliile altor agenți sunt doar pentru consolă",
            )),
            reg::AI_USAGE if kernel || sender != self.gateway || self.gateway == 0 => {
                Err(self.refuse(sender, lbl, "doar gateway-ul AI raportează consumul AI"))
            }
            reg::AGENT_UP => {
                let mut at = 0;
                let r = AgentRecord::decode(p, &mut at).map_err(|_| "înregistrare invalidă")?;
                let fresh = !self.agents.contains_key(&r.pid);
                self.agents.insert(
                    r.pid,
                    Agent {
                        pid: r.pid,
                        parent: r.parent,
                        mandate: r.mandate,
                        parent_mandate: r.parent_mandate,
                        state: r.state,
                        node: r.node,
                        domains: r.domains,
                        mem_pages: r.mem_pages,
                        cpu_ticks: r.cpu_ticks,
                        started_ns: r.started_ns,
                        ai_requests: 0,
                        ai_errors: 0,
                        ai_tokens: 0,
                        ai_ms: 0,
                        program: r.program.into(),
                        mandate_name: r.mandate_name.into(),
                        namespace: r.namespace.into(),
                        reason: String::new(),
                    },
                );
                self.updates += 1;
                if fresh {
                    djenner_rt::log(&format!(
                        "registru: agent {} „{}” (mandat {} „{}”, părinte {}) înregistrat de kernel",
                        r.pid, r.program, r.mandate, r.mandate_name, r.parent
                    ));
                }
                Ok(Vec::new())
            }
            reg::AGENT_STATE => {
                if p.len() < 5 {
                    return Err("cerere trunchiată".into());
                }
                let st = AgentState::from_raw(p[4]).ok_or("stare invalidă")?;
                if let Some(a) = self.agents.get_mut(&u32_at(p, 0)) {
                    a.state = st;
                    self.updates += 1;
                }
                Ok(Vec::new())
            }
            reg::AGENT_DOWN => {
                if p.len() < 4 {
                    return Err("cerere trunchiată".into());
                }
                let pid = u32_at(p, 0);
                if let Some(a) = self.agents.get_mut(&pid) {
                    a.state = AgentState::Stopped;
                    a.reason = String::from_utf8_lossy(&p[4..]).into();
                    self.stopped.push(pid);
                    self.updates += 1;
                }
                while self.stopped.len() > STOPPED_KEEP {
                    let old = self.stopped.remove(0);
                    self.agents.remove(&old);
                }
                Ok(Vec::new())
            }
            reg::USAGE => {
                for c in p.as_chunks::<16>().0 {
                    if let Some(a) = self.agents.get_mut(&u32_at(c, 0)) {
                        a.mem_pages = u32_at(c, 4);
                        a.cpu_ticks = u64_at(c, 8);
                    }
                }
                Ok(Vec::new())
            }
            reg::CONFIG => {
                if p.len() >= 4 {
                    self.gateway = u32_at(p, 0);
                }
                Ok(Vec::new())
            }
            reg::AI_USAGE => {
                if p.len() < 28 {
                    return Err("cerere trunchiată".into());
                }
                if let Some(a) = self.agents.get_mut(&u32_at(p, 0)) {
                    a.ai_requests = u32_at(p, 4);
                    a.ai_errors = u32_at(p, 8);
                    a.ai_tokens = u64_at(p, 12);
                    a.ai_ms = u64_at(p, 20);
                }
                Ok(Vec::new())
            }
            reg::WHOAMI => {
                let a = self
                    .agents
                    .get(&sender)
                    .filter(|a| a.state != AgentState::Stopped)
                    .ok_or_else(|| format!("procesul {sender} nu este un agent înregistrat"))?;
                let mut out = alloc::vec![0u8; 512];
                let mut at = 0;
                a.record(true)
                    .encode(&mut out, &mut at)
                    .map_err(|_| "înregistrare prea mare")?;
                out.truncate(at);
                Ok(out)
            }
            reg::DISCOVER => {
                // Un agent înregistrat poate descoperi agenții activi (identitate, nu consum).
                if !kernel && !self.agents.contains_key(&sender) {
                    return Err(self.refuse(sender, lbl, "doar agenții înregistrați descoperă"));
                }
                let mut out = alloc::vec![0u8; PAYLOAD_MAX];
                let mut at = 1;
                let mut n = 0u8;
                for a in self
                    .agents
                    .values()
                    .filter(|a| a.state != AgentState::Stopped)
                {
                    if n == u8::MAX || a.record(false).encode(&mut out, &mut at).is_err() {
                        break;
                    }
                    n += 1;
                }
                out[0] = n;
                out.truncate(at);
                Ok(out)
            }
            reg::GET => {
                if p.len() < 4 {
                    return Err("cerere trunchiată".into());
                }
                let a = self.agents.get(&u32_at(p, 0)).ok_or("agent necunoscut")?;
                let mut out = alloc::vec![0u8; 512];
                let mut at = 0;
                a.record(true)
                    .encode(&mut out, &mut at)
                    .map_err(|_| "înregistrare prea mare")?;
                out.truncate(at);
                Ok(out)
            }
            reg::LIST => {
                let mut t = String::new();
                let active = self
                    .agents
                    .values()
                    .filter(|a| a.state != AgentState::Stopped)
                    .count();
                let _ = writeln!(
                    t,
                    "registru: {active} agenți activi, {} opriți păstrați; {} actualizări de la kernel, {} cereri refuzate; gateway AI: {}",
                    self.agents.len() - active,
                    self.updates,
                    self.refused,
                    if self.gateway == 0 {
                        String::from("necunoscut")
                    } else {
                        format!("procesul {}", self.gateway)
                    }
                );
                for a in self.agents.values() {
                    let _ = writeln!(
                        t,
                        "{:>5} {:<14} {:<10} mandat {:>3} „{}” părinte {} nod {} mem {} KiB cpu {} AI {} cereri/{} erori/{} tokeni/{} ms{}{}",
                        a.pid,
                        a.program,
                        a.state.name_ro(),
                        a.mandate,
                        a.mandate_name,
                        a.parent,
                        a.node,
                        a.mem_pages * 4,
                        a.cpu_ticks,
                        a.ai_requests,
                        a.ai_errors,
                        a.ai_tokens,
                        a.ai_ms,
                        if a.namespace.is_empty() {
                            String::new()
                        } else {
                            format!(" spațiu {}", a.namespace)
                        },
                        if a.reason.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", a.reason)
                        }
                    );
                    if t.len() > PAYLOAD_MAX - 200 {
                        t.push_str("…\n");
                        break;
                    }
                }
                Ok(t.into_bytes())
            }
            _ => Err("etichetă necunoscută pentru registru".into()),
        }
    }
}

fn answer(to: Handle, lbl: u32, ok: bool, data: &[u8]) {
    let flags = if ok {
        MessageFlags::REPLY
    } else {
        MessageFlags::REPLY.with(MessageFlags::ERROR)
    };
    let n = data.len().min(PAYLOAD_MAX);
    let _ = djenner_rt::send(to, lbl, flags, &data[..n], &[]);
    let _ = djenner_rt::handle_close(to);
}

fn main() -> i64 {
    if djenner_rt::heap::init(1 << 20).is_err() {
        djenner_rt::log("registru: memoria de lucru nu a putut fi alocată");
        return 1;
    }
    djenner_rt::log("serviciul registru a pornit (inelul 3): sursa identității este kernelul");
    let mut r = Registry {
        agents: BTreeMap::new(),
        stopped: Vec::new(),
        gateway: 0,
        refused: 0,
        updates: 0,
    };
    let mut buf = [0u8; MESSAGE_MAX];
    loop {
        let Ok(m) = djenner_rt::recv(LISTEN, &mut buf) else {
            djenner_rt::log("registru: canalul de ascultare s-a închis; serviciul se oprește");
            return 2;
        };
        let n = m.header.cap_count as usize;
        let call = m.header.flags.contains(MessageFlags::CALL) && n > 0;
        for &c in &m.caps[..n.saturating_sub(usize::from(call))] {
            let _ = djenner_rt::handle_close(c);
        }
        let res = r.handle(m.header.label, m.header.sender, m.payload(&buf));
        if call {
            match res {
                Ok(data) => answer(m.caps[n - 1], m.header.label, true, &data),
                Err(why) => answer(m.caps[n - 1], m.header.label, false, why.as_bytes()),
            }
        }
    }
}
