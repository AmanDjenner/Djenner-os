//! Serviciul `resurse` (inelul 3, ADR-0016 §4): managerul de resurse.
//!
//! Ține nodurile (roluri, CPU, RAM, stocare, backend-ul de inferență, sloturi) și încărcarea
//! lor, admisia agenților (RAM-ul limitei din mandat, 1 unitate de CPU) și tichetele de
//! inferență pentru gateway-ul AI. Capacitățile sunt cele **raportate** (de kernel pentru
//! nodul local, de administrator pentru nodurile adăugate): GPU/NPU nu sunt presupuse.
//!
//! Cine poate ce: kernelul (expeditor 0) — `CONFIG`, `PLACE`, `RELEASE`, `NODE_ADD`,
//! `NODE_REMOVE`, `NODES`, `ENDPOINTS`; gateway-ul AI (PID comunicat de kernel) — `ACQUIRE`,
//! `DONE`, `NODE_DOWN`. Orice altceva e refuzat și raportat în jurnalul de securitate.
//! Nodurile la distanță nu sunt de încredere: identitatea lor nu e verificată (v0.6).
//!
//! Handle 1 = canalul de ascultare; handle 2 = `AuditLog` cu dreptul `APPEND`.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use djenner_compute::resources::{Pool, ResError, ResNode};
use djenner_rt::Handle;
use djenner_rt::abi::compute::{BackendKind, Location};
use djenner_rt::abi::ipc::{MESSAGE_MAX, MessageFlags, PAYLOAD_MAX};
use djenner_rt::abi::log::LogLevel;
use djenner_rt::abi::resource::{self as res, Ticket, role};
use djenner_rt::abi::secev::{EventKind, Severity};

djenner_rt::entry!(main);
djenner_rt::global_heap!();

const LISTEN: Handle = 1;
const AUDIT: Handle = 2;

struct Svc {
    pool: Option<Pool>,
    gateway: u32,
    refused: u64,
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(x)
}
fn now_ms() -> u64 {
    djenner_rt::clock_ns() / 1_000_000
}

fn backend_ro(k: Option<BackendKind>) -> &'static str {
    match k {
        Some(BackendKind::Cpu) => "CPU",
        Some(BackendKind::Gpu) => "GPU",
        Some(BackendKind::Npu) => "NPU",
        None => "—",
    }
}

fn roles_ro(r: u8) -> String {
    let mut v = Vec::new();
    if r & role::AGENT != 0 {
        v.push("agenți");
    }
    if r & role::INFERENCE != 0 {
        v.push("inferență");
    }
    if r & role::CONTROL_STORAGE != 0 {
        v.push("control+stocare");
    }
    v.join("+")
}

impl Svc {
    fn refuse(&mut self, sender: u32, lbl: u32, why: &str) -> String {
        self.refused += 1;
        djenner_rt::log_with(
            LogLevel::Warn,
            &format!("resurse: cerere refuzată — procesul {sender}, eticheta 0x{lbl:x} ({why})"),
        );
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

    fn pool(&mut self) -> Result<&mut Pool, String> {
        self.pool
            .as_mut()
            .ok_or_else(|| String::from("resurse: neconfigurat de kernel"))
    }

    fn handle(&mut self, lbl: u32, sender: u32, p: &[u8]) -> Result<Vec<u8>, String> {
        let kernel = sender == 0;
        let gateway = sender != 0 && sender == self.gateway;
        match lbl {
            res::CONFIG
            | res::PLACE
            | res::RELEASE
            | res::NODE_ADD
            | res::NODE_REMOVE
            | res::NODES
            | res::ENDPOINTS
                if !kernel =>
            {
                Err(self.refuse(sender, lbl, "rezervat kernelului"))
            }
            res::ACQUIRE | res::DONE | res::NODE_DOWN | res::NODE_UP if !gateway => {
                Err(self.refuse(sender, lbl, "doar gateway-ul AI cere tichete de inferență"))
            }
            res::CONFIG => {
                if p.len() < 14 {
                    return Err("cerere trunchiată".into());
                }
                self.gateway = u32_at(p, 0);
                let (ram, storage, cores) = (u32_at(p, 4), u32_at(p, 8), u16_at(p, 12));
                if self.pool.is_none() {
                    self.pool = Some(Pool::new(ResNode::local(cores, ram, storage)));
                    djenner_rt::log(&format!(
                        "resurse: nodul local — {cores} nucleu(e) CPU, {ram} MiB RAM pentru agenți, {storage} MiB stocare; GPU/NPU: niciunul raportat"
                    ));
                }
                Ok(Vec::new())
            }
            res::PLACE => {
                if p.len() < 18 {
                    return Err("cerere trunchiată".into());
                }
                let (pid, mandate, ram, cpu) =
                    (u32_at(p, 0), u64_at(p, 4), u32_at(p, 12), u16_at(p, 16));
                match self.pool()?.place_agent(pid, mandate, ram, u32::from(cpu)) {
                    Ok(node) => Ok(node.to_le_bytes().to_vec()),
                    Err(e) => {
                        let why = e.ro();
                        djenner_rt::log_with(
                            LogLevel::Warn,
                            &format!("resurse: agentul {pid} (mandat {mandate}) refuzat: {why}"),
                        );
                        Err(why)
                    }
                }
            }
            res::RELEASE => {
                if p.len() >= 4 {
                    self.pool()?.release_agent(u32_at(p, 0));
                }
                Ok(Vec::new())
            }
            res::ACQUIRE => {
                if p.len() < 3 {
                    return Err("cerere trunchiată".into());
                }
                let prefer = match p[0] {
                    1 => Some(BackendKind::Cpu),
                    2 => Some(BackendKind::Gpu),
                    3 => Some(BackendKind::Npu),
                    _ => None,
                };
                let n = usize::from(p[2]).min((p.len() - 3) / 2);
                let excluded: Vec<u16> = (0..n).map(|i| u16_at(p, 3 + i * 2)).collect();
                let now = now_ms();
                let pool = self.pool()?;
                let g = pool
                    .acquire(prefer, p[1] == 1, &excluded, now)
                    .map_err(|e| {
                        use djenner_rt::abi::resource::acquire_error as ae;
                        let code = match e {
                            ResError::RequiredUnavailable(_) => ae::REQUIRED_UNAVAILABLE,
                            ResError::NoInference { busy: true } => ae::BUSY,
                            ResError::NoInference { busy: false } => ae::NONE,
                            _ => ae::OTHER,
                        };
                        let mut s = String::new();
                        s.push(char::from(code));
                        s.push_str(&e.ro());
                        s
                    })?;
                let node = pool
                    .nodes()
                    .iter()
                    .find(|x| x.id == g.node)
                    .ok_or("nod dispărut")?;
                let mut out = [0u8; 600];
                let len = Ticket {
                    id: g.ticket,
                    node: g.node,
                    backend: g.backend as u8,
                    fallback: g.fallback,
                    port: node.port,
                    host: &node.host,
                    name: &node.name,
                }
                .encode(&mut out)
                .map_err(|_| "tichet prea mare")?;
                Ok(out[..len].to_vec())
            }
            res::DONE => {
                if p.len() < 13 {
                    return Err("cerere trunchiată".into());
                }
                self.pool()?
                    .done(u32_at(p, 0), p[4] == 1, u32_at(p, 9))
                    .map_err(|e| e.ro())?;
                Ok(Vec::new())
            }
            res::NODE_DOWN => {
                if p.len() < 2 {
                    return Err("cerere trunchiată".into());
                }
                let id = u16_at(p, 0);
                let now = now_ms();
                self.pool()?.node_down(id, now).map_err(|e| e.ro())?;
                djenner_rt::log_with(
                    LogLevel::Warn,
                    &format!(
                        "resurse: nodul {id} nu răspunde; scos din rutare {} s",
                        djenner_compute::resources::RETRY_MS / 1000
                    ),
                );
                Ok(Vec::new())
            }
            res::NODE_UP => {
                if p.len() < 2 {
                    return Err("cerere trunchiată".into());
                }
                let id = u16_at(p, 0);
                self.pool()?.node_up(id).map_err(|e| e.ro())?;
                Ok(Vec::new())
            }
            res::NODE_ADD => {
                // roluri:u8 backend:u8 sloturi:u16 port:u16 n gazdă n nume
                if p.len() < 8 {
                    return Err("cerere trunchiată".into());
                }
                let (roles, backend, slots, port) = (p[0], p[1], u16_at(p, 2), u16_at(p, 4));
                let hl = usize::from(p[6]);
                let host = p.get(7..7 + hl).ok_or("cerere trunchiată")?;
                let nl = usize::from(*p.get(7 + hl).ok_or("cerere trunchiată")?);
                let name = p.get(8 + hl..8 + hl + nl).ok_or("cerere trunchiată")?;
                let (host, name) = (
                    core::str::from_utf8(host).map_err(|_| "gazdă invalidă")?,
                    core::str::from_utf8(name).map_err(|_| "nume invalid")?,
                );
                // Gazdă goală și portul 0: punctul configurat al gateway-ului (`ai model`).
                let configured = host.is_empty() && port == 0;
                if roles != role::INFERENCE {
                    return Err("în v0.5 se pot adăuga doar noduri de inferență (agenții și controlul rămân pe nodul local până la identitatea nodurilor, v0.6)".into());
                }
                let kind = match backend {
                    1 => BackendKind::Cpu,
                    2 => BackendKind::Gpu,
                    3 => BackendKind::Npu,
                    _ => return Err("backend invalid".into()),
                };
                if !configured && (port == 0 || host.is_empty()) || name.is_empty() || slots == 0 {
                    return Err("nod incomplet (gazdă, port, nume, sloturi)".into());
                }
                let id = self
                    .pool()?
                    .add(ResNode::inference(name, host, port, kind, slots))
                    .map_err(|e: ResError| e.ro())?;
                djenner_rt::log(&format!(
                    "resurse: nod de inferență {id} „{name}” adăugat ({}, {}, {slots} sloturi) — identitate NEVERIFICATĂ",
                    if configured {
                        String::from("punctul configurat în ai")
                    } else {
                        format!("{host}:{port}")
                    },
                    backend_ro(Some(kind))
                ));
                Ok(id.to_le_bytes().to_vec())
            }
            res::NODE_REMOVE => {
                if p.len() < 2 {
                    return Err("cerere trunchiată".into());
                }
                let n = self.pool()?.remove(u16_at(p, 0)).map_err(|e| e.ro())?;
                djenner_rt::log(&format!("resurse: nodul {} „{}” eliminat", n.id, n.name));
                Ok(Vec::new())
            }
            res::ENDPOINTS => {
                let pool = self.pool()?;
                let eps: Vec<(u16, String)> = pool
                    .nodes()
                    .iter()
                    .filter(|n| n.roles & role::INFERENCE != 0 && n.port != 0)
                    .map(|n| (n.port, n.host.clone()))
                    .collect();
                let mut out = alloc::vec![eps.len().min(32) as u8];
                for (port, host) in eps.iter().take(32) {
                    out.extend_from_slice(&port.to_le_bytes());
                    out.push(host.len().min(255) as u8);
                    out.extend_from_slice(&host.as_bytes()[..host.len().min(255)]);
                }
                Ok(out)
            }
            res::NODES => {
                let now = now_ms();
                let refused = self.refused;
                let gw = self.gateway;
                let pool = self.pool()?;
                let mut t = String::new();
                let _ = writeln!(
                    t,
                    "{} noduri, {} agenți rezervați, {} tichete de inferență active, {} agenți refuzați, {} cereri neautorizate refuzate; gateway AI: procesul {gw}",
                    pool.nodes().len(),
                    pool.agents().len(),
                    pool.active_tickets(),
                    pool.refused_agents,
                    refused
                );
                for n in pool.nodes() {
                    let _ = writeln!(
                        t,
                        "{:>3} {:<10} {:<22} {:<7} {} | CPU {}/{} unități, RAM {}/{} MiB, stocare {} MiB | inferență {} {}/{} sloturi, servite {}, eșecuri {}, tokeni {}{}{}",
                        n.id,
                        n.name,
                        roles_ro(n.roles),
                        if n.location == Location::Local {
                            "local"
                        } else {
                            "distanță"
                        },
                        if n.trusted {
                            "de încredere"
                        } else {
                            "NEVERIFICAT"
                        },
                        n.cpu_used,
                        u32::from(n.cpu_cores) * djenner_compute::resources::CPU_UNITS_PER_CORE,
                        n.ram_used,
                        n.ram_mib,
                        n.storage_mib,
                        backend_ro(n.backend),
                        n.slots_used,
                        n.slots,
                        n.served,
                        n.failures,
                        n.tokens,
                        if n.port != 0 {
                            format!(" | {}:{}", n.host, n.port)
                        } else if n.roles & role::INFERENCE != 0 {
                            String::from(" | punctul configurat în ai (comanda „ai model”)")
                        } else {
                            String::new()
                        },
                        if pool.routable(n.id, now) {
                            ""
                        } else {
                            " | CĂZUT (reîncercat automat)"
                        }
                    );
                }
                for (pid, r) in pool.agents() {
                    let _ = writeln!(
                        t,
                        "    agent {pid}: mandat {}, nod {}, {} MiB, {} unitate CPU",
                        r.mandate, r.node, r.ram_mib, r.cpu
                    );
                    if t.len() > PAYLOAD_MAX - 200 {
                        t.push_str("    …\n");
                        break;
                    }
                }
                Ok(t.into_bytes())
            }
            _ => Err("etichetă necunoscută pentru resurse".into()),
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
        djenner_rt::log("resurse: memoria de lucru nu a putut fi alocată");
        return 1;
    }
    djenner_rt::log("serviciul resurse a pornit (inelul 3)");
    let mut s = Svc {
        pool: None,
        gateway: 0,
        refused: 0,
    };
    let mut buf = [0u8; MESSAGE_MAX];
    loop {
        let Ok(m) = djenner_rt::recv(LISTEN, &mut buf) else {
            djenner_rt::log("resurse: canalul de ascultare s-a închis; serviciul se oprește");
            return 2;
        };
        let n = m.header.cap_count as usize;
        let call = m.header.flags.contains(MessageFlags::CALL) && n > 0;
        for &c in &m.caps[..n.saturating_sub(usize::from(call))] {
            let _ = djenner_rt::handle_close(c);
        }
        let r = s.handle(m.header.label, m.header.sender, m.payload(&buf));
        if call {
            match r {
                Ok(d) => answer(m.caps[n - 1], m.header.label, true, &d),
                Err(w) => answer(m.caps[n - 1], m.header.label, false, w.as_bytes()),
            }
        }
    }
}
