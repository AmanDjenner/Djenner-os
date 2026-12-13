//! Contabilitatea resurselor (ADR-0016 §4): nodurile cu rolurile și capacitățile lor reale,
//! rezervările agenților (RAM, CPU) și tichetele de inferență (sloturi), cu alegerea nodului
//! după încărcarea relativă.
//!
//! Reguli (testate pe host):
//! * CPU e obligatoriu; GPU/NPU sunt opționale și contează doar dacă sunt **raportate și
//!   verificate** — nimic nu e presupus;
//! * un agent rulează pe un nod cu rolul „agenți”, local și de încredere (în v0.5 doar nodul
//!   local), și primește RAM-ul limitei din mandat; capacitatea depășită → refuz explicit;
//! * mai mulți agenți pe același nod; un nod de inferență servește mai mulți agenți
//!   (sloturi), alegerea = încărcarea relativă cea mai mică (apoi id-ul);
//! * „GPU preferat” fără GPU → CPU marcat `fallback`; „GPU obligatoriu” fără GPU → refuz;
//! * un nod raportat căzut iese din rutare și e reîncercat după `RETRY_MS`; nodurile adăugate
//!   la distanță nu sunt de încredere (identitate neverificată, v0.6).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::compute::{BackendKind, Location};
use djenner_abi::resource::role;

/// După cât timp un nod căzut e reîncercat (ms).
pub const RETRY_MS: u64 = 30_000;
/// Unități de CPU pe nucleu (un agent = 1 unitate; nu e o cotă de timp, ci o limită de admisie).
pub const CPU_UNITS_PER_CORE: u32 = 64;

/// Un nod, cu capacitățile raportate și încărcarea curentă.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResNode {
    pub id: u16,
    pub name: String,
    pub roles: u8,
    pub location: Location,
    /// Identitate verificată (doar nodul local, în v0.5).
    pub trusted: bool,
    /// Nuclee CPU (0 = necunoscut, nod de inferență extern).
    pub cpu_cores: u16,
    /// RAM disponibil agenților (MiB).
    pub ram_mib: u32,
    pub storage_mib: u32,
    /// Backend-ul de inferență al nodului (doar dacă e raportat și verificat).
    pub backend: Option<BackendKind>,
    /// Cereri de inferență simultane acceptate.
    pub slots: u16,
    pub host: String,
    pub port: u16,
    // Încărcarea.
    pub cpu_used: u32,
    pub ram_used: u32,
    pub slots_used: u16,
    pub down_since: Option<u64>,
    pub served: u64,
    pub failures: u64,
    pub tokens: u64,
}

impl ResNode {
    /// Nodul local: CPU obligatoriu, fără inferență nativă (nimic presupus).
    pub fn local(cpu_cores: u16, ram_mib: u32, storage_mib: u32) -> Self {
        Self {
            id: 0,
            name: "local".into(),
            roles: role::AGENT | role::CONTROL_STORAGE,
            location: Location::Local,
            trusted: true,
            cpu_cores: cpu_cores.max(1),
            ram_mib,
            storage_mib,
            backend: None,
            slots: 0,
            host: String::new(),
            port: 0,
            cpu_used: 0,
            ram_used: 0,
            slots_used: 0,
            down_since: None,
            served: 0,
            failures: 0,
            tokens: 0,
        }
    }

    /// Un nod de inferență la distanță (neverificat).
    pub fn inference(name: &str, host: &str, port: u16, backend: BackendKind, slots: u16) -> Self {
        Self {
            name: name.into(),
            roles: role::INFERENCE,
            location: Location::Remote,
            trusted: false,
            cpu_cores: 0,
            ram_mib: 0,
            storage_mib: 0,
            backend: Some(backend),
            slots: slots.max(1),
            host: host.into(),
            port,
            ..Self::local(1, 0, 0)
        }
    }

    fn cpu_capacity(&self) -> u32 {
        u32::from(self.cpu_cores) * CPU_UNITS_PER_CORE
    }

    fn usable(&self, now_ms: u64) -> bool {
        self.down_since
            .is_none_or(|t| now_ms.saturating_sub(t) >= RETRY_MS)
    }
}

/// De ce a fost refuzată o cerere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResError {
    /// RAM insuficient pe orice nod de agenți: (cerut, cel mai mare liber).
    NoRam { want: u32, free: u32 },
    /// CPU (unități de admisie) epuizat.
    NoCpu,
    /// Niciun nod de agenți (local, de încredere).
    NoAgentNode,
    /// Backend obligatoriu indisponibil.
    RequiredUnavailable(BackendKind),
    /// Niciun nod de inferență utilizabil (toate căzute, excluse sau pline).
    NoInference { busy: bool },
    /// Nodul / tichetul nu există.
    NotFound,
    /// Nodul local nu poate fi eliminat / există deja un nod cu acest nume.
    Invalid(&'static str),
}

impl ResError {
    /// Explicația în română.
    pub fn ro(&self) -> String {
        match self {
            Self::NoRam { want, free } => alloc::format!(
                "RAM insuficient: mandatul cere {want} MiB, cel mai mult liber pe un nod de agenți este {free} MiB"
            ),
            Self::NoCpu => "capacitatea de CPU a nodurilor de agenți e epuizată".into(),
            Self::NoAgentNode => "niciun nod de agenți local și de încredere".into(),
            Self::RequiredUnavailable(BackendKind::Gpu) => {
                "GPU obligatoriu, dar niciun nod nu are un GPU raportat și verificat".into()
            }
            Self::RequiredUnavailable(BackendKind::Npu) => {
                "NPU obligatoriu, dar niciun nod nu are un NPU raportat și verificat".into()
            }
            Self::RequiredUnavailable(BackendKind::Cpu) => {
                "niciun nod de inferență CPU disponibil".into()
            }
            Self::NoInference { busy: true } => {
                "toate nodurile de inferență sunt ocupate (sloturi pline)".into()
            }
            Self::NoInference { busy: false } => {
                "niciun nod de inferență disponibil (căzute sau excluse)".into()
            }
            Self::NotFound => "nu există".into(),
            Self::Invalid(w) => (*w).into(),
        }
    }
}

/// Un tichet de inferență acordat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub ticket: u32,
    pub node: u16,
    pub backend: BackendKind,
    pub fallback: bool,
}

/// Rezervarea unui agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reservation {
    pub node: u16,
    pub mandate: u64,
    pub ram_mib: u32,
    pub cpu: u32,
}

/// Registrul resurselor.
#[derive(Debug)]
pub struct Pool {
    nodes: Vec<ResNode>,
    agents: BTreeMap<u32, Reservation>,
    tickets: BTreeMap<u32, u16>,
    next_ticket: u32,
    next_node: u16,
    pub refused_agents: u64,
}

impl Pool {
    /// Registrul cu nodul local.
    pub fn new(local: ResNode) -> Self {
        Self {
            nodes: alloc::vec![ResNode { id: 0, ..local }],
            agents: BTreeMap::new(),
            tickets: BTreeMap::new(),
            next_ticket: 1,
            next_node: 1,
            refused_agents: 0,
        }
    }

    /// Nodurile.
    pub fn nodes(&self) -> &[ResNode] {
        &self.nodes
    }

    /// Rezervările agenților.
    pub fn agents(&self) -> &BTreeMap<u32, Reservation> {
        &self.agents
    }

    /// Tichetele active.
    pub fn active_tickets(&self) -> usize {
        self.tickets.len()
    }

    /// Adaugă un nod; întoarce id-ul. Un nod la distanță nu poate fi de încredere (v0.5).
    pub fn add(&mut self, mut n: ResNode) -> Result<u16, ResError> {
        if self.nodes.iter().any(|x| x.name == n.name) {
            return Err(ResError::Invalid("există deja un nod cu acest nume"));
        }
        if n.location == Location::Remote {
            n.trusted = false;
        }
        n.id = self.next_node;
        self.next_node += 1;
        let id = n.id;
        self.nodes.push(n);
        Ok(id)
    }

    /// Elimină un nod (nu cel local). Tichetele lui active rămân valide până la `done`.
    pub fn remove(&mut self, id: u16) -> Result<ResNode, ResError> {
        if id == 0 {
            return Err(ResError::Invalid("nodul local (0) nu poate fi eliminat"));
        }
        if self.agents.values().any(|r| r.node == id) {
            return Err(ResError::Invalid("pe nod rulează agenți; opriți-i întâi"));
        }
        let i = self
            .nodes
            .iter()
            .position(|n| n.id == id)
            .ok_or(ResError::NotFound)?;
        Ok(self.nodes.remove(i))
    }

    /// Admisia unui agent: nodul de agenți (local, de încredere) cu cel mai mult RAM liber.
    pub fn place_agent(
        &mut self,
        pid: u32,
        mandate: u64,
        ram_mib: u32,
        cpu: u32,
    ) -> Result<u16, ResError> {
        if let Some(r) = self.agents.get(&pid) {
            return Ok(r.node);
        }
        let candidates: Vec<&ResNode> = self
            .nodes
            .iter()
            .filter(|n| n.roles & role::AGENT != 0 && n.location == Location::Local && n.trusted)
            .collect();
        if candidates.is_empty() {
            self.refused_agents += 1;
            return Err(ResError::NoAgentNode);
        }
        let free = |n: &ResNode| n.ram_mib.saturating_sub(n.ram_used);
        let fit = candidates
            .iter()
            .filter(|n| free(n) >= ram_mib)
            .filter(|n| n.cpu_used + cpu <= n.cpu_capacity())
            .max_by_key(|n| (free(n), core::cmp::Reverse(n.id)))
            .map(|n| n.id);
        let Some(id) = fit else {
            self.refused_agents += 1;
            let best = candidates.iter().map(|n| free(n)).max().unwrap_or(0);
            return Err(if best >= ram_mib {
                ResError::NoCpu
            } else {
                ResError::NoRam {
                    want: ram_mib,
                    free: best,
                }
            });
        };
        let n = self
            .nodes
            .iter_mut()
            .find(|n| n.id == id)
            .ok_or(ResError::NotFound)?;
        n.ram_used += ram_mib;
        n.cpu_used += cpu;
        self.agents.insert(
            pid,
            Reservation {
                node: id,
                mandate,
                ram_mib,
                cpu,
            },
        );
        Ok(id)
    }

    /// Eliberarea rezervării unui agent (idempotentă).
    pub fn release_agent(&mut self, pid: u32) -> Option<Reservation> {
        let r = self.agents.remove(&pid)?;
        if let Some(n) = self.nodes.iter_mut().find(|n| n.id == r.node) {
            n.ram_used = n.ram_used.saturating_sub(r.ram_mib);
            n.cpu_used = n.cpu_used.saturating_sub(r.cpu);
        }
        Some(r)
    }

    /// Un tichet de inferență: nodul cu încărcarea relativă cea mai mică care are backend-ul.
    pub fn acquire(
        &mut self,
        prefer: Option<BackendKind>,
        required: bool,
        excluded: &[u16],
        now_ms: u64,
    ) -> Result<Grant, ResError> {
        let mut busy = false;
        let mut pick = |nodes: &[ResNode], k: BackendKind| {
            nodes
                .iter()
                .filter(|n| n.roles & role::INFERENCE != 0 && n.backend == Some(k))
                .filter(|n| !excluded.contains(&n.id) && n.usable(now_ms))
                .filter(|n| {
                    let free = n.slots_used < n.slots;
                    busy |= !free;
                    free
                })
                // încărcarea relativă = folosite / total (comparată fără împărțire)
                .min_by(|a, b| {
                    (u32::from(a.slots_used) * u32::from(b.slots))
                        .cmp(&(u32::from(b.slots_used) * u32::from(a.slots)))
                        .then(a.id.cmp(&b.id))
                })
                .map(|n| n.id)
        };
        let (node, backend, fallback) = match prefer {
            Some(k) if k != BackendKind::Cpu => match pick(&self.nodes, k) {
                Some(n) => (n, k, false),
                None if required => return Err(ResError::RequiredUnavailable(k)),
                None => match pick(&self.nodes, BackendKind::Cpu) {
                    Some(n) => (n, BackendKind::Cpu, true),
                    None => return Err(ResError::NoInference { busy }),
                },
            },
            _ => match pick(&self.nodes, BackendKind::Cpu) {
                Some(n) => (n, BackendKind::Cpu, false),
                None => return Err(ResError::NoInference { busy }),
            },
        };
        let n = self
            .nodes
            .iter_mut()
            .find(|n| n.id == node)
            .ok_or(ResError::NotFound)?;
        n.slots_used += 1;
        let ticket = self.next_ticket;
        self.next_ticket = self.next_ticket.wrapping_add(1).max(1);
        self.tickets.insert(ticket, node);
        Ok(Grant {
            ticket,
            node,
            backend,
            fallback,
        })
    }

    /// Sfârșitul unei cereri: slotul se eliberează; un succes readuce nodul în rutare.
    pub fn done(&mut self, ticket: u32, ok: bool, tokens: u32) -> Result<u16, ResError> {
        let node = self.tickets.remove(&ticket).ok_or(ResError::NotFound)?;
        if let Some(n) = self.nodes.iter_mut().find(|n| n.id == node) {
            n.slots_used = n.slots_used.saturating_sub(1);
            if ok {
                n.served += 1;
                n.tokens += u64::from(tokens);
                n.down_since = None;
            } else {
                n.failures += 1;
            }
        }
        Ok(node)
    }

    /// Nodul nu răspunde: iese din rutare pentru `RETRY_MS`.
    pub fn node_down(&mut self, id: u16, now_ms: u64) -> Result<(), ResError> {
        let n = self
            .nodes
            .iter_mut()
            .find(|n| n.id == id)
            .ok_or(ResError::NotFound)?;
        n.down_since = Some(now_ms);
        Ok(())
    }

    /// Nodul răspunde din nou (raportat de gateway).
    pub fn node_up(&mut self, id: u16) -> Result<(), ResError> {
        let n = self
            .nodes
            .iter_mut()
            .find(|n| n.id == id)
            .ok_or(ResError::NotFound)?;
        n.down_since = None;
        Ok(())
    }

    /// Nodul e în rutare acum.
    pub fn routable(&self, id: u16, now_ms: u64) -> bool {
        self.nodes.iter().any(|n| n.id == id && n.usable(now_ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use BackendKind::*;

    fn pool() -> Pool {
        let mut p = Pool::new(ResNode::local(1, 100, 64));
        p.add(ResNode::inference("llm", "10.0.2.100", 8080, Cpu, 4))
            .unwrap();
        p.add(ResNode::inference("llm-2", "10.0.2.102", 8080, Cpu, 4))
            .unwrap();
        p
    }

    #[test]
    fn agentii_primesc_ram_si_cpu_si_il_elibereaza() {
        let mut p = pool();
        assert_eq!(p.place_agent(10, 1, 40, 1), Ok(0));
        assert_eq!(p.place_agent(11, 2, 40, 1), Ok(0));
        // Al treilea nu mai încape: refuz explicit, cu cifrele reale.
        assert_eq!(
            p.place_agent(12, 3, 40, 1),
            Err(ResError::NoRam { want: 40, free: 20 })
        );
        assert!(
            p.place_agent(12, 3, 40, 1)
                .unwrap_err()
                .ro()
                .contains("40 MiB")
        );
        assert_eq!(p.refused_agents, 2);
        // Plasarea e idempotentă pentru același PID.
        assert_eq!(p.place_agent(10, 1, 40, 1), Ok(0));
        assert_eq!(p.nodes()[0].ram_used, 80);
        assert_eq!(p.release_agent(10).map(|r| r.ram_mib), Some(40));
        assert_eq!(p.release_agent(10), None);
        assert_eq!(p.place_agent(12, 3, 40, 1), Ok(0));
        assert_eq!(p.nodes()[0].ram_used, 80);
    }

    #[test]
    fn cpu_epuizat_si_noduri_fara_rol_de_agent() {
        let mut p = pool();
        for i in 0..CPU_UNITS_PER_CORE {
            p.place_agent(i, 1, 0, 1).unwrap();
        }
        assert_eq!(p.place_agent(999, 1, 0, 1), Err(ResError::NoCpu));
        // Nodurile de inferență nu primesc agenți; fără nod local de agenți → refuz.
        let mut only = Pool::new(ResNode {
            roles: role::CONTROL_STORAGE,
            ..ResNode::local(1, 100, 0)
        });
        only.add(ResNode::inference("llm", "h", 1, Cpu, 2)).unwrap();
        assert_eq!(only.place_agent(1, 1, 1, 1), Err(ResError::NoAgentNode));
    }

    #[test]
    fn inferenta_se_distribuie_dupa_incarcare_si_elibereaza_sloturile() {
        let mut p = pool();
        let a = p.acquire(None, false, &[], 0).unwrap();
        let b = p.acquire(None, false, &[], 0).unwrap();
        let c = p.acquire(None, false, &[], 0).unwrap();
        // 1 → 2 → 1 (încărcare relativă egală → id mai mic).
        assert_eq!((a.node, b.node, c.node), (1, 2, 1));
        assert_eq!(p.active_tickets(), 3);
        assert_eq!(p.done(a.ticket, true, 10), Ok(1));
        assert_eq!(p.done(a.ticket, true, 10), Err(ResError::NotFound));
        assert_eq!(p.nodes()[1].slots_used, 1);
        assert_eq!(p.nodes()[1].tokens, 10);
        // Mai mulți agenți pe același server: 8 sloturi în total, al nouălea refuzat „ocupat”.
        let mut q = pool();
        for _ in 0..8 {
            q.acquire(None, false, &[], 0).unwrap();
        }
        assert_eq!(
            q.acquire(None, false, &[], 0),
            Err(ResError::NoInference { busy: true })
        );
    }

    #[test]
    fn gpu_preferat_cade_pe_cpu_iar_gpu_obligatoriu_e_refuzat() {
        let mut p = pool();
        let g = p.acquire(Some(Gpu), false, &[], 0).unwrap();
        assert!(g.fallback && g.backend == Cpu);
        assert_eq!(
            p.acquire(Some(Gpu), true, &[], 0),
            Err(ResError::RequiredUnavailable(Gpu))
        );
        assert_eq!(
            p.acquire(Some(Npu), true, &[], 0),
            Err(ResError::RequiredUnavailable(Npu))
        );
        // Un GPU raportat și adăugat explicit e ales fără cădere.
        p.add(ResNode::inference("gpu-1", "10.0.0.9", 8000, Gpu, 2))
            .unwrap();
        let g = p.acquire(Some(Gpu), true, &[], 0).unwrap();
        assert!(!g.fallback && g.backend == Gpu && g.node == 3);
    }

    #[test]
    fn nod_cazut_iese_din_rutare_si_revine() {
        let mut p = pool();
        p.node_down(1, 1_000).unwrap();
        let t = p.acquire(None, false, &[], 2_000).unwrap();
        assert_eq!(t.node, 2);
        // Excluderea (reîncercare pe alt nod) + nodul căzut → nimic.
        assert_eq!(
            p.acquire(None, false, &[2], 2_000),
            Err(ResError::NoInference { busy: false })
        );
        // Raportat din nou funcțional: revine imediat.
        p.node_up(1).unwrap();
        assert!(p.routable(1, 2_001));
        p.node_down(1, 1_000).unwrap();
        // După RETRY_MS nodul e reîncercat; un succes îl readuce definitiv.
        let r = p.acquire(None, false, &[2], 1_000 + RETRY_MS).unwrap();
        assert_eq!(r.node, 1);
        p.done(r.ticket, true, 1).unwrap();
        assert!(p.routable(1, 1_001));
    }

    #[test]
    fn nodurile_se_adauga_si_se_elimina_fara_kernel() {
        let mut p = pool();
        assert!(p.add(ResNode::inference("llm", "x", 1, Cpu, 1)).is_err());
        let mut fake = ResNode::inference("altul", "x", 1, Cpu, 1);
        fake.trusted = true;
        let id = p.add(fake).unwrap();
        assert!(!p.nodes().iter().find(|n| n.id == id).unwrap().trusted);
        assert!(p.remove(0).is_err());
        let t = p.acquire(None, false, &[1, 2], 0).unwrap();
        assert_eq!(t.node, id);
        assert_eq!(p.remove(id).map(|n| n.name), Ok("altul".into()));
        // Tichetul unui nod eliminat se poate încheia fără efecte.
        assert_eq!(p.done(t.ticket, true, 1), Ok(id));
        assert_eq!(p.remove(id), Err(ResError::NotFound));
        // Un nod cu agenți nu se elimină (doar nodul local are agenți în v0.5).
        p.place_agent(5, 1, 1, 1).unwrap();
        assert!(p.remove(0).is_err());
    }
}
