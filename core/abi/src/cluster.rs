//! Pregătirea cloudului hibrid (ADR-0015, docs/architecture/HYBRID_AI_CLOUD.md):
//! descrierea nodurilor ([`NodeDescriptor`]), plasarea ([`AgentPlacement`]) și regulile
//! de plasare ([`place`]). Kernelul nu cunoaște nodurile; le folosește un `ResourceManager`
//! din spațiul utilizator (`djenner-compute`).
//!
//! Reguli (fixe, testate):
//! 1. un **agent** (proces cu mandat și date) rulează doar pe un nod local, de încredere —
//!    datele lui nu părăsesc nodul de origine;
//! 2. o **cerere de inferență** fără stare poate merge pe un nod la distanță;
//! 3. „GPU preferat” fără GPU verificat → CPU, marcat `fallback`;
//!    „GPU obligatoriu” fără GPU verificat → refuz, nu simulare;
//! 4. doar backend-urile `Available` și verificate contează;
//! 5. un nod offline nu primește nimic; eliminarea lui nu cere schimbări în kernel.

use crate::compute::{BackendKind, BackendStatus, Location};

/// Un nod de calcul.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeDescriptor<'a> {
    /// Identificatorul (0 = nodul local).
    pub id: u32,
    /// Numele (ex. `local`, `llm`).
    pub name: &'a str,
    /// Local sau la distanță.
    pub location: Location,
    /// De încredere (doar nodul local, în v0.4).
    pub trusted: bool,
    /// Răspunde acum.
    pub online: bool,
    /// Starea și verificarea fiecărui backend: CPU, GPU, NPU.
    pub backends: [(BackendStatus, bool); 3],
    /// Nucleele CPU raportate.
    pub cpu_cores: u16,
    /// Memoria raportată (MiB).
    pub memory_mib: u32,
}

impl NodeDescriptor<'_> {
    /// Backend-ul `k` e disponibil și verificat pe acest nod.
    pub fn has(&self, k: BackendKind) -> bool {
        let (s, v) = self.backends[k as usize - 1];
        self.online && s == BackendStatus::Available && v
    }
}

/// Ce se plasează.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Workload {
    /// Un agent (proces cu mandat și date proprii).
    Agent,
    /// O cerere de inferență fără stare.
    Inference,
}

/// O decizie de plasare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentPlacement {
    /// Nodul ales.
    pub node: u32,
    /// Backend-ul ales.
    pub backend: BackendKind,
    /// Backend-ul preferat lipsea; s-a ales CPU.
    pub fallback: bool,
}

/// De ce nu există plasare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceError {
    /// Backend-ul obligatoriu nu există verificat pe niciun nod permis.
    RequiredUnavailable(BackendKind),
    /// Niciun nod permis nu are un backend utilizabil.
    NoNode,
}

impl PlaceError {
    /// Explicația în română.
    pub const fn ro(self) -> &'static str {
        match self {
            Self::RequiredUnavailable(BackendKind::Gpu) => {
                "GPU obligatoriu, dar niciun nod nu are un GPU implementat și verificat"
            }
            Self::RequiredUnavailable(BackendKind::Npu) => {
                "NPU obligatoriu, dar niciun nod nu are un NPU implementat și verificat"
            }
            Self::RequiredUnavailable(BackendKind::Cpu) => {
                "niciun nod nu are un CPU utilizabil pentru această cerere"
            }
            Self::NoNode => "niciun nod disponibil pentru această cerere",
        }
    }
}

/// Alege nodul și backend-ul (reguli în documentația modulului). Între noduri echivalente:
/// întâi cel local, apoi cel cu id mai mic.
pub fn place(
    nodes: &[NodeDescriptor<'_>],
    work: Workload,
    prefer: Option<BackendKind>,
    required: bool,
) -> Result<AgentPlacement, PlaceError> {
    let allowed = |n: &&NodeDescriptor<'_>| match work {
        Workload::Agent => n.location == Location::Local && n.trusted,
        Workload::Inference => true,
    };
    // Un agent are nevoie doar de CPU-ul nodului (procesele lui); o cerere de inferență
    // are nevoie de un backend de inferență utilizabil.
    let capable = |n: &&NodeDescriptor<'_>, k: BackendKind| match (work, k) {
        (Workload::Agent, BackendKind::Cpu) => n.online,
        _ => n.has(k),
    };
    let best = |k: BackendKind| {
        nodes
            .iter()
            .filter(allowed)
            .filter(|n| capable(n, k))
            .min_by_key(|n| (n.location as u8, n.id))
    };
    if let Some(k) = prefer {
        if let Some(n) = best(k) {
            return Ok(AgentPlacement {
                node: n.id,
                backend: k,
                fallback: false,
            });
        }
        if required {
            return Err(PlaceError::RequiredUnavailable(k));
        }
    }
    let n = best(BackendKind::Cpu).ok_or(PlaceError::NoNode)?;
    Ok(AgentPlacement {
        node: n.id,
        backend: BackendKind::Cpu,
        fallback: prefer.is_some_and(|k| k != BackendKind::Cpu),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use BackendStatus::*;

    const CPU_ONLY: [(BackendStatus, bool); 3] = [
        (Available, true),
        (NotImplemented, false),
        (NotImplemented, false),
    ];

    fn local(cpu_ok: bool) -> NodeDescriptor<'static> {
        NodeDescriptor {
            id: 0,
            name: "local",
            location: Location::Local,
            trusted: true,
            online: true,
            backends: if cpu_ok {
                CPU_ONLY
            } else {
                [(NotImplemented, false); 3]
            },
            cpu_cores: 1,
            memory_mib: 256,
        }
    }

    fn remote(id: u32, gpu: (BackendStatus, bool)) -> NodeDescriptor<'static> {
        NodeDescriptor {
            id,
            name: "dist",
            location: Location::Remote,
            trusted: false,
            online: true,
            backends: [(Available, true), gpu, (NotImplemented, false)],
            cpu_cores: 8,
            memory_mib: 32768,
        }
    }

    #[test]
    fn agentii_raman_pe_nodul_local_de_incredere() {
        let nodes = [remote(1, (Available, true)), local(true)];
        let p = place(&nodes, Workload::Agent, Some(BackendKind::Gpu), false).unwrap();
        assert_eq!((p.node, p.backend, p.fallback), (0, BackendKind::Cpu, true));
        assert_eq!(
            place(&nodes, Workload::Agent, Some(BackendKind::Gpu), true),
            Err(PlaceError::RequiredUnavailable(BackendKind::Gpu))
        );
        assert_eq!(
            place(
                &[remote(1, (Available, true))],
                Workload::Agent,
                None,
                false
            ),
            Err(PlaceError::NoNode)
        );
        // Fără inferență CPU locală, agentul tot rulează pe CPU-ul nodului local.
        let p = place(&[local(false)], Workload::Agent, None, false).unwrap();
        assert_eq!(
            (p.node, p.backend, p.fallback),
            (0, BackendKind::Cpu, false)
        );
    }

    #[test]
    fn inferenta_gpu_preferat_obligatoriu_si_fallback() {
        // Fără niciun GPU verificat: preferat → CPU (fallback); obligatoriu → refuz.
        let nodes = [local(false), remote(1, (NotImplemented, false))];
        let p = place(&nodes, Workload::Inference, Some(BackendKind::Gpu), false).unwrap();
        assert_eq!((p.node, p.backend, p.fallback), (1, BackendKind::Cpu, true));
        assert_eq!(
            place(&nodes, Workload::Inference, Some(BackendKind::Gpu), true),
            Err(PlaceError::RequiredUnavailable(BackendKind::Gpu))
        );
        // Un GPU raportat disponibil, dar neverificat, nu contează.
        let unverified = [local(true), remote(1, (Available, false))];
        assert!(
            place(
                &unverified,
                Workload::Inference,
                Some(BackendKind::Gpu),
                true
            )
            .is_err()
        );
        // Un GPU verificat pe un server partajat e ales.
        let with_gpu = [local(true), remote(2, (Available, true))];
        let p = place(&with_gpu, Workload::Inference, Some(BackendKind::Gpu), true).unwrap();
        assert_eq!(
            (p.node, p.backend, p.fallback),
            (2, BackendKind::Gpu, false)
        );
        // CPU: localul are prioritate.
        let p = place(
            &with_gpu,
            Workload::Inference,
            Some(BackendKind::Cpu),
            false,
        )
        .unwrap();
        assert_eq!((p.node, p.fallback), (0, false));
    }

    #[test]
    fn nod_offline_sau_eliminat() {
        let mut r = remote(1, (Available, true));
        r.online = false;
        let nodes = [local(false), r];
        assert_eq!(
            place(&nodes, Workload::Inference, None, false),
            Err(PlaceError::NoNode)
        );
        assert!(!r.has(BackendKind::Cpu));
        assert!(PlaceError::NoNode.ro().contains("niciun nod"));
    }
}
