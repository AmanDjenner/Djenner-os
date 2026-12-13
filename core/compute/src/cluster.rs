//! `ResourceManager` — registrul nodurilor și plasarea (ADR-0015 §4; cloud hibrid).
//!
//! În v0.4: un registru local (nodul DJENNER și nodul de inferență al laboratorului),
//! descoperirea resurselor prin actualizarea stării backend-urilor, plasarea după regulile
//! din `djenner_abi::cluster` și replasarea la eliminarea unui nod. **Nu** există încă
//! protocol de rețea între noduri DJENNER (v0.6+).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::cluster::{AgentPlacement, NodeDescriptor, PlaceError, Workload, place};
use djenner_abi::compute::{BackendKind, BackendStatus, Location};

/// Un nod (varianta cu date proprii a `NodeDescriptor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub id: u32,
    pub name: String,
    pub location: Location,
    pub trusted: bool,
    pub online: bool,
    /// (stare, verificat) pentru CPU, GPU, NPU.
    pub backends: [(BackendStatus, bool); 3],
    pub cpu_cores: u16,
    pub memory_mib: u32,
}

impl Node {
    /// Descriptorul ABI.
    pub fn descriptor(&self) -> NodeDescriptor<'_> {
        NodeDescriptor {
            id: self.id,
            name: &self.name,
            location: self.location,
            trusted: self.trusted,
            online: self.online,
            backends: self.backends,
            cpu_cores: self.cpu_cores,
            memory_mib: self.memory_mib,
        }
    }
}

/// O sarcină replasată: cheia și noua decizie.
pub type Replaced = (u64, Result<AgentPlacement, PlaceError>);

/// O cerere de plasare reținută (pentru replasare).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Demand {
    pub work: Workload,
    pub prefer: Option<BackendKind>,
    pub required: bool,
}

/// De ce a fost refuzată o modificare a registrului.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryError {
    /// Există deja un nod cu acest id sau nume.
    Duplicate,
    /// Nodul 0 este nodul local și nu poate fi înlocuit sau eliminat.
    LocalNode,
    /// Un nod la distanță nu poate fi declarat de încredere în v0.4.
    RemoteTrusted,
    /// Nodul nu există.
    NotFound,
}

impl RegistryError {
    /// Explicația în română.
    pub const fn ro(self) -> &'static str {
        match self {
            Self::Duplicate => "există deja un nod cu acest identificator sau nume",
            Self::LocalNode => "nodul local (0) nu poate fi înlocuit sau eliminat",
            Self::RemoteTrusted => "un nod la distanță nu poate fi de încredere în v0.4",
            Self::NotFound => "nodul nu există",
        }
    }
}

/// Registrul nodurilor și al plasărilor.
#[derive(Debug, Default)]
pub struct ResourceManager {
    nodes: Vec<Node>,
    placements: BTreeMap<u64, (Demand, Result<AgentPlacement, PlaceError>)>,
}

impl ResourceManager {
    /// Registru cu nodul local (id 0).
    pub fn new(local: Node) -> Self {
        Self {
            nodes: alloc::vec![Node {
                id: 0,
                location: Location::Local,
                trusted: true,
                ..local
            }],
            placements: BTreeMap::new(),
        }
    }

    /// Nodurile.
    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    /// Adaugă un nod (fără modificări în kernel: e doar o intrare în registru).
    pub fn add_node(&mut self, n: Node) -> Result<(), RegistryError> {
        if n.id == 0 {
            return Err(RegistryError::LocalNode);
        }
        if n.location == Location::Remote && n.trusted {
            return Err(RegistryError::RemoteTrusted);
        }
        if self.nodes.iter().any(|x| x.id == n.id || x.name == n.name) {
            return Err(RegistryError::Duplicate);
        }
        self.nodes.push(n);
        Ok(())
    }

    /// Descoperirea resurselor: starea curentă a backend-urilor unui nod.
    pub fn update(
        &mut self,
        id: u32,
        online: bool,
        backends: [(BackendStatus, bool); 3],
    ) -> Result<(), RegistryError> {
        let n = self
            .nodes
            .iter_mut()
            .find(|n| n.id == id)
            .ok_or(RegistryError::NotFound)?;
        n.online = online;
        n.backends = backends;
        Ok(())
    }

    fn descriptors(&self) -> Vec<NodeDescriptor<'_>> {
        self.nodes.iter().map(Node::descriptor).collect()
    }

    /// Plasează sarcina `key` și reține decizia.
    pub fn place(&mut self, key: u64, d: Demand) -> Result<AgentPlacement, PlaceError> {
        let r = place(&self.descriptors(), d.work, d.prefer, d.required);
        self.placements.insert(key, (d, r));
        r
    }

    /// Plasarea curentă a sarcinii `key`.
    pub fn placement(&self, key: u64) -> Option<Result<AgentPlacement, PlaceError>> {
        self.placements.get(&key).map(|(_, r)| *r)
    }

    /// Elimină un nod și replasează sarcinile care erau pe el. Întoarce replasările.
    pub fn remove_node(&mut self, id: u32) -> Result<Vec<Replaced>, RegistryError> {
        if id == 0 {
            return Err(RegistryError::LocalNode);
        }
        let i = self
            .nodes
            .iter()
            .position(|n| n.id == id)
            .ok_or(RegistryError::NotFound)?;
        self.nodes.remove(i);
        let affected: Vec<(u64, Demand)> = self
            .placements
            .iter()
            .filter(|(_, (_, r))| matches!(r, Ok(p) if p.node == id))
            .map(|(k, (d, _))| (*k, *d))
            .collect();
        Ok(affected
            .into_iter()
            .map(|(k, d)| (k, self.place(k, d)))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use BackendStatus::*;

    fn node(id: u32, name: &str, loc: Location, gpu: (BackendStatus, bool)) -> Node {
        Node {
            id,
            name: name.into(),
            location: loc,
            trusted: loc == Location::Local,
            online: true,
            backends: [(Available, true), gpu, (NotImplemented, false)],
            cpu_cores: 4,
            memory_mib: 4096,
        }
    }

    fn infer(prefer: Option<BackendKind>, required: bool) -> Demand {
        Demand {
            work: Workload::Inference,
            prefer,
            required,
        }
    }

    #[test]
    fn registrul_refuza_nodurile_invalide() {
        let mut rm =
            ResourceManager::new(node(0, "local", Location::Local, (NotImplemented, false)));
        let llm = node(1, "llm", Location::Remote, (NotImplemented, false));
        rm.add_node(llm.clone()).unwrap();
        assert_eq!(rm.add_node(llm.clone()), Err(RegistryError::Duplicate));
        assert_eq!(
            rm.add_node(node(0, "x", Location::Remote, (NotImplemented, false))),
            Err(RegistryError::LocalNode)
        );
        let mut t = node(5, "t", Location::Remote, (NotImplemented, false));
        t.trusted = true;
        assert_eq!(rm.add_node(t), Err(RegistryError::RemoteTrusted));
        assert_eq!(rm.remove_node(0), Err(RegistryError::LocalNode));
        assert_eq!(rm.remove_node(9), Err(RegistryError::NotFound));
        assert_eq!(rm.nodes().len(), 2);
    }

    #[test]
    fn server_gpu_partajat_adaugat_apoi_eliminat_replaseaza_pe_cpu() {
        let mut local = node(0, "local", Location::Local, (NotImplemented, false));
        local.backends[0] = (NotImplemented, false); // fără inferență locală
        let mut rm = ResourceManager::new(local);
        rm.add_node(node(1, "llm", Location::Remote, (NotImplemented, false)))
            .unwrap();
        // GPU preferat, fără GPU: CPU la distanță, cu „fallback”.
        let p = rm.place(10, infer(Some(BackendKind::Gpu), false)).unwrap();
        assert_eq!((p.node, p.backend, p.fallback), (1, BackendKind::Cpu, true));
        assert!(rm.place(11, infer(Some(BackendKind::Gpu), true)).is_err());
        // Un server GPU partajat apare (descoperit, verificat): cererile noi merg pe el.
        rm.add_node(node(2, "gpu-srv", Location::Remote, (Available, true)))
            .unwrap();
        let p = rm.place(12, infer(Some(BackendKind::Gpu), true)).unwrap();
        assert_eq!((p.node, p.backend), (2, BackendKind::Gpu));
        // Eliminarea serverului GPU: sarcina 12 (obligatoriu GPU) rămâne fără plasare,
        // nicio altă sarcină nu e afectată; kernelul nu e implicat.
        let moved = rm.remove_node(2).unwrap();
        assert_eq!(moved.len(), 1);
        assert_eq!(
            moved[0],
            (12, Err(PlaceError::RequiredUnavailable(BackendKind::Gpu)))
        );
        assert_eq!(rm.placement(10).unwrap().unwrap().node, 1);
        // Nodul llm cade (descoperire): eliminat → sarcina 10 nu mai are niciun nod.
        rm.update(
            1,
            false,
            [
                (Unavailable, true),
                (NotImplemented, false),
                (NotImplemented, false),
            ],
        )
        .unwrap();
        let moved = rm.remove_node(1).unwrap();
        assert_eq!(moved, [(10, Err(PlaceError::NoNode))]);
    }

    #[test]
    fn agentii_raman_locali() {
        let mut rm =
            ResourceManager::new(node(0, "local", Location::Local, (NotImplemented, false)));
        rm.add_node(node(1, "gpu-srv", Location::Remote, (Available, true)))
            .unwrap();
        let p = rm
            .place(
                1,
                Demand {
                    work: Workload::Agent,
                    prefer: Some(BackendKind::Gpu),
                    required: false,
                },
            )
            .unwrap();
        assert_eq!((p.node, p.backend, p.fallback), (0, BackendKind::Cpu, true));
    }
}
