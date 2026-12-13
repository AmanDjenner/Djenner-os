//! Registrul nodurilor pentru consolă (ADR-0015, docs/architecture/HYBRID_AI_CLOUD.md).
//!
//! Kernelul nu plasează nimic și nu vorbește cu alte noduri: construiește, la cerere, un
//! `ResourceManager` din starea reală (nodul local + backend-urile raportate de serviciul
//! `ai`) ca administratorul să vadă nodurile și deciziile de plasare.

use crate::{memory, services};
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::cluster::Workload;
use djenner_abi::compute::{self, BackendInfo, BackendKind, BackendStatus, Location};
use djenner_compute::cluster::{Demand, Node, ResourceManager};

/// Un backend, așa cum îl raportează serviciul `ai`.
pub struct Backend {
    pub kind: BackendKind,
    pub status: BackendStatus,
    pub verified: bool,
    pub location: Location,
    pub provider: String,
    pub node: String,
    pub detail: String,
}

/// Backend-urile raportate de serviciul `ai` (gol dacă serviciul nu rulează).
pub fn backends() -> Result<Vec<Backend>, String> {
    let b = services::call_bytes("ai", compute::BACKENDS, &[])?;
    let mut out = Vec::new();
    BackendInfo::decode_list(&b, |i| {
        out.push(Backend {
            kind: i.kind,
            status: i.status,
            verified: i.verified,
            location: i.location,
            provider: i.provider.into(),
            node: i.node.into(),
            detail: i.detail.into(),
        })
    })
    .map_err(|_| String::from("răspuns BACKENDS invalid"))?;
    Ok(out)
}

/// Registrul: nodul local (procesele agenților; fără inferență nativă) și un nod la distanță
/// pentru fiecare furnizor la distanță raportat de `ai`.
pub fn registry(list: &[Backend]) -> ResourceManager {
    let (_, total) = memory::frame_stats();
    let local_inference = |k: BackendKind| {
        list.iter()
            .find(|b| b.kind == k && b.location == Location::Local)
            .map_or((BackendStatus::NotImplemented, false), |b| {
                (b.status, b.verified)
            })
    };
    let mut rm = ResourceManager::new(Node {
        id: 0,
        name: "local".into(),
        location: Location::Local,
        trusted: true,
        online: true,
        backends: [
            local_inference(BackendKind::Cpu),
            local_inference(BackendKind::Gpu),
            local_inference(BackendKind::Npu),
        ],
        cpu_cores: 1,
        memory_mib: ((total * 4096) >> 20) as u32,
    });
    for (id, b) in (1..).zip(list.iter().filter(|b| b.location == Location::Remote)) {
        let mut backends = [(BackendStatus::NotImplemented, false); 3];
        backends[b.kind as usize - 1] = (b.status, b.verified);
        let _ = rm.add_node(Node {
            id,
            name: b.node.clone(),
            location: Location::Remote,
            trusted: false,
            online: b.status == BackendStatus::Available,
            backends,
            cpu_cores: 0,
            memory_mib: 0,
        });
    }
    rm
}

/// Cererile-tip afișate de `noduri`: (descriere, cerere).
pub fn demo_demands() -> [(&'static str, Demand); 4] {
    let d = |work, prefer, required| Demand {
        work,
        prefer,
        required,
    };
    [
        (
            "agent (proces cu mandat și date)",
            d(Workload::Agent, None, false),
        ),
        (
            "inferență, orice backend",
            d(Workload::Inference, None, false),
        ),
        (
            "inferență, GPU preferat",
            d(Workload::Inference, Some(BackendKind::Gpu), false),
        ),
        (
            "inferență, GPU obligatoriu",
            d(Workload::Inference, Some(BackendKind::Gpu), true),
        ),
    ]
}
