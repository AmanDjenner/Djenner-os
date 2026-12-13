//! Registrul serviciilor. Serviciile `log` și `monitor` sunt **procese din
//! spațiul utilizator** (user/programs/src/bin/{log,monitor}.rs); kernelul doar
//! le pornește, le dă capabilitățile și ține evidența numelor pentru
//! `ServiceConnect`. Comunicarea are loc numai prin IPC (`ChannelCall`).

use crate::cap::Cap;
use crate::scheduler::{self, TaskId};
use crate::sync::SpinLock;
use crate::{apic, ipc, memory, process, time};
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::cap::{Handle, ObjectKind, Rights, service_object};
use djenner_abi::error::ErrorCode;
use djenner_abi::ipc::{MessageHeader, PAYLOAD_MAX, label};
use djenner_abi::mandate::Domain;
use djenner_abi::sysinfo::SystemStats;

/// `log`: scrie payload-ul (text UTF-8) în jurnalul sistemului.
pub const LOG_WRITE: u32 = label::SERVICE_BASE + 1;

struct Entry {
    name: &'static str,
    /// Capătul client principal, în spațiul firului kernelului (task 0).
    client: Handle,
    pid: TaskId,
    /// Domeniul (ADR-0007) verificat când un agent cu mandat se conectează.
    domain: Domain,
}

static REGISTRY: SpinLock<Vec<Entry>> = SpinLock::new(Vec::new());

/// Pornește un serviciu din imaginea de boot și îl înregistrează sub `name`.
/// Serviciul primește capătul de ascultare la handle-ul 1 și `extra` după el.
pub fn register(
    name: &'static str,
    program: &str,
    domain: Domain,
    extra: Vec<Cap>,
) -> Result<TaskId, ErrorCode> {
    // Capătul client stă în spațiul task-ului 0, chiar dacă serviciul e (re)pornit dintr-un
    // alt fir al kernelului (ex. `sec-paznic`).
    let (client_cap, server_cap) = ipc::channel_caps();
    let client = crate::cap::insert_for(0, client_cap);
    let mut caps = alloc::vec![server_cap];
    caps.extend(extra);
    let pid = match process::spawn(program, caps, None) {
        Ok(p) => p,
        Err(e) => {
            if let Ok(c) = crate::cap::remove_in(0, client) {
                ipc::release(&c);
            }
            return Err(e);
        }
    };
    let mut reg = REGISTRY.lock();
    if let Some(old) = reg.iter().position(|e| e.name == name) {
        let e = reg.remove(old);
        drop(reg);
        if let Ok(c) = crate::cap::remove_in(0, e.client) {
            ipc::release(&c);
        }
        reg = REGISTRY.lock();
    }
    reg.push(Entry {
        name,
        client,
        pid,
        domain,
    });
    Ok(pid)
}

/// Pornește serviciile de bază.
pub fn start() -> Result<(), ErrorCode> {
    register("log", "log", Domain::Workspace, Vec::new())?;
    let sysinfo = Cap::new(
        ObjectKind::Service,
        service_object::SYSTEM_INFO,
        Rights::READ,
    );
    register("monitor", "monitor", Domain::Services, alloc::vec![sysinfo])?;
    // Serviciul de stocare pornește doar dacă există un disc virtio (ADR-0013). Accesul
    // clienților cere domeniul „spațiul de lucru”; spațiul de nume îl dă kernelul (`BIND`).
    if let Some(disk) = crate::pci::virtio_blk() {
        let dev = Cap::new(ObjectKind::Device, u64::from(disk.address), Rights::MANAGE);
        register("stocare", "stocare", Domain::Workspace, alloc::vec![dev])?;
    }
    // Serviciul de rețea pornește doar dacă există o placă virtio-net (ADR-0010).
    if let Some(nic) = crate::pci::virtio_net() {
        let dev = Cap::new(ObjectKind::Device, u64::from(nic.address), Rights::MANAGE);
        // Handle 3: jurnalul de securitate (doar adăugare), pentru refuzurile pazei
        // punctelor de inferență (ADR-0016 §2).
        let audit = Cap::new(ObjectKind::AuditLog, 0, Rights::APPEND);
        register(
            "retea",
            "retea",
            Domain::LocalNetwork,
            alloc::vec![dev, audit],
        )?;
        let client = REGISTRY
            .lock()
            .iter()
            .find(|e| e.name == "retea")
            .map(|e| e.client);
        if let Some(c) = client.and_then(|h| crate::cap::get(h).ok()) {
            crate::pci::bind(nic.address, c);
        }
        crate::pci::start_delivery()?;
        // Serviciul de comunicare AI (ADR-0011): vorbește cu modelul prin `retea`.
        let directory = Cap::new(ObjectKind::Service, service_object::DIRECTORY, Rights::READ);
        register("ai", "ai", Domain::LocalNetwork, alloc::vec![directory])?;
    }
    Ok(())
}

/// Domeniul unui serviciu înregistrat.
pub fn domain_of(name: &str) -> Option<Domain> {
    REGISTRY
        .lock()
        .iter()
        .find(|e| e.name == name)
        .map(|e| e.domain)
}

/// Procesul care implementează serviciul.
pub fn pid_of(name: &str) -> Option<TaskId> {
    REGISTRY
        .lock()
        .iter()
        .find(|e| e.name == name)
        .map(|e| e.pid)
}

/// Lista serviciilor: (nume, proces, rulează).
pub fn list() -> Vec<(&'static str, TaskId, bool)> {
    REGISTRY
        .lock()
        .iter()
        .map(|e| {
            (
                e.name,
                e.pid,
                process::status(e.pid) == Some(process::Status::Running),
            )
        })
        .collect()
}

/// Un handle `SEND` către serviciul `name`, în spațiul task-ului curent.
pub fn connect(name: &str) -> Result<Handle, ErrorCode> {
    let client = REGISTRY
        .lock()
        .iter()
        .find(|e| e.name == name)
        .map(|e| e.client)
        .ok_or(ErrorCode::NotFound)?;
    ipc::derive_between(0, client, Rights::SEND, scheduler::current_id())
}

/// Serviciul al cărui capăt client e obiectul de canal `object` (capetele derivate de
/// `ServiceConnect` împart obiectul cu cel din registru): numele și domeniul.
pub fn by_object(object: u64) -> Option<(&'static str, Domain)> {
    let reg = REGISTRY.lock();
    reg.iter()
        .find(|e| crate::cap::get_in(0, e.client).is_ok_and(|c| c.object == object))
        .map(|e| (e.name, e.domain))
}

/// Cerere-răspuns către un serviciu, din firul kernelului (consola, testele).
pub fn call(name: &str, lbl: u32, payload: &[u8]) -> Result<(MessageHeader, String), ErrorCode> {
    let client = REGISTRY
        .lock()
        .iter()
        .find(|e| e.name == name)
        .map(|e| e.client)
        .ok_or(ErrorCode::NotFound)?;
    let mut buf = alloc::vec![0u8; PAYLOAD_MAX];
    let m = ipc::call(client, lbl, payload, &mut buf)?;
    let text = String::from_utf8_lossy(&buf[..m.payload_len as usize]).into_owned();
    Ok((m, text))
}

/// Ca [`call`], dar întoarce răspunsul binar și `Err(text)` dacă serviciul a
/// răspuns cu indicatorul `ERROR` (explicația lui, în română).
pub fn call_bytes(name: &str, lbl: u32, payload: &[u8]) -> Result<Vec<u8>, String> {
    let client = REGISTRY
        .lock()
        .iter()
        .find(|e| e.name == name)
        .map(|e| e.client)
        .ok_or_else(|| alloc::format!("serviciul „{name}” nu rulează"))?;
    let mut buf = alloc::vec![0u8; PAYLOAD_MAX];
    let m =
        ipc::call(client, lbl, payload, &mut buf).map_err(|e| String::from(e.description_ro()))?;
    buf.truncate(m.payload_len as usize);
    if m.flags.contains(djenner_abi::ipc::MessageFlags::ERROR) {
        return Err(String::from_utf8_lossy(&buf).into_owned());
    }
    Ok(buf)
}

/// Trimite unui serviciu un mesaj al kernelului (expeditor 0), fără răspuns. Doar
/// consola îl folosește (ex. configurarea serviciului `ai`); agenții nu pot trimite
/// mesaje cu expeditorul 0.
pub fn post(name: &str, lbl: u32, payload: &[u8]) -> Result<(), ErrorCode> {
    let client = REGISTRY
        .lock()
        .iter()
        .find(|e| e.name == name)
        .map(|e| e.client)
        .ok_or(ErrorCode::NotFound)?;
    ipc::post(crate::cap::get(client)?, lbl, payload)
}

/// Capabilitatea de trimitere către serviciul `name`, pentru firele kernelului care nu au
/// handle-ul în spațiul lor de capabilități (ex. `jurnal-disc`, ca la `pci::bind`).
pub fn client_cap(name: &str) -> Option<crate::cap::Cap> {
    let client = REGISTRY
        .lock()
        .iter()
        .find(|e| e.name == name)
        .map(|e| e.client)?;
    // Capetele client stau în spațiul task-ului 0, oricare ar fi firul kernelului apelant.
    crate::cap::get_in(0, client).ok()
}

/// Statisticile întoarse de syscall-ul `SystemInfo`.
pub fn system_stats() -> SystemStats {
    let (free, total) = memory::frame_stats();
    let (hf, ht) = memory::heap_stats();
    SystemStats {
        uptime_ns: time::uptime_ns(),
        timer_ticks: apic::ticks(),
        context_switches: scheduler::switches(),
        free_frames: free as u64,
        total_frames: total as u64,
        heap_free: hf as u64,
        heap_total: ht as u64,
        tasks: scheduler::list().len() as u64,
        processes: process::running().len() as u64,
    }
}
