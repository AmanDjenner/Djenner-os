//! Procesele din spațiul utilizator: încărcare ELF, spațiu de adrese propriu,
//! memorie anonimă cu cotă, terminare și eliberarea resurselor.
//! Proiect: docs/kernel/USERSPACE.md.

use crate::cap::{self, Cap};
use crate::memory::{self, USER_END};
use crate::scheduler::{self, TaskId};
use crate::sync::SpinLock;
use crate::{klog, mandate};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::boot::PAGE_SIZE;
use djenner_abi::error::ErrorCode;

mod programs {
    include!(concat!(env!("OUT_DIR"), "/user_programs.rs"));
}

/// Stiva utilizator: 64 KiB sub această adresă; pagina de dedesubt rămâne nemapată (gardă).
const USER_STACK_TOP: u64 = 0x0000_7FFF_FFF0_0000;
const USER_STACK_PAGES: u64 = 16;
/// Zona memoriei anonime (`MemoryMap` fără adresă cerută).
const HEAP_BASE: u64 = 0x0000_1000_0000_0000;
/// Cota implicită de memorie anonimă a unui proces.
pub const DEFAULT_QUOTA_PAGES: usize = (64 << 20) / PAGE_SIZE as usize;

/// Cum s-a încheiat (sau dacă rulează) un proces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Running,
    Exited(i64),
    /// Oprit de kernel după o eroare (acces interzis, instrucțiune privilegiată...).
    Faulted(String),
    /// Oprit din afară (ex. oprire de urgență).
    Killed(String),
}

struct Process {
    name: &'static str,
    pml4: u64,
    /// Paginile de memorie anonimă (adrese virtuale).
    anon: BTreeSet<u64>,
    heap_next: u64,
    quota_pages: usize,
    status: Status,
    mandate: Option<u64>,
    /// A executat cel puțin un syscall din inelul 3 (confirmat de CS-ul salvat).
    saw_ring3: bool,
    /// Procesul care l-a creat prin `ProcessCreate` (`None` = kernelul / consola).
    parent: Option<TaskId>,
    started_ns: u64,
    /// Dispozitivele PCI folosite (adrese): DMA-ul lor se oprește la terminare.
    devices: Vec<u32>,
}

/// Cine poate porni un program din consola de administrare (`porneste`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Launch {
    /// Program obișnuit: poate rula și fără mandat.
    Free,
    /// Agent: pornește doar sub un mandat (`--mandat <ID>`).
    NeedsMandate,
    /// Serviciu de sistem sau program intern al testelor: nu se pornește manual.
    Internal,
}

/// Politica de lansare. Programele necunoscute politicii sunt interne (refuz implicit).
pub fn launch_policy(name: &str) -> Option<Launch> {
    programs::PROGRAMS.iter().find(|(n, _)| *n == name)?;
    Some(match name {
        "hello" | "iso_a" | "iso_b" | "memtest" | "badsys" | "spin" => Launch::Free,
        n if n.starts_with("attack_") => Launch::Free,
        "agent_demo" | "agent_ajutor" | "agent_standard" | "agent_autonom" | "agent_ostil"
        | "agent_spin" | "agent_ai" | "agent_lucrator" | "atac_sondare" | "atac_incidente"
        | "agent_retea" => Launch::NeedsMandate,
        _ => Launch::Internal,
    })
}

/// Ce afișează consola despre un proces.
pub struct Info {
    pub name: &'static str,
    pub status: Status,
    pub mandate: Option<u64>,
    pub anon_pages: usize,
    pub quota_pages: usize,
    pub parent: Option<TaskId>,
    pub saw_ring3: bool,
    pub started_ns: u64,
}

/// Detaliile unui proces (și după terminare).
pub fn info(id: TaskId) -> Option<Info> {
    PROCS.lock().get(&id).map(|p| Info {
        name: p.name,
        status: p.status.clone(),
        mandate: p.mandate,
        anon_pages: p.anon.len(),
        quota_pages: p.quota_pages,
        parent: p.parent,
        saw_ring3: p.saw_ring3,
        started_ns: p.started_ns,
    })
}

static PROCS: SpinLock<BTreeMap<TaskId, Process>> = SpinLock::new(BTreeMap::new());

/// Numele programelor din imaginea de boot.
pub fn program_names() -> impl Iterator<Item = &'static str> {
    programs::PROGRAMS.iter().map(|(n, _)| *n)
}

fn load(pml4: u64, image: &[u8]) -> Result<u64, ErrorCode> {
    let elf = djenner_elf::Elf::parse(image).map_err(|_| ErrorCode::InvalidArgument)?;
    for seg in elf.load_segments() {
        let seg = seg.map_err(|_| ErrorCode::InvalidArgument)?;
        let end = seg
            .vaddr
            .checked_add(seg.mem_size)
            .ok_or(ErrorCode::InvalidArgument)?;
        if seg.vaddr < PAGE_SIZE || end > USER_END || seg.file_size > seg.mem_size {
            return Err(ErrorCode::InvalidArgument);
        }
        if seg.flags.write && seg.flags.execute {
            return Err(ErrorCode::InvalidArgument); // W^X și pentru programe
        }
        let data = elf.segment_data(&seg);
        let mut va = seg.vaddr & !(PAGE_SIZE - 1);
        while va < end {
            if memory::user_page(pml4, va).is_some() {
                memory::widen_user_page(pml4, va, seg.flags.write, seg.flags.execute);
            } else {
                let f = memory::alloc_frame().ok_or(ErrorCode::NoMemory)?;
                memory::map_user(pml4, va, f, seg.flags.write, seg.flags.execute)?;
            }
            va += PAGE_SIZE;
        }
        // Copiem conținutul prin maparea fizică (paginile de cod nu sunt scriptibile pentru proces).
        let mut off = 0u64;
        while off < data.len() as u64 {
            let va = seg.vaddr + off;
            let pte = memory::user_page(pml4, va).ok_or(ErrorCode::InvalidArgument)?;
            let in_page = va % PAGE_SIZE;
            let n = (PAGE_SIZE - in_page).min(data.len() as u64 - off);
            let dst = memory::phys_to_virt((pte & 0x000F_FFFF_FFFF_F000) + in_page) as *mut u8;
            // SAFETY: `dst` indică `n` octeți din cadrul tocmai alocat pentru proces.
            unsafe {
                core::ptr::copy_nonoverlapping(data[off as usize..].as_ptr(), dst, n as usize)
            };
            off += n;
        }
    }
    if elf.entry < PAGE_SIZE || elf.entry >= USER_END {
        return Err(ErrorCode::InvalidArgument);
    }
    for i in 0..USER_STACK_PAGES {
        let f = memory::alloc_frame().ok_or(ErrorCode::NoMemory)?;
        memory::map_user(pml4, USER_STACK_TOP - (i + 1) * PAGE_SIZE, f, true, false)?;
    }
    Ok(elf.entry)
}

/// Pornește programul `name` din imaginea de boot, cu capabilitățile `caps`
/// (handle-urile 1, 2, ... în ordine) și, opțional, sub mandatul `mandate`.
pub fn spawn(name: &str, caps: Vec<Cap>, mandate_id: Option<u64>) -> Result<TaskId, ErrorCode> {
    spawn_child(name, caps, mandate_id, None)
}

/// Ca [`spawn`], cu părintele cunoscut înainte ca procesul să ruleze (pentru registrul
/// agenților, care primește identitatea completă înaintea primei instrucțiuni a agentului).
pub fn spawn_child(
    name: &str,
    caps: Vec<Cap>,
    mandate_id: Option<u64>,
    parent: Option<TaskId>,
) -> Result<TaskId, ErrorCode> {
    let &(pname, image) = programs::PROGRAMS
        .iter()
        .find(|(n, _)| *n == name)
        .ok_or(ErrorCode::NotFound)?;
    let pml4 = memory::new_address_space()?;
    let entry = match load(pml4, image) {
        Ok(e) => e,
        Err(e) => {
            memory::destroy_user_half(pml4);
            let _ = memory::free_frame(pml4);
            return Err(e);
        }
    };
    // Rsp aliniat ca la intrarea într-o funcție (adresa de întoarcere „lipsă”).
    let id = match scheduler::spawn_user(pname, pml4, entry, USER_STACK_TOP - 8) {
        Ok(id) => id,
        Err(e) => {
            memory::destroy_user_half(pml4);
            let _ = memory::free_frame(pml4);
            return Err(e);
        }
    };
    let quota = mandate_id
        .and_then(mandate::memory_quota_pages)
        .unwrap_or(DEFAULT_QUOTA_PAGES);
    PROCS.lock().insert(
        id,
        Process {
            name: pname,
            pml4,
            anon: BTreeSet::new(),
            heap_next: HEAP_BASE,
            quota_pages: quota,
            status: Status::Running,
            mandate: mandate_id,
            saw_ring3: false,
            parent,
            started_ns: crate::time::uptime_ns(),
            devices: Vec::new(),
        },
    );
    if let Some(m) = mandate_id {
        mandate::attach(m, id);
    }
    for c in caps {
        cap::insert_for(id, c);
    }
    klog!(Info, Services, "proces {id} „{pname}” pornit în inelul 3");
    if let Some(m) = mandate_id {
        // Admisia (managerul de resurse), înainte de prima instrucțiune a agentului.
        if let Err(why) = crate::resources::admit(id, m) {
            terminate(
                id,
                Status::Killed(alloc::format!("resurse insuficiente: {why}")),
            );
            return Err(ErrorCode::NoMemory);
        }
        // Registrul îl cunoaște înainte să ruleze.
        crate::control::agent_up(id);
        crate::secjournal::event_m(
            djenner_abi::secev::EventKind::ProcSpawn,
            djenner_abi::secev::Severity::Info,
            id,
            m,
            [0; 4],
            pname,
        );
    }
    scheduler::set_paused(id, false);
    Ok(id)
}

/// Starea unui proces (rămâne disponibilă și după terminare).
pub fn status(id: TaskId) -> Option<Status> {
    PROCS.lock().get(&id).map(|p| p.status.clone())
}

/// `true` dacă procesul a executat cod (și syscall-uri) în inelul 3.
pub fn saw_ring3(id: TaskId) -> bool {
    PROCS.lock().get(&id).is_some_and(|p| p.saw_ring3)
}

/// Marchează că procesul a intrat în kernel dintr-un syscall cu CS de inel 3.
pub fn note_ring3(id: TaskId) {
    if let Some(p) = PROCS.lock().get_mut(&id) {
        p.saw_ring3 = true;
    }
}

/// Mandatul procesului, dacă există.
pub fn mandate_of(id: TaskId) -> Option<u64> {
    PROCS.lock().get(&id).and_then(|p| p.mandate)
}

/// Numele programului.
pub fn name_of(id: TaskId) -> Option<&'static str> {
    PROCS.lock().get(&id).map(|p| p.name)
}

/// Procesele care rulează.
pub fn running() -> Vec<(TaskId, &'static str)> {
    PROCS
        .lock()
        .iter()
        .filter(|(_, p)| p.status == Status::Running)
        .map(|(id, p)| (*id, p.name))
        .collect()
}

/// Primul proces cu numele `name` creat după `pid` (ex. copilul unui proces).
pub fn find_after(pid: TaskId, name: &str) -> Option<TaskId> {
    PROCS
        .lock()
        .iter()
        .find(|(id, p)| **id > pid && p.name == name)
        .map(|(id, _)| *id)
}

/// Pagini de memorie anonimă folosite de proces.
pub fn anon_pages(id: TaskId) -> usize {
    PROCS.lock().get(&id).map_or(0, |p| p.anon.len())
}

/// Încheie procesul `id` cu starea dată: închide capabilitățile, eliberează
/// memoria și îl scoate din planificare. Funcționează și pentru procesul curent.
pub fn terminate(id: TaskId, status: Status) {
    let (pml4, pages, m) = {
        let mut procs = PROCS.lock();
        let Some(p) = procs.get_mut(&id) else { return };
        if p.status != Status::Running {
            return;
        }
        p.status = status.clone();
        let pages = p.anon.len();
        p.anon.clear();
        // Dispozitivul nu mai are voie să scrie prin DMA în paginile care se eliberează.
        for d in p.devices.drain(..) {
            crate::pci::disable_bus_master(d);
        }
        (p.pml4, pages, p.mandate)
    };
    // Memoria procesului se întoarce în limita mandatului.
    if let Some(m) = m {
        mandate::release_memory(m, pages);
    }
    scheduler::mark_dead(id);
    crate::contain::forget(id);
    crate::guard::forget(id);
    cap::destroy_space(id);
    let freed = memory::destroy_user_half(pml4);
    mandate::detach(id);
    let what = match &status {
        Status::Exited(c) => alloc::format!("s-a încheiat cu codul {c}"),
        Status::Faulted(why) => alloc::format!("a fost oprit de kernel: {why}"),
        Status::Killed(why) => alloc::format!("a fost oprit: {why}"),
        Status::Running => String::new(),
    };
    let lvl_err = matches!(status, Status::Faulted(_));
    let name = name_of(id).unwrap_or("?");
    if m.is_some() {
        crate::control::agent_down(id, &what);
        crate::resources::release(id);
    }
    if lvl_err || m.is_some() {
        crate::secjournal::event_m(
            if lvl_err {
                djenner_abi::secev::EventKind::ProcFault
            } else {
                djenner_abi::secev::EventKind::ProcExit
            },
            if lvl_err {
                djenner_abi::secev::Severity::Medium
            } else {
                djenner_abi::secev::Severity::Info
            },
            id,
            m.unwrap_or(0),
            [
                match &status {
                    Status::Exited(c) => *c as u64,
                    _ => 0,
                },
                0,
                0,
                0,
            ],
            &what,
        );
    }
    if lvl_err {
        klog!(
            Warn,
            Services,
            "proces {id} „{name}” {what}; {freed} cadre eliberate"
        );
    } else {
        klog!(
            Info,
            Services,
            "proces {id} „{name}” {what}; {freed} cadre eliberate"
        );
    }
}

/// Cota de pagini anonime a procesului (limitele din `guard`).
pub fn set_quota(id: TaskId, pages: usize) {
    if let Some(p) = PROCS.lock().get_mut(&id) {
        p.quota_pages = pages;
    }
}

/// Procesele copil în viață ale lui `parent`.
pub fn live_children(parent: TaskId) -> usize {
    PROCS
        .lock()
        .values()
        .filter(|p| p.parent == Some(parent) && p.status == Status::Running)
        .count()
}

/// Mapează `len` octeți de memorie anonimă (zero) în procesul `id`.
pub fn map_anon(id: TaskId, hint: u64, len: u64, writable: bool) -> Result<u64, ErrorCode> {
    if len == 0 {
        return Err(ErrorCode::InvalidArgument);
    }
    let pages = len.div_ceil(PAGE_SIZE);
    let mut procs = PROCS.lock();
    let p = procs.get_mut(&id).ok_or(ErrorCode::NotFound)?;
    if (p.anon.len() as u64).saturating_add(pages) > p.quota_pages as u64 {
        return Err(ErrorCode::NoMemory);
    }
    let start = if hint == 0 {
        p.heap_next
    } else {
        if !hint.is_multiple_of(PAGE_SIZE) || hint < HEAP_BASE / 2 {
            return Err(ErrorCode::InvalidArgument);
        }
        hint
    };
    let end = start
        .checked_add(pages * PAGE_SIZE)
        .ok_or(ErrorCode::InvalidArgument)?;
    if end > USER_STACK_TOP - (USER_STACK_PAGES + 1) * PAGE_SIZE {
        return Err(ErrorCode::InvalidArgument);
    }
    let mut va = start;
    while va < end {
        if memory::user_page(p.pml4, va).is_some() {
            return Err(ErrorCode::InvalidArgument);
        }
        va += PAGE_SIZE;
    }
    let mut va = start;
    while va < end {
        let mapped = memory::alloc_frame()
            .ok_or(ErrorCode::NoMemory)
            .and_then(|f| {
                memory::map_user(p.pml4, va, f, writable, false).inspect_err(|_| {
                    let _ = memory::free_frame(f);
                })
            });
        if let Err(e) = mapped {
            // Anulăm ce am mapat deja: fără alocări parțiale.
            let mut back = start;
            while back < va {
                if let Ok(f) = memory::unmap_user(p.pml4, back) {
                    let _ = memory::free_frame(f);
                }
                p.anon.remove(&back);
                back += PAGE_SIZE;
            }
            return Err(e);
        }
        p.anon.insert(va);
        va += PAGE_SIZE;
    }
    if hint == 0 {
        p.heap_next = end + PAGE_SIZE; // o pagină de gardă între regiuni
    }
    Ok(start)
}

/// Mapează registrele unui dispozitiv (`pages` pagini de la `phys`) în procesul `id`.
/// Paginile nu intră în cotă și nu se eliberează în PMM.
pub fn map_device(id: TaskId, device: u32, phys: u64, pages: u64) -> Result<u64, ErrorCode> {
    let mut procs = PROCS.lock();
    let p = procs.get_mut(&id).ok_or(ErrorCode::NotFound)?;
    let start = p.heap_next;
    let end = start + pages * PAGE_SIZE;
    if end > USER_STACK_TOP - (USER_STACK_PAGES + 1) * PAGE_SIZE {
        return Err(ErrorCode::NoMemory);
    }
    for i in 0..pages {
        memory::map_user_device(p.pml4, start + i * PAGE_SIZE, phys + i * PAGE_SIZE)?;
    }
    p.heap_next = end + PAGE_SIZE;
    if !p.devices.contains(&device) {
        p.devices.push(device);
    }
    Ok(start)
}

/// O pagină anonimă pentru DMA: `(adresă virtuală, adresă fizică)`. Intră în cota procesului.
pub fn dma_page(id: TaskId, device: u32) -> Result<(u64, u64), ErrorCode> {
    let va = map_anon(id, 0, PAGE_SIZE, true)?;
    let mut procs = PROCS.lock();
    let p = procs.get_mut(&id).ok_or(ErrorCode::NotFound)?;
    let phys = memory::user_page(p.pml4, va).ok_or(ErrorCode::NotFound)? & 0x000F_FFFF_FFFF_F000;
    if !p.devices.contains(&device) {
        p.devices.push(device);
    }
    Ok((va, phys))
}

/// Eliberează pagini mapate cu [`map_anon`]. Toate paginile trebuie să fie anonime.
pub fn unmap_anon(id: TaskId, addr: u64, len: u64) -> Result<(), ErrorCode> {
    if len == 0 || !addr.is_multiple_of(PAGE_SIZE) {
        return Err(ErrorCode::InvalidArgument);
    }
    let pages = len.div_ceil(PAGE_SIZE);
    let mut procs = PROCS.lock();
    let p = procs.get_mut(&id).ok_or(ErrorCode::NotFound)?;
    let all = (0..pages).all(|i| p.anon.contains(&(addr + i * PAGE_SIZE)));
    if !all {
        return Err(ErrorCode::InvalidArgument);
    }
    for i in 0..pages {
        let va = addr + i * PAGE_SIZE;
        p.anon.remove(&va);
        if let Ok(f) = memory::unmap_user(p.pml4, va) {
            let _ = memory::free_frame(f);
        }
    }
    Ok(())
}
