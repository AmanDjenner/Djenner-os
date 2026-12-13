//! Enumerarea PCI și pregătirea dispozitivelor pentru driverele din spațiul
//! utilizator (ADR-0010). Kernelul nu conține drivere: citește spațiul de
//! configurare, dimensionează BAR-urile, activează decodarea memoriei și
//! bus-mastering-ul și programează MSI-X către un vector propriu dispozitivului.

use crate::arch::{inl, outl};
use crate::cap::Cap;
use crate::memory::{self, flags};
use crate::sync::SpinLock;
use crate::{apic, interrupts, klog, scheduler};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use djenner_abi::device::{BAR_COUNT, Bar, DeviceInfo};
use djenner_abi::error::ErrorCode;

const CONFIG_ADDRESS: u16 = 0xCF8;
const CONFIG_DATA: u16 = 0xCFC;
/// Primul vector de întrerupere pentru dispozitive.
const FIRST_VECTOR: u8 = 0x50;
/// Fereastra virtuală a kernelului pentru registrele MSI-X (aceeași intrare PML4 ca heap-ul,
/// deci vizibilă în toate spațiile de adrese).
const MMIO_WINDOW: u64 = memory::HEAP_START + 0x4000_0000;
static MMIO_NEXT: AtomicU64 = AtomicU64::new(MMIO_WINDOW);

const CMD_IO: u32 = 1;
const CMD_MEMORY: u32 = 1 << 1;
const CMD_BUS_MASTER: u32 = 1 << 2;
const CMD_INTX_DISABLE: u32 = 1 << 10;
const CAP_MSIX: u8 = 0x11;

/// Un dispozitiv găsit la enumerare.
pub struct Device {
    pub info: DeviceInfo,
    /// Întreruperi primite (numărate de rutina de întrerupere).
    irqs: AtomicU32,
    /// Întreruperi deja livrate serviciului.
    delivered: AtomicU32,
}

static DEVICES: SpinLock<Vec<&'static Device>> = SpinLock::new(Vec::new());
/// Firul care livrează întreruperile ca mesaje IPC.
static DELIVERY: AtomicU64 = AtomicU64::new(0);

fn address(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    0x8000_0000
        | (u32::from(bus) << 16)
        | (u32::from(dev) << 11)
        | (u32::from(func) << 8)
        | u32::from(offset & 0xFC)
}

fn bdf(a: u32) -> (u8, u8, u8) {
    ((a >> 16) as u8, (a >> 8) as u8, a as u8)
}

/// Citește 32 de biți din spațiul de configurare.
pub fn read32(addr: u32, offset: u8) -> u32 {
    let (b, d, f) = bdf(addr);
    let _g = CONFIG_LOCK.lock();
    // SAFETY: mecanismul de configurare #1 (porturile 0xCF8/0xCFC), sub lacăt.
    unsafe {
        outl(CONFIG_ADDRESS, address(b, d, f, offset));
        inl(CONFIG_DATA)
    }
}

fn write32(addr: u32, offset: u8, value: u32) {
    let (b, d, f) = bdf(addr);
    let _g = CONFIG_LOCK.lock();
    // SAFETY: ca la `read32`.
    unsafe {
        outl(CONFIG_ADDRESS, address(b, d, f, offset));
        outl(CONFIG_DATA, value);
    }
}

static CONFIG_LOCK: SpinLock<()> = SpinLock::new(());

/// Citește 1, 2 sau 4 octeți (aliniați) din spațiul de configurare.
pub fn read(addr: u32, offset: u16, len: u8) -> Result<u32, ErrorCode> {
    if offset > 0xFF || !matches!(len, 1 | 2 | 4) || !offset.is_multiple_of(u16::from(len)) {
        return Err(ErrorCode::InvalidArgument);
    }
    let v = read32(addr, offset as u8);
    let shift = u32::from(offset & 3) * 8;
    Ok(match len {
        4 => v,
        2 => (v >> shift) & 0xFFFF,
        _ => (v >> shift) & 0xFF,
    })
}

/// Dimensionează BAR-urile (cu decodarea dezactivată pe durata probei).
fn bars(addr: u32) -> [Bar; BAR_COUNT] {
    let mut out = [Bar::default(); BAR_COUNT];
    let cmd = read32(addr, 0x04);
    write32(addr, 0x04, cmd & !(CMD_IO | CMD_MEMORY));
    let mut i = 0;
    while i < BAR_COUNT {
        let off = 0x10 + 4 * i as u8;
        let orig = read32(addr, off);
        write32(addr, off, 0xFFFF_FFFF);
        let probe = read32(addr, off);
        write32(addr, off, orig);
        if orig & 1 == 1 {
            let size = (!(probe & 0xFFFF_FFFC)).wrapping_add(1) & 0xFFFF;
            if orig & !3 != 0 {
                out[i] = Bar {
                    base: u64::from(orig & !3),
                    size: u64::from(size),
                    flags: Bar::IO,
                };
            }
            i += 1;
            continue;
        }
        let is64 = (orig >> 1) & 3 == 2;
        let prefetch = if orig & 8 != 0 { Bar::PREFETCH } else { 0 };
        let (base, size) = if is64 && i + 1 < BAR_COUNT {
            let off_hi = off + 4;
            let orig_hi = read32(addr, off_hi);
            write32(addr, off_hi, 0xFFFF_FFFF);
            let probe_hi = read32(addr, off_hi);
            write32(addr, off_hi, orig_hi);
            let mask = (u64::from(probe_hi) << 32) | u64::from(probe & !0xF);
            (
                (u64::from(orig_hi) << 32) | u64::from(orig & !0xF),
                (!mask).wrapping_add(1),
            )
        } else {
            let mask = probe & !0xF;
            (u64::from(orig & !0xF), u64::from((!mask).wrapping_add(1)))
        };
        if base != 0 && size != 0 {
            out[i] = Bar {
                base,
                size,
                flags: prefetch,
            };
        }
        i += if is64 { 2 } else { 1 };
    }
    write32(addr, 0x04, cmd);
    out
}

/// Capabilitatea PCI cu identificatorul `id`, dacă există.
fn find_cap(addr: u32, id: u8) -> Option<u8> {
    if read32(addr, 0x04) >> 16 & 0x10 == 0 {
        return None;
    }
    let mut p = (read32(addr, 0x34) & 0xFC) as u8;
    for _ in 0..48 {
        if p == 0 {
            return None;
        }
        let v = read32(addr, p);
        if v as u8 == id {
            return Some(p);
        }
        p = ((v >> 8) & 0xFC) as u8;
    }
    None
}

/// Mapează în kernel `len` octeți de registre de la adresa fizică `phys`, necacheat.
fn map_mmio(phys: u64, len: u64) -> Result<u64, ErrorCode> {
    let start = phys & !0xFFF;
    let pages = (phys + len - start).div_ceil(0x1000);
    let virt = MMIO_NEXT.fetch_add(pages * 0x1000, Ordering::Relaxed);
    for p in 0..pages {
        memory::map_page(
            virt + p * 0x1000,
            start + p * 0x1000,
            flags::PRESENT
                | flags::WRITABLE
                | flags::CACHE_DISABLE
                | flags::WRITE_THROUGH
                | flags::NO_EXECUTE,
        )?;
    }
    Ok(virt + (phys - start))
}

/// Programează toate intrările MSI-X către `vector` și activează MSI-X.
fn setup_msix(addr: u32, info: &DeviceInfo, vector: u8) -> Result<(), ErrorCode> {
    let cap = find_cap(addr, CAP_MSIX).ok_or(ErrorCode::NotFound)?;
    let ctrl = read32(addr, cap);
    let entries = ((ctrl >> 16) & 0x7FF) + 1;
    let table = read32(addr, cap + 4);
    let bar = info.bars[(table & 7) as usize];
    if bar.base == 0 || bar.flags & Bar::IO != 0 {
        return Err(ErrorCode::NotFound);
    }
    let base = map_mmio(bar.base + u64::from(table & !7), u64::from(entries) * 16)?;
    let msg_addr = 0xFEE0_0000 | (apic::id() << 12);
    for e in 0..u64::from(entries) {
        let p = (base + e * 16) as *mut u32;
        // SAFETY: tabelul MSI-X tocmai a fost mapat necacheat; intrări de 16 octeți.
        unsafe {
            p.write_volatile(msg_addr);
            p.add(1).write_volatile(0);
            p.add(2).write_volatile(u32::from(vector));
            p.add(3).write_volatile(0); // nemascată
        }
    }
    // Message Control: MSI-X activ (bit 15), fără mascare globală (bit 14).
    let ctrl = (ctrl & !(1 << 30)) | (1 << 31);
    write32(addr, cap, ctrl);
    Ok(())
}

fn on_irq(frame: &mut interrupts::InterruptFrame) {
    let v = frame.vector as u32;
    for d in DEVICES.lock().iter() {
        if d.info.irq_vector == v {
            d.irqs.fetch_add(1, Ordering::Relaxed);
        }
    }
    apic::eoi();
    let t = DELIVERY.load(Ordering::Relaxed);
    if t != 0 {
        scheduler::wake(t);
    }
}

/// Enumeră magistrala 0 și pregătește dispozitivele virtio (rețea și disc).
pub fn init() {
    let mut found = Vec::new();
    let mut vector = FIRST_VECTOR;
    for dev in 0..32u8 {
        for func in 0..8u8 {
            let a = (u32::from(dev) << 8) | u32::from(func);
            let id = read32(a, 0x00);
            if id & 0xFFFF == 0xFFFF {
                if func == 0 {
                    break;
                }
                continue;
            }
            let class = read32(a, 0x08) >> 8;
            let mut info = DeviceInfo {
                vendor: id as u16,
                device: (id >> 16) as u16,
                class,
                address: a,
                irq_vector: 0,
                bars: [Bar::default(); BAR_COUNT],
            };
            if info.is_virtio_net() {
                info.bars = bars(a);
                let cmd = read32(a, 0x04) & 0xFFFF;
                write32(
                    a,
                    0x04,
                    cmd | CMD_MEMORY | CMD_BUS_MASTER | CMD_INTX_DISABLE,
                );
                match setup_msix(a, &info, vector) {
                    Ok(()) => {
                        info.irq_vector = u32::from(vector);
                        let _ = interrupts::register(vector, on_irq);
                        vector += 1;
                    }
                    Err(e) => klog!(
                        Warn,
                        Drivers,
                        "PCI {dev:02x}.{func}: fără MSI-X ({}); driverul va interoga periodic",
                        e.description_ro()
                    ),
                }
                klog!(
                    Info,
                    Drivers,
                    "PCI {dev:02x}.{func}: placă de rețea virtio {:04x}:{:04x}, întrerupere {}",
                    info.vendor,
                    info.device,
                    info.irq_vector
                );
            } else if info.is_virtio_blk() {
                // Discul virtio (ADR-0013): driverul din `stocare` interoghează, fără MSI-X.
                info.bars = bars(a);
                let cmd = read32(a, 0x04) & 0xFFFF;
                write32(
                    a,
                    0x04,
                    cmd | CMD_MEMORY | CMD_BUS_MASTER | CMD_INTX_DISABLE,
                );
                klog!(
                    Info,
                    Drivers,
                    "PCI {dev:02x}.{func}: disc virtio {:04x}:{:04x}",
                    info.vendor,
                    info.device
                );
            }
            found.push(&*alloc::boxed::Box::leak(alloc::boxed::Box::new(Device {
                info,
                irqs: AtomicU32::new(0),
                delivered: AtomicU32::new(0),
            })));
            // Funcțiile 1–7 există doar la dispozitivele multifuncționale.
            if func == 0 && read32(a, 0x0C) >> 16 & 0x80 == 0 {
                break;
            }
        }
    }
    klog!(
        Info,
        Drivers,
        "PCI: {} dispozitive pe magistrala 0",
        found.len()
    );
    *DEVICES.lock() = found;
}

/// Dispozitivul cu adresa PCI dată.
pub fn by_address(addr: u32) -> Option<DeviceInfo> {
    DEVICES
        .lock()
        .iter()
        .find(|d| d.info.address == addr)
        .map(|d| d.info)
}

/// Prima placă de rețea virtio, dacă există.
pub fn virtio_net() -> Option<DeviceInfo> {
    DEVICES
        .lock()
        .iter()
        .find(|d| d.info.is_virtio_net())
        .map(|d| d.info)
}

/// Primul disc virtio, dacă există.
pub fn virtio_blk() -> Option<DeviceInfo> {
    DEVICES
        .lock()
        .iter()
        .find(|d| d.info.is_virtio_blk())
        .map(|d| d.info)
}

/// Oprește DMA-ul dispozitivului (la terminarea procesului-driver).
pub fn disable_bus_master(addr: u32) {
    let cmd = read32(addr, 0x04) & 0xFFFF;
    write32(addr, 0x04, cmd & !CMD_BUS_MASTER);
}

/// Reactivează DMA-ul (la pornirea unui driver nou).
pub fn enable_bus_master(addr: u32) {
    let cmd = read32(addr, 0x04) & 0xFFFF;
    write32(
        addr,
        0x04,
        cmd | CMD_MEMORY | CMD_BUS_MASTER | CMD_INTX_DISABLE,
    );
}

/// Întreruperile nelivrate încă, pentru fiecare dispozitiv: `(adresă, câte)`.
/// Le marchează livrate.
pub fn take_pending() -> Vec<(u32, u32)> {
    let mut v = Vec::new();
    for d in DEVICES.lock().iter() {
        let now = d.irqs.load(Ordering::Relaxed);
        let old = d.delivered.swap(now, Ordering::Relaxed);
        if now != old {
            v.push((d.info.address, now));
        }
    }
    v
}

/// Canalele pe care se livrează întreruperile fiecărui dispozitiv (capete ținute
/// de kernel, cu referință proprie).
static BINDINGS: SpinLock<Vec<(u32, Cap)>> = SpinLock::new(Vec::new());

/// Leagă întreruperile dispozitivului `addr` de canalul `c` (capătul de trimitere
/// către serviciul-driver). Înlocuiește o legătură veche.
pub fn bind(addr: u32, c: Cap) {
    crate::ipc::retain(&c);
    let old = {
        let mut b = BINDINGS.lock();
        let old = b
            .iter()
            .position(|(a, _)| *a == addr)
            .map(|i| b.remove(i).1);
        b.push((addr, c));
        old
    };
    if let Some(o) = old {
        crate::ipc::release(&o);
    }
}

fn has_pending() -> bool {
    DEVICES
        .lock()
        .iter()
        .any(|d| d.irqs.load(Ordering::Relaxed) != d.delivered.load(Ordering::Relaxed))
}

/// Firul „livrare-irq”: transformă întreruperile în mesaje `label::IRQ`.
fn delivery() {
    loop {
        for (addr, count) in take_pending() {
            let c = BINDINGS
                .lock()
                .iter()
                .find(|(a, _)| *a == addr)
                .map(|(_, c)| *c);
            if let Some(c) = c {
                // Coada plină înseamnă că serviciul are deja de lucru: nu pierdem nimic,
                // pentru că driverul golește toate inelele la fiecare mesaj.
                let _ = crate::ipc::post(c, djenner_abi::ipc::label::IRQ, &count.to_le_bytes());
            }
        }
        scheduler::prepare_block();
        if has_pending() {
            scheduler::wake(scheduler::current_id());
        }
        scheduler::yield_now();
    }
}

/// Pornește firul de livrare a întreruperilor.
pub fn start_delivery() -> Result<scheduler::TaskId, ErrorCode> {
    let t = scheduler::spawn("livrare-irq", delivery)?;
    DELIVERY.store(t, Ordering::Relaxed);
    Ok(t)
}
