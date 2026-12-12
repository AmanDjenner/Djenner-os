//! Managerul de memorie: cadre fizice (PMM), paginare (VMM) și heap-ul kernelului.
//! Proiect: docs/kernel/MEMORY_DESIGN.md.

use crate::klog;
use crate::sync::SpinLock;
use core::alloc::{GlobalAlloc, Layout};
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};
use djenner_abi::boot::{BootInfo, MemoryKind, MemoryRegion, PAGE_SIZE};
use djenner_abi::error::ErrorCode;
use djenner_mm::{FrameBitmap, Heap};

static PHYS_OFFSET: AtomicU64 = AtomicU64::new(0);
static PMM: SpinLock<Option<FrameBitmap<'static>>> = SpinLock::new(None);

/// Începutul heap-ului kernelului (docs/kernel/MEMORY_DESIGN.md).
pub const HEAP_START: u64 = 0xFFFF_C000_0000_0000;
pub const HEAP_SIZE: u64 = 8 * 1024 * 1024;

pub mod flags {
    pub const PRESENT: u64 = 1;
    pub const WRITABLE: u64 = 1 << 1;
    #[allow(dead_code)] // spațiul utilizator vine în v0.2
    pub const USER: u64 = 1 << 2;
    pub const HUGE: u64 = 1 << 7;
    pub const NO_EXECUTE: u64 = 1 << 63;
}
const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Adresa virtuală prin care kernelul accesează o adresă fizică.
pub fn phys_to_virt(phys: u64) -> u64 {
    PHYS_OFFSET.load(Ordering::Relaxed) + phys
}

// ---------------------------------------------------------------- PMM

fn init_pmm(map: &[MemoryRegion]) -> Result<(), &'static str> {
    let usable = || {
        map.iter()
            .filter(|r| r.kind() == Some(MemoryKind::Usable))
            .filter_map(|r| r.whole_pages())
    };
    let max = usable()
        .map(|(_, e)| e)
        .max()
        .ok_or("nicio regiune liberă")?;
    let frames = (max / PAGE_SIZE) as usize;
    let words = FrameBitmap::words_for(frames);
    let bytes = (words * 8) as u64;
    // Bitmap-ul se pune la începutul primei regiuni libere suficient de mari.
    let (bm_start, _) = usable()
        .find(|(s, e)| e - s >= bytes.next_multiple_of(PAGE_SIZE) && *s > 0)
        .ok_or("nu există loc pentru bitmap")?;
    // SAFETY: regiunea este Usable (nefolosită), mapată la PHYS_OFFSET și
    // rezervată imediat mai jos, deci nu va fi alocată altcuiva.
    let bits =
        unsafe { core::slice::from_raw_parts_mut(phys_to_virt(bm_start) as *mut u64, words) };
    let mut bm = FrameBitmap::new(bits, frames);
    for (s, e) in usable() {
        bm.mark_free((s / PAGE_SIZE) as usize, (e / PAGE_SIZE) as usize);
    }
    bm.mark_used(0, 1); // cadrul 0 nu se alocă niciodată
    let bm_frames = bytes.div_ceil(PAGE_SIZE) as usize;
    let first = (bm_start / PAGE_SIZE) as usize;
    bm.mark_used(first, first + bm_frames);
    *PMM.lock() = Some(bm);
    Ok(())
}

/// Alocă un cadru fizic (4 KiB), umplut cu zero.
pub fn alloc_frame() -> Option<u64> {
    let idx = PMM.lock().as_mut()?.alloc()?;
    let phys = idx as u64 * PAGE_SIZE;
    // SAFETY: cadrul tocmai alocat ne aparține; e mapat la PHYS_OFFSET.
    unsafe { core::ptr::write_bytes(phys_to_virt(phys) as *mut u8, 0, PAGE_SIZE as usize) };
    Some(phys)
}

/// Eliberează un cadru fizic.
pub fn free_frame(phys: u64) -> Result<(), ErrorCode> {
    let mut g = PMM.lock();
    let bm = g.as_mut().ok_or(ErrorCode::Unsupported)?;
    bm.free((phys / PAGE_SIZE) as usize)
        .map_err(|_| ErrorCode::InvalidArgument)
}

/// (cadre libere, cadre totale)
pub fn frame_stats() -> (usize, usize) {
    PMM.lock()
        .as_ref()
        .map_or((0, 0), |b| (b.free_frames(), b.frames()))
}

// ---------------------------------------------------------------- VMM

fn current_pml4() -> u64 {
    let cr3: u64;
    // SAFETY: citirea CR3.
    unsafe { asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)) };
    cr3 & ADDR_MASK
}

fn entry(table_phys: u64, index: u64) -> *mut u64 {
    (phys_to_virt(table_phys) as *mut u64).wrapping_add(index as usize)
}

fn index(virt: u64, level: u32) -> u64 {
    (virt >> (12 + 9 * level)) & 511
}

/// Tabelul de nivel inferior; îl creează dacă `create`.
fn next_table(table: u64, idx: u64, create: bool) -> Result<u64, ErrorCode> {
    let e = entry(table, idx);
    // SAFETY: `e` indică o intrare dintr-un tabel de pagini valid (via PHYS_OFFSET).
    unsafe {
        if *e & flags::PRESENT == 0 {
            if !create {
                return Err(ErrorCode::NotFound);
            }
            let t = alloc_frame().ok_or(ErrorCode::NoMemory)?;
            *e = t | flags::PRESENT | flags::WRITABLE;
        } else if *e & flags::HUGE != 0 {
            return Err(ErrorCode::Unsupported);
        }
        Ok(*e & ADDR_MASK)
    }
}

fn invlpg(virt: u64) {
    // SAFETY: invalidează o intrare TLB.
    unsafe { asm!("invlpg [{}]", in(reg) virt, options(nostack, preserves_flags)) };
}

/// Mapează pagina virtuală `virt` la cadrul `phys`.
pub fn map_page(virt: u64, phys: u64, page_flags: u64) -> Result<(), ErrorCode> {
    if !virt.is_multiple_of(PAGE_SIZE) || !phys.is_multiple_of(PAGE_SIZE) {
        return Err(ErrorCode::InvalidArgument);
    }
    let mut t = current_pml4();
    for level in [3, 2, 1] {
        t = next_table(t, index(virt, level), true)?;
    }
    let e = entry(t, index(virt, 0));
    // SAFETY: intrare validă în tabelul de nivel 1.
    unsafe {
        if *e & flags::PRESENT != 0 {
            return Err(ErrorCode::InvalidArgument);
        }
        *e = phys | page_flags | flags::PRESENT;
    }
    invlpg(virt);
    Ok(())
}

/// Demapează pagina și întoarce cadrul fizic (pe care apelantul îl poate elibera).
pub fn unmap_page(virt: u64) -> Result<u64, ErrorCode> {
    let mut t = current_pml4();
    for level in [3, 2, 1] {
        t = next_table(t, index(virt, level), false)?;
    }
    let e = entry(t, index(virt, 0));
    // SAFETY: intrare validă în tabelul de nivel 1.
    let phys = unsafe {
        if *e & flags::PRESENT == 0 {
            return Err(ErrorCode::NotFound);
        }
        let p = *e & ADDR_MASK;
        *e = 0;
        p
    };
    invlpg(virt);
    Ok(phys)
}

/// Traduce o adresă virtuală în fizică (inclusiv pagini mari).
pub fn translate(virt: u64) -> Option<u64> {
    let mut t = current_pml4();
    for level in [3, 2, 1, 0] {
        let e = entry(t, index(virt, level));
        // SAFETY: intrare validă.
        let v = unsafe { *e };
        if v & flags::PRESENT == 0 {
            return None;
        }
        if level == 0 || (level < 3 && v & flags::HUGE != 0) {
            let size = 1u64 << (12 + 9 * level);
            return Some((v & ADDR_MASK & !(size - 1)) + (virt & (size - 1)));
        }
        t = v & ADDR_MASK;
    }
    None
}

// ---------------------------------------------------------------- Heap

struct KernelHeap(SpinLock<Heap>);

// SAFETY: accesul la Heap este serializat de lacăt.
unsafe impl GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.0.lock().alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: contractul GlobalAlloc garantează pointerul și layout-ul.
        unsafe { self.0.lock().dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: KernelHeap = KernelHeap(SpinLock::new(Heap::empty()));

/// (octeți liberi, octeți totali) în heap.
pub fn heap_stats() -> (usize, usize) {
    let h = ALLOCATOR.0.lock();
    (h.free_bytes(), h.size())
}

fn init_heap() -> Result<(), ErrorCode> {
    let mut va = HEAP_START;
    while va < HEAP_START + HEAP_SIZE {
        let f = alloc_frame().ok_or(ErrorCode::NoMemory)?;
        map_page(va, f, flags::WRITABLE | flags::NO_EXECUTE)?;
        va += PAGE_SIZE;
    }
    // SAFETY: regiunea tocmai a fost mapată și aparține exclusiv heap-ului.
    unsafe {
        ALLOCATOR
            .0
            .lock()
            .init(HEAP_START as usize, HEAP_SIZE as usize)
    };
    Ok(())
}

/// Inițializează PMM, verifică paginarea și creează heap-ul.
pub fn init(info: &'static BootInfo, map: &'static [MemoryRegion]) {
    PHYS_OFFSET.store(info.physical_memory_offset, Ordering::Relaxed);
    if let Err(e) = init_pmm(map) {
        panic!("PMM: {e}");
    }
    let (free, total) = frame_stats();
    klog!(
        Info,
        Memory,
        "cadre fizice: {} libere din {} ({} MiB liberi)",
        free,
        total,
        free as u64 * PAGE_SIZE / (1024 * 1024)
    );
    if let Err(e) = init_heap() {
        panic!("heap: {}", e.description_ro());
    }
    klog!(
        Info,
        Memory,
        "heap kernel: {} MiB la 0x{:x}",
        HEAP_SIZE / (1024 * 1024),
        HEAP_START
    );
}
