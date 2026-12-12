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
static KERNEL_PML4: AtomicU64 = AtomicU64::new(0);
static PMM: SpinLock<Option<FrameBitmap<'static>>> = SpinLock::new(None);

/// Începutul heap-ului kernelului (docs/kernel/MEMORY_DESIGN.md).
pub const HEAP_START: u64 = 0xFFFF_C000_0000_0000;
pub const HEAP_SIZE: u64 = 8 * 1024 * 1024;

pub mod flags {
    pub const PRESENT: u64 = 1;
    pub const WRITABLE: u64 = 1 << 1;
    pub const USER: u64 = 1 << 2;
    pub const WRITE_THROUGH: u64 = 1 << 3;
    pub const CACHE_DISABLE: u64 = 1 << 4;
    pub const HUGE: u64 = 1 << 7;
    /// Bit liber (AVL): pagina e memoria unui dispozitiv, nu un cadru din PMM;
    /// nu se eliberează niciodată în alocatorul de cadre.
    pub const DEVICE: u64 = 1 << 9;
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

static HEAP_READY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// `true` după ce heap-ul kernelului poate fi folosit.
pub fn heap_ready() -> bool {
    HEAP_READY.load(core::sync::atomic::Ordering::Acquire)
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
    HEAP_READY.store(true, core::sync::atomic::Ordering::Release);
    Ok(())
}

/// Inițializează PMM, verifică paginarea și creează heap-ul.
pub fn init(info: &'static BootInfo, map: &'static [MemoryRegion]) {
    PHYS_OFFSET.store(info.physical_memory_offset, Ordering::Relaxed);
    if let Err(e) = init_pmm(map) {
        panic!("PMM: {e}");
    }
    KERNEL_PML4.store(current_pml4(), Ordering::Relaxed);
    // Toate intrările jumătății superioare (kernelul) există de la început, ca
    // spațiile de adrese ale proceselor, care le copiază, să vadă și mapările
    // făcute ulterior de kernel.
    for i in 256..512 {
        if let Err(e) = next_table(current_pml4(), i, true) {
            panic!("tabele kernel: {}", e.description_ro());
        }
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

// ---------------------------------------------------------------- Spații de adrese

/// Ultima adresă (exclusiv) a spațiului utilizator.
pub const USER_END: u64 = 0x0000_7FFF_FFFF_F000;

/// Tabelul de nivel 4 al kernelului (folosit de firele kernelului).
pub fn kernel_pml4() -> u64 {
    KERNEL_PML4.load(Ordering::Relaxed)
}

/// Încarcă spațiul de adrese `pml4` (0 = al kernelului), dacă nu e deja activ.
pub fn switch_to(pml4: u64) {
    let target = if pml4 == 0 { kernel_pml4() } else { pml4 };
    if target != current_pml4() {
        // SAFETY: `target` este un PML4 valid care conține jumătatea kernelului.
        unsafe { asm!("mov cr3, {}", in(reg) target, options(nostack, preserves_flags)) };
    }
}

/// Spațiu de adrese nou: jumătatea utilizator goală, jumătatea kernel partajată.
pub fn new_address_space() -> Result<u64, ErrorCode> {
    let pml4 = alloc_frame().ok_or(ErrorCode::NoMemory)?;
    let k = kernel_pml4();
    for i in 256..512 {
        // SAFETY: ambele intrări sunt în tabele PML4 valide.
        unsafe { *entry(pml4, i) = *entry(k, i) };
    }
    Ok(pml4)
}

fn user_next_table(table: u64, idx: u64) -> Result<u64, ErrorCode> {
    let e = entry(table, idx);
    // SAFETY: intrare validă într-un tabel al jumătății utilizator.
    unsafe {
        if *e & flags::PRESENT == 0 {
            let t = alloc_frame().ok_or(ErrorCode::NoMemory)?;
            *e = t | flags::PRESENT | flags::WRITABLE | flags::USER;
        }
        Ok(*e & ADDR_MASK)
    }
}

/// Mapează o pagină utilizator în spațiul `pml4`.
pub fn map_user(
    pml4: u64,
    virt: u64,
    phys: u64,
    writable: bool,
    executable: bool,
) -> Result<(), ErrorCode> {
    if !virt.is_multiple_of(PAGE_SIZE) || !(PAGE_SIZE..USER_END).contains(&virt) {
        return Err(ErrorCode::InvalidArgument);
    }
    let mut t = pml4;
    for level in [3, 2, 1] {
        t = user_next_table(t, index(virt, level))?;
    }
    let e = entry(t, index(virt, 0));
    let mut f = phys | flags::PRESENT | flags::USER;
    if writable {
        f |= flags::WRITABLE;
    }
    if !executable {
        f |= flags::NO_EXECUTE;
    }
    // SAFETY: intrare validă în tabelul de nivel 1.
    unsafe {
        if *e & flags::PRESENT != 0 {
            return Err(ErrorCode::InvalidArgument);
        }
        *e = f;
    }
    invlpg(virt);
    Ok(())
}

/// Mapează în spațiul utilizator registrele unui dispozitiv (necacheat, fără
/// execuție, marcate [`flags::DEVICE`]: nu se eliberează niciodată în PMM).
pub fn map_user_device(pml4: u64, virt: u64, phys: u64) -> Result<(), ErrorCode> {
    map_user(pml4, virt, phys, true, false)?;
    let e = user_leaf(pml4, virt).ok_or(ErrorCode::InvalidArgument)?;
    // SAFETY: intrarea tocmai a fost scrisă de `map_user`.
    unsafe { *e |= flags::DEVICE | flags::CACHE_DISABLE | flags::WRITE_THROUGH };
    invlpg(virt);
    Ok(())
}

/// Intrarea de nivel 1 a unei pagini utilizator, dacă tabelele există.
fn user_leaf(pml4: u64, virt: u64) -> Option<*mut u64> {
    if virt >= USER_END {
        return None;
    }
    let mut t = pml4;
    for level in [3, 2, 1] {
        // SAFETY: intrări în tabele valide.
        let v = unsafe { *entry(t, index(virt, level)) };
        if v & flags::PRESENT == 0 || v & flags::USER == 0 || v & flags::HUGE != 0 {
            return None;
        }
        t = v & ADDR_MASK;
    }
    Some(entry(t, index(virt, 0)))
}

/// Intrarea completă (adresă fizică + flaguri) a unei pagini utilizator prezente.
pub fn user_page(pml4: u64, virt: u64) -> Option<u64> {
    let e = user_leaf(pml4, virt & !(PAGE_SIZE - 1))?;
    // SAFETY: intrare validă.
    let v = unsafe { *e };
    (v & flags::PRESENT != 0 && v & flags::USER != 0).then_some(v)
}

/// Adaugă drepturi unei pagini utilizator deja mapate (segmente care împart o pagină).
pub fn widen_user_page(pml4: u64, virt: u64, writable: bool, executable: bool) {
    if let Some(e) = user_leaf(pml4, virt) {
        // SAFETY: intrare validă.
        unsafe {
            if writable {
                *e |= flags::WRITABLE;
            }
            if executable {
                *e &= !flags::NO_EXECUTE;
            }
        }
        invlpg(virt);
    }
}

/// Demapează o pagină utilizator și întoarce cadrul ei.
pub fn unmap_user(pml4: u64, virt: u64) -> Result<u64, ErrorCode> {
    let e = user_leaf(pml4, virt).ok_or(ErrorCode::NotFound)?;
    // SAFETY: intrare validă.
    let v = unsafe { *e };
    if v & flags::PRESENT == 0 {
        return Err(ErrorCode::NotFound);
    }
    // Paginile de dispozitiv nu sunt cadre din PMM: nu pot fi demapate pentru eliberare.
    if v & flags::DEVICE != 0 {
        return Err(ErrorCode::InvalidArgument);
    }
    // SAFETY: ca mai sus.
    unsafe { *e = 0 };
    invlpg(virt);
    Ok(v & ADDR_MASK)
}

fn free_table(table: u64, level: u32) -> usize {
    let mut freed = 0;
    for i in 0..512 {
        // SAFETY: intrări într-un tabel al jumătății utilizator.
        let v = unsafe { *entry(table, i) };
        if v & flags::PRESENT == 0 {
            continue;
        }
        let phys = v & ADDR_MASK;
        if level > 0 {
            freed += free_table(phys, level - 1);
        } else if v & flags::DEVICE != 0 {
            continue; // registrele dispozitivului nu se întorc în PMM
        }
        let _ = free_frame(phys);
        freed += 1;
    }
    freed
}

/// Eliberează toate paginile și tabelele jumătății utilizator. PML4-ul rămâne
/// (se eliberează după ce procesul nu mai este activ). Întoarce cadrele eliberate.
pub fn destroy_user_half(pml4: u64) -> usize {
    let mut freed = 0;
    for i in 0..256 {
        let e = entry(pml4, i);
        // SAFETY: intrare validă în PML4.
        let v = unsafe { *e };
        if v & flags::PRESENT != 0 {
            freed += free_table(v & ADDR_MASK, 2) + 1;
            let _ = free_frame(v & ADDR_MASK);
            // SAFETY: ca mai sus.
            unsafe { *e = 0 };
        }
    }
    // Reîncarcă CR3 dacă spațiul e activ, ca TLB-ul să nu păstreze mapări vechi.
    if current_pml4() == pml4 {
        // SAFETY: același PML4, doar golește TLB-ul.
        unsafe { asm!("mov cr3, {}", in(reg) pml4, options(nostack, preserves_flags)) };
    }
    freed
}

/// Verifică un interval din spațiul utilizator și apelează `f` pentru fiecare
/// bucată, cu adresa ei virtuală în maparea fizică a kernelului. Nu atinge
/// niciodată adresele utilizator direct (compatibil cu SMAP).
fn user_chunks(
    pml4: u64,
    addr: u64,
    len: usize,
    write: bool,
    mut f: impl FnMut(usize, *mut u8, usize),
) -> Result<(), ErrorCode> {
    if len == 0 {
        return Ok(()); // nimic de copiat; pointerul poate fi „suspendat” (slice gol)
    }
    let end = addr
        .checked_add(len as u64)
        .ok_or(ErrorCode::InvalidArgument)?;
    if end > USER_END || addr < PAGE_SIZE {
        return Err(ErrorCode::InvalidArgument);
    }
    // Întâi validăm tot intervalul, apoi copiem: fără copii parțiale.
    let mut va = addr & !(PAGE_SIZE - 1);
    while va < end {
        let pte = user_page(pml4, va).ok_or(ErrorCode::InvalidArgument)?;
        if write && pte & flags::WRITABLE == 0 {
            return Err(ErrorCode::InvalidArgument);
        }
        // Registrele unui dispozitiv nu sunt buffere pentru syscall-uri.
        if pte & flags::DEVICE != 0 {
            return Err(ErrorCode::InvalidArgument);
        }
        va += PAGE_SIZE;
    }
    let mut done = 0usize;
    while done < len {
        let va = addr + done as u64;
        let pte = user_page(pml4, va).ok_or(ErrorCode::InvalidArgument)?;
        let off = va % PAGE_SIZE;
        let n = ((PAGE_SIZE - off) as usize).min(len - done);
        f(done, phys_to_virt((pte & ADDR_MASK) + off) as *mut u8, n);
        done += n;
    }
    Ok(())
}

/// Copiază din memoria procesului (`pml4`) în `buf`.
pub fn copy_from_user(pml4: u64, addr: u64, buf: &mut [u8]) -> Result<(), ErrorCode> {
    let len = buf.len();
    user_chunks(pml4, addr, len, false, |off, src, n| {
        // SAFETY: `src` indică `n` octeți dintr-o pagină utilizator validată, prin maparea fizică.
        unsafe { core::ptr::copy_nonoverlapping(src, buf[off..].as_mut_ptr(), n) };
    })
}

/// Copiază `data` în memoria procesului (`pml4`); paginile trebuie să fie scriptibile.
pub fn copy_to_user(pml4: u64, addr: u64, data: &[u8]) -> Result<(), ErrorCode> {
    user_chunks(pml4, addr, data.len(), true, |off, dst, n| {
        // SAFETY: `dst` indică `n` octeți scriptibili dintr-o pagină validată.
        unsafe { core::ptr::copy_nonoverlapping(data[off..].as_ptr(), dst, n) };
    })
}
