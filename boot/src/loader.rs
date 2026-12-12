//! Încărcarea kernelului și predarea controlului (docs/INTERFACES.md, I1).
//!
//! 1. citește `\djenner\kernel.elf` de pe partiția EFI;
//! 2. îl validează (`djenner-elf`) și îl copiază într-un bloc fizic contiguu;
//! 3. construiește tabelele de pagini: identitate + toată memoria fizică la
//!    `PHYS_OFFSET` (pagini de 2 MiB) + kernelul la adresele lui virtuale (4 KiB,
//!    cu W^X);
//! 4. alocă stiva kernelului și `BootInfo`;
//! 5. `ExitBootServices`, convertește harta memoriei, sare în kernel.

use crate::uefi::{
    self, BootServices, Console, Handle, MemoryDescriptor, SUCCESS, SystemTable, color, memtype,
};
use core::arch::asm;
use core::ffi::c_void;
use core::fmt::Write;
use core::ptr::null_mut;
use djenner_abi::boot::{
    BOOT_INFO_MAGIC, BOOT_INFO_VERSION, BootInfo, FramebufferInfo, MemoryKind, MemoryRegion,
    PixelFormat, validate_memory_map,
};
use djenner_elf::Elf;

/// Unde este mapată toată memoria fizică (higher half).
pub const PHYS_OFFSET: u64 = 0xFFFF_8000_0000_0000;
const KERNEL_BASE_MIN: u64 = 0xFFFF_FFFF_8000_0000;
const KERNEL_PATH: &str = "\\djenner\\kernel.elf";
const MAX_KERNEL_FILE: u64 = 16 * 1024 * 1024;
const KERNEL_STACK_PAGES: usize = 16;
const MAP_BUF_PAGES: usize = 16;
pub const MAX_REGIONS: usize = 256;
const PAGE: u64 = 4096;
const HUGE: u64 = 2 * 1024 * 1024;

const PTE_P: u64 = 1;
const PTE_W: u64 = 1 << 1;
const PTE_PS: u64 = 1 << 7;
const PTE_NX: u64 = 1 << 63;
const PTE_ADDR: u64 = 0x000F_FFFF_FFFF_F000;

type Result<T> = core::result::Result<T, &'static str>;

/// Conversia tipurilor UEFI în tipurile DJENNER.
pub fn convert_kind(uefi_type: u32) -> MemoryKind {
    match uefi_type {
        7 => MemoryKind::Usable,                    // ConventionalMemory
        1..=4 => MemoryKind::BootloaderReclaimable, // Loader/BootServices Code/Data
        8 => MemoryKind::Defective,                 // UnusableMemory
        9 => MemoryKind::AcpiReclaimable,           // ACPIReclaimMemory
        10 => MemoryKind::AcpiNvs,                  // ACPIMemoryNVS
        memtype::DJENNER_KERNEL => MemoryKind::KernelImage,
        _ => MemoryKind::Reserved, // Reserved, RuntimeServices, MMIO, PalCode, Persistent
    }
}

/// Transformă descriptorii UEFI în regiuni DJENNER sortate și lipite.
/// Întoarce numărul de regiuni scrise în `out`.
pub fn build_regions(map: &[u8], desc_size: usize, out: &mut [MemoryRegion]) -> Result<usize> {
    if desc_size < core::mem::size_of::<MemoryDescriptor>() {
        return Err("descriptor UEFI prea mic");
    }
    let mut n = 0usize;
    for chunk in map.chunks_exact(desc_size) {
        // SAFETY: bucata are `desc_size` ≥ size_of::<MemoryDescriptor>() octeți;
        // citire nealiniată ca să nu depindem de alinierea bufferului.
        let d = unsafe { chunk.as_ptr().cast::<MemoryDescriptor>().read_unaligned() };
        if d.number_of_pages == 0 {
            continue;
        }
        if n == out.len() {
            return Err("prea multe regiuni de memorie");
        }
        out[n] = MemoryRegion {
            base: d.physical_start,
            length: d.number_of_pages * PAGE,
            kind: convert_kind(d.ty) as u32,
            reserved: 0,
        };
        n += 1;
    }
    let regions = &mut out[..n];
    // Sortare prin inserție după adresă (n mic, fără alocare).
    for i in 1..regions.len() {
        let mut j = i;
        while j > 0 && regions[j - 1].base > regions[j].base {
            regions.swap(j - 1, j);
            j -= 1;
        }
    }
    // Lipirea regiunilor contigue de același tip.
    let mut m = 0usize;
    for i in 0..n {
        let r = out[i];
        if m > 0 && out[m - 1].kind == r.kind && out[m - 1].end() == Some(r.base) {
            out[m - 1].length += r.length;
        } else {
            out[m] = r;
            m += 1;
        }
    }
    Ok(m)
}

fn alloc(bs: &BootServices, pages: usize, ty: u32) -> Result<u64> {
    let mut addr = 0u64;
    // SAFETY: AllocatePages(AnyPages) cu pointer valid către `addr`.
    let status = unsafe { (bs.allocate_pages)(0, ty, pages, &mut addr) };
    if status != SUCCESS {
        return Err("memorie insuficienta (AllocatePages)");
    }
    // SAFETY: firmware-ul tocmai ne-a dat `pages` pagini la `addr` (mapare identitate).
    unsafe { core::ptr::write_bytes(addr as *mut u8, 0, pages * PAGE as usize) };
    Ok(addr)
}

fn read_kernel(bs: &BootServices, image: Handle) -> Result<&'static [u8]> {
    let mut path = [0u16; 32];
    for (i, c) in KERNEL_PATH.encode_utf16().enumerate() {
        path[i] = c;
    }
    // SAFETY: protocoalele sunt obținute de la firmware și folosite conform specificației.
    unsafe {
        let mut li: *mut c_void = null_mut();
        if (bs.handle_protocol)(image, &uefi::LOADED_IMAGE_GUID, &mut li) != SUCCESS {
            return Err("LoadedImage indisponibil");
        }
        let device = (*li.cast::<uefi::LoadedImage>()).device_handle;
        let mut fs: *mut c_void = null_mut();
        if (bs.handle_protocol)(device, &uefi::SIMPLE_FILE_SYSTEM_GUID, &mut fs) != SUCCESS {
            return Err("sistemul de fisiere EFI indisponibil");
        }
        let fs = fs.cast::<uefi::SimpleFileSystem>();
        let mut root: *mut uefi::File = null_mut();
        if ((*fs).open_volume)(fs, &mut root) != SUCCESS {
            return Err("nu pot deschide partitia EFI");
        }
        let mut file: *mut uefi::File = null_mut();
        if ((*root).open)(root, &mut file, path.as_ptr(), uefi::FILE_MODE_READ, 0) != SUCCESS {
            ((*root).close)(root);
            return Err("\\djenner\\kernel.elf nu exista");
        }
        let mut size = 0u64;
        ((*file).set_position)(file, u64::MAX);
        ((*file).get_position)(file, &mut size);
        ((*file).set_position)(file, 0);
        if size == 0 || size > MAX_KERNEL_FILE {
            return Err("kernel.elf are o marime invalida");
        }
        let buf = alloc(bs, size.div_ceil(PAGE) as usize, memtype::LOADER_DATA)?;
        let mut n = size as usize;
        let status = ((*file).read)(file, &mut n, buf as *mut u8);
        ((*file).close)(file);
        ((*root).close)(root);
        if status != SUCCESS || n as u64 != size {
            return Err("citirea kernel.elf a esuat");
        }
        Ok(core::slice::from_raw_parts(buf as *const u8, size as usize))
    }
}

struct PageTables<'a> {
    bs: &'a BootServices,
    pml4: u64,
}

impl PageTables<'_> {
    /// Intrarea `idx` din tabelul `table`, creând tabelul următor dacă lipsește.
    fn next(&self, table: u64, idx: u64) -> Result<u64> {
        // SAFETY: `table` este o pagină de tabel alocată de noi (mapare identitate).
        unsafe {
            let entry = (table as *mut u64).add(idx as usize);
            if *entry & PTE_P == 0 {
                let t = alloc(self.bs, 1, memtype::LOADER_DATA)?;
                *entry = t | PTE_P | PTE_W;
            } else if *entry & PTE_PS != 0 {
                return Err("conflict de mapare (pagina mare)");
            }
            Ok(*entry & PTE_ADDR)
        }
    }

    fn map_2m(&self, virt: u64, phys: u64, flags: u64) -> Result<()> {
        let pdpt = self.next(self.pml4, (virt >> 39) & 511)?;
        let pd = self.next(pdpt, (virt >> 30) & 511)?;
        // SAFETY: `pd` este o pagină de tabel validă.
        unsafe {
            *(pd as *mut u64).add(((virt >> 21) & 511) as usize) = phys | PTE_P | PTE_PS | flags
        };
        Ok(())
    }

    fn map_4k(&self, virt: u64, phys: u64, flags: u64) -> Result<()> {
        let pdpt = self.next(self.pml4, (virt >> 39) & 511)?;
        let pd = self.next(pdpt, (virt >> 30) & 511)?;
        let pt = self.next(pd, (virt >> 21) & 511)?;
        // SAFETY: `pt` este o pagină de tabel validă.
        unsafe { *(pt as *mut u64).add(((virt >> 12) & 511) as usize) = phys | PTE_P | flags };
        Ok(())
    }
}

/// Încarcă și pornește kernelul. Întoarce doar în caz de eroare.
pub fn boot(image: Handle, st: &SystemTable, con: &mut Console) -> &'static str {
    match prepare_and_jump(image, st, con) {
        Ok(never) => match never {},
        Err(e) => e,
    }
}

enum Never {}

fn prepare_and_jump(image: Handle, st: &SystemTable, con: &mut Console) -> Result<Never> {
    // SAFETY: tabela boot services este validă până la ExitBootServices.
    let bs = unsafe { &*st.boot_services };

    let file = read_kernel(bs, image)?;
    let elf = Elf::parse(file).map_err(|_| "kernel.elf nu este un ELF64 x86-64 valid")?;

    // Intervalul virtual ocupat de kernel.
    let (mut lo, mut hi) = (u64::MAX, 0u64);
    for seg in elf.load_segments() {
        let seg = seg.map_err(|_| "segment ELF invalid")?;
        lo = lo.min(seg.vaddr & !(PAGE - 1));
        hi = hi.max((seg.vaddr + seg.mem_size).next_multiple_of(PAGE));
    }
    if lo < KERNEL_BASE_MIN || hi <= lo || hi - lo > 64 * 1024 * 1024 {
        return Err("kernelul nu este legat in ultimii 2 GiB (higher half)");
    }
    let pages = ((hi - lo) / PAGE) as usize;
    let phys = alloc(bs, pages, memtype::DJENNER_KERNEL)?;
    for seg in elf.load_segments().flatten() {
        let data = elf.segment_data(&seg);
        // SAFETY: destinația este în blocul alocat (segmentul se află în [lo, hi)).
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr(),
                (phys + (seg.vaddr - lo)) as *mut u8,
                data.len(),
            );
        }
    }

    // Limita memoriei fizice de mapat: maximul din hartă, cel puțin 4 GiB.
    let map_buf = alloc(bs, MAP_BUF_PAGES, memtype::LOADER_DATA)?;
    let map_cap = MAP_BUF_PAGES * PAGE as usize;
    let (mut size, mut key, mut dsize, mut dver) = (map_cap, 0usize, 0usize, 0u32);
    // SAFETY: buffer valid de `map_cap` octeți.
    if unsafe {
        (bs.get_memory_map)(
            &mut size,
            map_buf as *mut u8,
            &mut key,
            &mut dsize,
            &mut dver,
        )
    } != SUCCESS
    {
        return Err("GetMemoryMap a esuat");
    }
    let mut limit = 4u64 << 30;
    for i in 0..size / dsize {
        // SAFETY: descriptorul i este în interiorul celor `size` octeți scriși de firmware.
        let d =
            unsafe { ((map_buf as usize + i * dsize) as *const MemoryDescriptor).read_unaligned() };
        limit = limit.max(d.physical_start + d.number_of_pages * PAGE);
    }
    let limit = limit.min(1 << 40).next_multiple_of(HUGE);

    // Tabelele de pagini.
    let pt = PageTables {
        bs,
        pml4: alloc(bs, 1, memtype::LOADER_DATA)?,
    };
    let mut addr = 0;
    while addr < limit {
        pt.map_2m(addr, addr, PTE_W)?; // identitate (codul bootloaderului până la salt)
        pt.map_2m(PHYS_OFFSET + addr, addr, PTE_W | PTE_NX)?; // memoria fizică pentru kernel
        addr += HUGE;
    }
    for i in 0..pages as u64 {
        let va = lo + i * PAGE;
        let (mut write, mut exec) = (false, false);
        for seg in elf.load_segments().flatten() {
            if va < seg.vaddr + seg.mem_size && seg.vaddr < va + PAGE {
                write |= seg.flags.write;
                exec |= seg.flags.execute;
            }
        }
        let flags = if write { PTE_W } else { 0 } | if exec { 0 } else { PTE_NX };
        pt.map_4k(va, phys + i * PAGE, flags)?;
    }

    let stack = alloc(bs, KERNEL_STACK_PAGES, memtype::LOADER_DATA)?;
    let stack_top = PHYS_OFFSET + stack + (KERNEL_STACK_PAGES as u64) * PAGE;
    let handoff = alloc(bs, 3, memtype::LOADER_DATA)?; // pagina 0: BootInfo; 1-2: regiuni
    let regions_phys = handoff + PAGE;

    let framebuffer = gop_framebuffer(bs);
    let rsdp = crate::find_rsdp(st).unwrap_or(0);

    con.color(color::LIGHT_GREEN);
    let _ = write!(con, "  [ OK ] ");
    con.color(color::WHITE);
    let _ = writeln!(
        con,
        "Kernel incarcat: {} KiB la 0x{phys:x}, intrare 0x{:x}",
        (hi - lo) / 1024,
        elf.entry
    );
    let _ = writeln!(con, "  [ .. ] Predau controlul kernelului DJENNER...");
    // SAFETY: funcție de boot services.
    unsafe { (bs.stall)(1_500_000) };

    // ExitBootServices: între GetMemoryMap și ExitBootServices nu apelăm nimic altceva.
    let mut exited = false;
    for _ in 0..4 {
        size = map_cap;
        // SAFETY: buffer valid; după un eșec al ExitBootServices sunt permise
        // doar GetMemoryMap și ExitBootServices, exact ce apelăm.
        unsafe {
            if (bs.get_memory_map)(
                &mut size,
                map_buf as *mut u8,
                &mut key,
                &mut dsize,
                &mut dver,
            ) != SUCCESS
            {
                continue;
            }
            if (bs.exit_boot_services)(image, key) == SUCCESS {
                exited = true;
                break;
            }
        }
    }
    if !exited {
        serial_print("boot: EROARE ExitBootServices a esuat\n");
        halt();
    }

    // De aici nu mai există servicii UEFI: doar serialul și memoria noastră.
    // SAFETY: bufferele sunt ale noastre și rămân mapate identic.
    let (map_bytes, regions) = unsafe {
        (
            core::slice::from_raw_parts(map_buf as *const u8, size),
            core::slice::from_raw_parts_mut(regions_phys as *mut MemoryRegion, MAX_REGIONS),
        )
    };
    let n = match build_regions(map_bytes, dsize, regions) {
        Ok(n) => n,
        Err(e) => fail(e),
    };
    if validate_memory_map(&regions[..n]).is_err() {
        fail("harta memoriei finala este invalida");
    }
    let info = BootInfo {
        magic: BOOT_INFO_MAGIC,
        version: BOOT_INFO_VERSION,
        reserved: 0,
        memory_map_addr: PHYS_OFFSET + regions_phys,
        memory_map_len: n as u64,
        framebuffer,
        rsdp_addr: rsdp,
        kernel_phys_base: phys,
        kernel_size: hi - lo,
        physical_memory_offset: PHYS_OFFSET,
    };
    // SAFETY: pagina `handoff` este alocată și aliniată la 4 KiB.
    unsafe { (handoff as *mut BootInfo).write(info) };
    serial_print("boot: BootInfo predat, salt in kernel\n");

    // SAFETY: tabelele de pagini mapează codul curent (identitate), stiva și
    // kernelul; EFER.NXE este necesar pentru bitul NX din tabele.
    unsafe {
        let (lo32, hi32): (u32, u32);
        asm!("rdmsr", in("ecx") 0xC000_0080u32, out("eax") lo32, out("edx") hi32, options(nomem, nostack));
        asm!("wrmsr", in("ecx") 0xC000_0080u32, in("eax") lo32 | (1 << 11), in("edx") hi32, options(nomem, nostack));
        let cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
        asm!("mov cr0, {}", in(reg) cr0 | (1 << 16), options(nostack)); // WP
        asm!(
            "cli",
            "mov cr3, {pml4}",
            "mov rsp, {stack}",
            "push 0",
            "xor ebp, ebp",
            "jmp {entry}",
            pml4 = in(reg) pt.pml4,
            stack = in(reg) stack_top,
            entry = in(reg) elf.entry,
            in("rdi") PHYS_OFFSET + handoff,
            options(noreturn)
        )
    }
}

fn gop_framebuffer(bs: &BootServices) -> FramebufferInfo {
    let none = FramebufferInfo {
        addr: 0,
        width: 0,
        height: 0,
        stride: 0,
        format: PixelFormat::None as u32,
    };
    let mut gop: *mut c_void = null_mut();
    // SAFETY: LocateProtocol cu GUID și pointer valide.
    if unsafe { (bs.locate_protocol)(&uefi::GOP_GUID, null_mut(), &mut gop) } != SUCCESS
        || gop.is_null()
    {
        return none;
    }
    // SAFETY: GOP valid, cu `mode` și `info` completate de firmware.
    unsafe {
        let mode = &*(*gop.cast::<uefi::GraphicsOutput>()).mode;
        let info = &*mode.info;
        let format = match info.pixel_format {
            0 => PixelFormat::Rgb,
            1 => PixelFormat::Bgr,
            _ => return none,
        };
        FramebufferInfo {
            addr: mode.frame_buffer_base,
            width: info.horizontal_resolution,
            height: info.vertical_resolution,
            stride: info.pixels_per_scan_line,
            format: format as u32,
        }
    }
}

/// Scriere directă pe COM1 (folosită după ExitBootServices).
fn serial_print(s: &str) {
    for b in s.bytes() {
        // SAFETY: portul COM1 este inițializat de firmware; așteptăm THRE.
        unsafe {
            loop {
                let lsr: u8;
                asm!("in al, dx", out("al") lsr, in("dx") 0x3FDu16, options(nomem, nostack));
                if lsr & 0x20 != 0 {
                    break;
                }
            }
            asm!("out dx, al", in("dx") 0x3F8u16, in("al") b, options(nomem, nostack));
        }
    }
}

fn fail(msg: &str) -> ! {
    serial_print("boot: EROARE ");
    serial_print(msg);
    serial_print("\n");
    halt()
}

fn halt() -> ! {
    loop {
        // SAFETY: oprește procesorul.
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}
