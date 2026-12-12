//! `djenner-boot` — aplicația UEFI de pornire a DJENNER OS.
//!
//! Stadiul actual (început de M1): afișează identitatea sistemului, detectează
//! procesorul, citește harta memoriei din firmware și o convertește în formatul
//! `djenner_abi::boot`, validat cu aceleași funcții pe care le va folosi
//! kernelul. Încărcarea kernelului se adaugă când kernelul există (M2).
//!
//! Textul de pe ecran este fără diacritice: fontul consolei UEFI nu le are.

#![no_std]
#![no_main]

mod uefi;

use core::fmt::Write;
use djenner_abi::boot::{MemoryKind, MemoryRegion, validate_memory_map};
use uefi::{Console, Handle, MemoryDescriptor, Status, SystemTable, color};

const MAX_REGIONS: usize = 256;
const MIB: u64 = 1024 * 1024;
const SEPARATOR: &str = "----------------------------------------------------------------------";

// Punct de intrare apelat doar de firmware, care garantează pointerul `st`.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(_image: Handle, st: *mut SystemTable) -> Status {
    // SAFETY: firmware-ul predă un SystemTable valid, utilizabil cât timp
    // boot services sunt active (nu le închidem în această etapă).
    let st = unsafe { &*st };
    let bs = unsafe { &*st.boot_services };
    let mut con = unsafe { Console::new(st.con_out) };

    // Dezactivează watchdog-ul UEFI (implicit repornește mașina după 5 minute).
    // SAFETY: funcție de boot services, argumente conforme specificației.
    unsafe { (bs.set_watchdog_timer)(0, 0, 0, core::ptr::null()) };

    con.clear();
    banner(&mut con);

    line(&mut con, "Firmware");
    // SAFETY: firmware_vendor este un șir UCS-2 terminat cu 0 (sau nul).
    unsafe { con.write_ucs2(st.firmware_vendor) };
    let _ = writeln!(con, " (rev 0x{:x})", st.firmware_revision);

    line(&mut con, "UEFI");
    let rev = st.hdr.revision;
    let _ = writeln!(con, "{}.{:02}", rev >> 16, rev & 0xffff);

    cpu_info(&mut con);
    memory_info(&mut con, bs);

    line(&mut con, "ACPI RSDP");
    match find_rsdp(st) {
        Some(addr) => {
            let _ = writeln!(con, "0x{addr:x}");
        }
        None => {
            let _ = writeln!(con, "negasit");
        }
    }

    con.color(color::LIGHT_GRAY);
    let _ = writeln!(con, "  {}", SEPARATOR);
    con.color(color::LIGHT_GREEN);
    let _ = write!(con, "  [ OK ] ");
    con.color(color::WHITE);
    let _ = writeln!(
        con,
        "Bootloaderul DJENNER ruleaza direct pe firmware, fara Windows/Linux."
    );
    con.color(color::YELLOW);
    let _ = writeln!(con, "  [ .. ] Kernelul DJENNER urmeaza in etapa M2.");
    con.color(color::LIGHT_GRAY);

    finish(bs)
}

/// Logo-ul, compus din glife de 7 coloane pentru a rămâne aliniat.
fn banner(con: &mut Console) {
    const D: [&str; 5] = [r" ____  ", r"|  _ \ ", r"| | | |", r"| |_| |", r"|____/ "];
    const J: [&str; 5] = [r"     _ ", r"    | |", r" _  | |", r"| |_| |", r" \___/ "];
    const E: [&str; 5] = [r" _____ ", r"| ____|", r"|  _|  ", r"| |___ ", r"|_____|"];
    const N: [&str; 5] = [r" _   _ ", r"| \ | |", r"|  \| |", r"| |\  |", r"|_| \_|"];
    const R: [&str; 5] = [r" ____  ", r"|  _ \ ", r"| |_) |", r"|  _ < ", r"|_| \_\"];
    const O: [&str; 5] = [r"  ___  ", r" / _ \ ", r"| | | |", r"| |_| |", r" \___/ "];
    const S: [&str; 5] = [r" ____  ", r"/ ___| ", r"\___ \ ", r" ___) |", r"|____/ "];
    const SP: [&str; 5] = ["   "; 5];
    const WORD: [[&str; 5]; 10] = [D, J, E, N, N, E, R, SP, O, S];

    con.color(color::LIGHT_CYAN);
    let _ = writeln!(con);
    for row in 0..5 {
        let _ = write!(con, "  ");
        for glyph in WORD {
            let _ = write!(con, "{}", glyph[row]);
        }
        let _ = writeln!(con);
    }
    con.color(color::WHITE);
    let _ = writeln!(
        con,
        "\n  Sistem de operare AI-native | v{} | etapa M1: bootloader UEFI",
        env!("CARGO_PKG_VERSION")
    );
    con.color(color::LIGHT_GRAY);
    let _ = writeln!(con, "  {}", SEPARATOR);
}

/// Eticheta unei linii, aliniată.
fn line(con: &mut Console, label: &str) {
    con.color(color::LIGHT_GRAY);
    let _ = write!(con, "  {label:<15}: ");
    con.color(color::WHITE);
}

fn cpu_info(con: &mut Console) {
    use core::arch::x86_64::{__cpuid, __cpuid_count};

    #[allow(unused_unsafe)]
    // SAFETY: CPUID este disponibil pe orice procesor x86-64.
    let (leaf0, ext_max) = unsafe { (__cpuid(0), __cpuid(0x8000_0000).eax) };
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&leaf0.ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&leaf0.edx.to_le_bytes());
    vendor[8..12].copy_from_slice(&leaf0.ecx.to_le_bytes());

    line(con, "Procesor");
    if ext_max >= 0x8000_0004 {
        let mut brand = [0u8; 48];
        for (i, leaf) in (0x8000_0002u32..=0x8000_0004).enumerate() {
            #[allow(unused_unsafe)]
            // SAFETY: frunza există (verificat mai sus).
            let r = unsafe { __cpuid(leaf) };
            for (j, reg) in [r.eax, r.ebx, r.ecx, r.edx].iter().enumerate() {
                brand[i * 16 + j * 4..i * 16 + j * 4 + 4].copy_from_slice(&reg.to_le_bytes());
            }
        }
        let text = core::str::from_utf8(&brand).unwrap_or("?");
        let _ = writeln!(
            con,
            "{}",
            text.trim_matches(|c: char| c == '\0' || c == ' ')
        );
    } else {
        let _ = writeln!(con, "{}", core::str::from_utf8(&vendor).unwrap_or("?"));
    }

    #[allow(unused_unsafe)]
    // SAFETY: frunzele 1 și 7 există dacă leaf0.eax >= 7; altfel raportăm „nu”.
    let (f1, f7) = unsafe {
        (
            __cpuid(1),
            if leaf0.eax >= 7 {
                Some(__cpuid_count(7, 0))
            } else {
                None
            },
        )
    };
    let yes = |b: bool| if b { "da" } else { "nu" };
    let sse2 = f1.edx & (1 << 26) != 0;
    let avx2 = f7.is_some_and(|r| r.ebx & (1 << 5) != 0);
    let avx512 = f7.is_some_and(|r| r.ebx & (1 << 16) != 0);
    line(con, "AI pe CPU");
    let _ = writeln!(
        con,
        "SSE2 {} | AVX2 {} | AVX-512 {}",
        yes(sse2),
        yes(avx2),
        yes(avx512)
    );
}

fn memory_info(con: &mut Console, bs: &uefi::BootServices) {
    let mut buf = [0u64; 4096]; // 32 KiB, aliniat la 8 octeți
    let mut size = core::mem::size_of_val(&buf);
    let (mut key, mut desc_size, mut desc_ver) = (0usize, 0usize, 0u32);
    // SAFETY: toate pointerii indică variabile locale valide; bufferul are `size` octeți.
    let status = unsafe {
        (bs.get_memory_map)(
            &mut size,
            buf.as_mut_ptr().cast(),
            &mut key,
            &mut desc_size,
            &mut desc_ver,
        )
    };
    line(con, "Harta memoriei");
    if status != uefi::SUCCESS || desc_size < core::mem::size_of::<MemoryDescriptor>() {
        let _ = writeln!(con, "eroare UEFI 0x{status:x}");
        return;
    }

    let mut regions = [MemoryRegion {
        base: 0,
        length: 0,
        kind: 0,
        reserved: 0,
    }; MAX_REGIONS];
    let mut n = 0usize;
    let count = size / desc_size;
    let bytes: *const u8 = buf.as_ptr().cast();
    for i in 0..count {
        // SAFETY: descriptorul i se află în interiorul celor `size` octeți scriși de firmware,
        // la un offset multiplu de desc_size (multiplu de 8).
        let d = unsafe { &*bytes.add(i * desc_size).cast::<MemoryDescriptor>() };
        if d.number_of_pages == 0 {
            continue;
        }
        let region = MemoryRegion {
            base: d.physical_start,
            length: d.number_of_pages * 4096,
            kind: convert_kind(d.ty) as u32,
            reserved: 0,
        };
        // Lipire cu regiunea precedentă dacă e contiguă și de același tip.
        if n > 0 {
            let prev = &mut regions[n - 1];
            if prev.kind == region.kind && prev.end() == Some(region.base) {
                prev.length += region.length;
                continue;
            }
        }
        if n == MAX_REGIONS {
            let _ = writeln!(con, "prea multe regiuni (> {MAX_REGIONS})");
            return;
        }
        regions[n] = region;
        n += 1;
    }
    let regions = &mut regions[..n];
    // Sortare prin inserție după adresă (n mic); ABI-ul cere hartă sortată.
    for i in 1..regions.len() {
        let mut j = i;
        while j > 0 && regions[j - 1].base > regions[j].base {
            regions.swap(j - 1, j);
            j -= 1;
        }
    }

    let _ = write!(con, "{count} descriptori UEFI -> {n} regiuni DJENNER ");
    match validate_memory_map(regions) {
        Ok(()) => {
            con.color(color::LIGHT_GREEN);
            let _ = writeln!(con, "[VALIDA]");
        }
        Err(e) => {
            con.color(color::YELLOW);
            let _ = writeln!(con, "[INVALIDA: {}]", ascii_ro(e.description_ro()));
        }
    }

    const KINDS: [(MemoryKind, &str); 6] = [
        (MemoryKind::Usable, "libera"),
        (MemoryKind::BootloaderReclaimable, "boot (recuperabila)"),
        (MemoryKind::AcpiReclaimable, "ACPI recuperabila"),
        (MemoryKind::AcpiNvs, "ACPI NVS"),
        (MemoryKind::Reserved, "rezervata"),
        (MemoryKind::Defective, "defecta"),
    ];
    for (kind, name) in KINDS {
        let mut bytes_total = 0u64;
        let mut pages_ok = 0u64;
        let mut cnt = 0;
        for r in regions.iter().filter(|r| r.kind() == Some(kind)) {
            bytes_total += r.length;
            if let Some((s, e)) = r.whole_pages() {
                pages_ok += (e - s) / 4096;
            }
            cnt += 1;
        }
        if cnt == 0 {
            continue;
        }
        con.color(color::LIGHT_GRAY);
        let _ = write!(con, "    - {name:<22}");
        con.color(color::WHITE);
        let _ = writeln!(
            con,
            "{:>6} MiB  ({cnt} regiuni, {pages_ok} pagini)",
            bytes_total / MIB
        );
    }
}

/// Conversia tipurilor UEFI în tipurile DJENNER (docs/INTERFACES.md, I1).
fn convert_kind(uefi_type: u32) -> MemoryKind {
    match uefi_type {
        7 => MemoryKind::Usable,                    // ConventionalMemory
        1..=4 => MemoryKind::BootloaderReclaimable, // Loader/BootServices Code/Data
        8 => MemoryKind::Defective,                 // UnusableMemory
        9 => MemoryKind::AcpiReclaimable,           // ACPIReclaimMemory
        10 => MemoryKind::AcpiNvs,                  // ACPIMemoryNVS
        _ => MemoryKind::Reserved, // Reserved, RuntimeServices, MMIO, PalCode, Persistent
    }
}

fn find_rsdp(st: &SystemTable) -> Option<u64> {
    (0..st.number_of_table_entries).find_map(|i| {
        // SAFETY: tabelul de configurare are `number_of_table_entries` intrări.
        let entry = unsafe { &*st.configuration_table.add(i) };
        (entry.vendor_guid == uefi::ACPI_20_TABLE_GUID).then_some(entry.vendor_table as u64)
    })
}

/// Fontul UEFI nu are diacritice: le înlocuim cu litere simple.
fn ascii_ro(s: &str) -> AsciiRo<'_> {
    AsciiRo(s)
}

struct AsciiRo<'a>(&'a str);

impl core::fmt::Display for AsciiRo<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for c in self.0.chars() {
            let c = match c {
                'ă' | 'â' => 'a',
                'Ă' | 'Â' => 'A',
                'î' => 'i',
                'Î' => 'I',
                'ș' | 'ş' => 's',
                'Ș' | 'Ş' => 'S',
                'ț' | 'ţ' => 't',
                'Ț' | 'Ţ' => 'T',
                other => other,
            };
            f.write_fmt(format_args!("{c}"))?;
        }
        Ok(())
    }
}

#[cfg(feature = "qemu-exit")]
fn finish(bs: &uefi::BootServices) -> ! {
    // Ține ecranul vizibil, apoi închide QEMU cu codul de succes (0x10 -> 33).
    // SAFETY: stall este o funcție de boot services; portul 0xF4 este
    // dispozitivul isa-debug-exit al QEMU (feature activ doar pentru QEMU).
    unsafe {
        (bs.stall)(15_000_000);
        core::arch::asm!("out dx, al", in("dx") 0xF4u16, in("al") 0x10u8, options(nomem, nostack));
    }
    halt()
}

#[cfg(not(feature = "qemu-exit"))]
fn finish(bs: &uefi::BootServices) -> ! {
    loop {
        // SAFETY: stall este o funcție de boot services.
        unsafe { (bs.stall)(1_000_000) };
    }
}

fn halt() -> ! {
    loop {
        // SAFETY: `hlt` doar oprește procesorul până la următoarea întrerupere.
        unsafe { core::arch::asm!("hlt", options(nomem, nostack)) };
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    halt()
}
