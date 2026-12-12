//! Microkernelul DJENNER OS.
//!
//! Punct de intrare: `kernel_entry(&BootInfo)`, apelat de `djenner-boot` cu
//! paginarea activă, întreruperile dezactivate și kernelul mapat la
//! 0xFFFF_FFFF_8000_0000 (docs/INTERFACES.md, I1).

#![no_std]
#![no_main]

mod arch;
mod console;
mod log;
mod pit;
mod qemu;
mod serial;
mod sync;
mod tests;
mod time;

use djenner_abi::boot::{BootInfo, MemoryKind, MemoryRegion, validate_memory_map};
use tests::Test;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// Punct de intrare apelat doar de bootloader, care garantează pointerul (I1).
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
pub extern "sysv64" fn kernel_entry(info: *const BootInfo) -> ! {
    serial::init();
    time::calibrate();
    klog!(Info, Boot, "DJENNER OS v{VERSION} — kernelul a pornit");
    if info.is_null() {
        panic!("BootInfo lipsește");
    }
    // SAFETY: bootloaderul predă un BootInfo valid, mapat permanent; îl validăm imediat.
    let info: &'static BootInfo = unsafe { &*info };
    if let Err(e) = info.validate() {
        panic!("BootInfo invalid: {}", e.description_ro());
    }
    console::init(info);
    klog!(
        Info,
        Boot,
        "DJENNER OS v{VERSION} — kernelul a pornit (consola grafică activă)"
    );
    klog!(Info, Boot, "BootInfo valid (versiunea {})", info.version);
    klog!(
        Info,
        Cpu,
        "ceas TSC calibrat: {} MHz",
        time::tsc_per_ms() / 1000
    );

    let map = memory_map(info);
    match validate_memory_map(map) {
        Ok(()) => klog!(
            Info,
            Memory,
            "harta memoriei: {} regiuni, validă",
            map.len()
        ),
        Err(e) => panic!("harta memoriei invalidă: {}", e.description_ro()),
    }
    let (free, free_regions) = map
        .iter()
        .filter(|r| r.kind() == Some(MemoryKind::Usable))
        .filter_map(|r| r.whole_pages())
        .fold((0u64, 0u32), |(sum, n), (s, e)| (sum + (e - s), n + 1));
    klog!(
        Info,
        Memory,
        "memorie liberă: {} MiB în {} regiuni",
        free / (1024 * 1024),
        free_regions
    );
    klog!(
        Info,
        Boot,
        "kernel la 0x{:x} (fizic), {} KiB; framebuffer {}x{}",
        info.kernel_phys_base,
        info.kernel_size / 1024,
        info.framebuffer.width,
        info.framebuffer.height
    );

    let ok = tests::run_all(info, TESTS);
    finish(ok)
}

fn memory_map(info: &'static BootInfo) -> &'static [MemoryRegion] {
    // SAFETY: `validate()` a verificat adresa (nenulă, aliniată); bootloaderul
    // garantează `memory_map_len` regiuni la această adresă virtuală.
    unsafe {
        core::slice::from_raw_parts(
            info.memory_map_addr as *const MemoryRegion,
            info.memory_map_len as usize,
        )
    }
}

static TESTS: &[Test] = &[Test {
    id: "BOOT-01",
    name: "kernelul primește un BootInfo valid și o hartă a memoriei corectă",
    run: |info| {
        info.validate().map_err(|_| "BootInfo invalid")?;
        validate_memory_map(memory_map(info)).map_err(|_| "hartă invalidă")?;
        if !memory_map(info)
            .iter()
            .any(|r| r.kind() == Some(MemoryKind::KernelImage))
        {
            return Err("imaginea kernelului lipsește din hartă");
        }
        Ok(())
    },
}];

fn finish(ok: bool) -> ! {
    if ok {
        klog!(Info, Boot, "pornire completă; sistemul este în așteptare");
    }
    #[cfg(feature = "hold-screen")]
    pit::sleep_ms(8000);
    #[cfg(feature = "qemu-exit")]
    qemu::exit(ok);
    #[cfg(not(feature = "qemu-exit"))]
    {
        let _ = ok;
        arch::halt_forever()
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    arch::disable_interrupts();
    match info.location() {
        Some(l) => klog!(
            Error,
            Boot,
            "PANICĂ la {}:{}: {}",
            l.file(),
            l.line(),
            info.message()
        ),
        None => klog!(Error, Boot, "PANICĂ: {}", info.message()),
    }
    #[cfg(feature = "qemu-exit")]
    qemu::exit(false);
    #[cfg(not(feature = "qemu-exit"))]
    arch::halt_forever()
}
