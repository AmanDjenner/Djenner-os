//! Microkernelul DJENNER OS.
//!
//! Punct de intrare: `kernel_entry(&BootInfo)`, apelat de `djenner-boot` cu
//! paginarea activă, întreruperile dezactivate și kernelul mapat la
//! 0xFFFF_FFFF_8000_0000 (docs/INTERFACES.md, I1).

#![no_std]
#![no_main]

extern crate alloc;

mod aitests;
mod aparare;
mod apic;
mod arch;
mod cap;
mod cdetests;
mod cluster;
mod computetests;
mod console;
mod consoletests;
mod contain;
mod control;
mod gdt;
mod guard;
mod guardtests;
mod gwtests;
mod interrupts;
mod ipc;
mod keyboard;
mod log;
mod mandate;
mod memory;
mod nettests;
mod paznic;
mod pci;
mod pit;
mod process;
mod qemu;
mod regtests;
mod resources;
mod restests;
mod scheduler;
mod secjournal;
mod sectests;
mod serial;
mod services;
mod shell;
mod storage;
mod storetests;
mod sync;
mod syscall;
mod tests;
mod time;
mod usertests;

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
    gdt::init();
    interrupts::init();
    klog!(
        Info,
        Cpu,
        "GDT + TSS încărcate (stive IST pentru #DF, NMI, #MC); IDT cu 256 de vectori"
    );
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
    memory::init(info, map);
    let (smep, smap) = syscall::init();
    klog!(
        Info,
        Cpu,
        "syscall activ; protecții: SMEP {}, SMAP {}",
        if smep { "da" } else { "nu" },
        if smap { "da" } else { "nu" }
    );
    scheduler::init();
    apic::init();
    arch::enable_interrupts();
    pci::init();
    if let Err(e) = mandate::start_watchdog() {
        klog!(
            Error,
            Services,
            "paznicul mandatelor nu a pornit: {}",
            e.description_ro()
        );
    }
    if let Err(e) = services::start() {
        panic!("serviciile nu au pornit: {}", e.description_ro());
    }
    // Monitorizarea deterministă (ADR-0012 §3); oprirea de urgență nu depinde de ea.
    if let Err(e) = aparare::start() {
        klog!(
            Error,
            Security,
            "serviciul aparare nu a pornit: {}",
            e.description_ro()
        );
    }
    storage::wait_ready();
    storage::security_init();
    storage::start();
    if let Err(e) = resources::start() {
        klog!(
            Error,
            Services,
            "managerul de resurse nu a pornit: {}",
            e.description_ro()
        );
    }
    if let Err(e) = control::start_registry() {
        klog!(
            Error,
            Services,
            "registrul agenților nu a pornit: {}",
            e.description_ro()
        );
    }
    paznic::start();
    klog!(
        Info,
        Boot,
        "kernel la 0x{:x} (fizic), {} KiB; framebuffer {}x{}",
        info.kernel_phys_base,
        info.kernel_size / 1024,
        info.framebuffer.width,
        info.framebuffer.height
    );

    let ok = tests::run_all(
        info,
        &[
            TESTS,
            usertests::TESTS,
            storetests::TESTS,
            consoletests::TESTS,
            nettests::TESTS,
            aitests::TESTS,
            computetests::TESTS,
            sectests::TESTS,
            regtests::TESTS,
            restests::TESTS,
            gwtests::TESTS,
            guardtests::TESTS,
            cdetests::TESTS,
        ],
    );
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

static TESTS: &[Test] = &[
    Test {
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
    },
    Test {
        id: "CPU-01",
        name: "int3 -> handler -> revenire",
        run: |_| {
            let before = interrupts::breakpoints();
            // SAFETY: `int3` declanșează vectorul 3, tratat și reluat de handler.
            unsafe { core::arch::asm!("int3") };
            if interrupts::breakpoints() == before + 1 {
                Ok(())
            } else {
                Err("handlerul de breakpoint nu a rulat")
            }
        },
    },
    Test {
        id: "CPU-02",
        name: "#DF, NMI și #MC folosesc stive IST separate",
        run: |_| {
            let (lo, hi) = gdt::double_fault_stack();
            if gdt::tss_ist(gdt::IST_DOUBLE_FAULT) != hi || hi <= lo {
                return Err("IST1 din TSS nu indică stiva de double fault");
            }
            if interrupts::idt_ist(8) != gdt::IST_DOUBLE_FAULT
                || interrupts::idt_ist(2) != gdt::IST_NMI
                || interrupts::idt_ist(18) != gdt::IST_MACHINE_CHECK
            {
                return Err("IDT nu folosește IST pentru #DF/NMI/#MC");
            }
            Ok(())
        },
    },
    Test {
        id: "CPU-03",
        name: "eroare de pagină prinsă, cu adresa corectă în CR2, și execuție reluată",
        run: |_| {
            // Adresă canonică nemapată (peste maparea de identitate).
            const UNMAPPED: u64 = 0x0000_7000_0000_0000;
            match interrupts::probe_read(UNMAPPED) {
                Err(addr) if addr == UNMAPPED => {}
                Err(_) => return Err("CR2 raportează altă adresă"),
                Ok(_) => return Err("citirea nu a produs #PF"),
            }
            // O adresă mapată trebuie citită normal.
            let ok = interrupts::probe_read(VERSION.as_ptr() as u64);
            if ok.is_err() {
                return Err("o adresă validă a produs #PF");
            }
            Ok(())
        },
    },
    Test {
        id: "MEM-01",
        name: "10 000 de cadre alocate și eliberate, distincte, fără scurgeri",
        run: |_| {
            // Fără preempțiune pe durata măsurătorii: alte task-uri (ex. serviciul
            // `retea`) nu alocă cadre între cele două citiri ale contorului global.
            let irq = arch::interrupts_enabled();
            arch::disable_interrupts();
            let r = mem01();
            if irq {
                arch::enable_interrupts();
            }
            r
        },
    },
    Test {
        id: "MEM-02",
        name: "map/unmap: scriere prin noua mapare, traducere, #PF după demapare",
        run: |_| {
            const VA: u64 = 0xFFFF_D000_0000_0000;
            const PATTERN: u64 = 0xD1E2_4E57_0000_0001;
            let f = memory::alloc_frame().ok_or("fără cadre")?;
            memory::map_page(VA, f, memory::flags::WRITABLE | memory::flags::NO_EXECUTE)
                .map_err(|_| "map_page a eșuat")?;
            // SAFETY: VA tocmai a fost mapată la un cadru propriu.
            unsafe { (VA as *mut u64).write_volatile(PATTERN) };
            // SAFETY: același cadru, văzut prin maparea memoriei fizice.
            let alias = unsafe { (memory::phys_to_virt(f) as *const u64).read_volatile() };
            if alias != PATTERN {
                return Err("datele nu apar în cadrul fizic");
            }
            if memory::translate(VA) != Some(f) {
                return Err("translate() greșit");
            }
            if memory::unmap_page(VA) != Ok(f) {
                return Err("unmap_page a întors alt cadru");
            }
            if interrupts::probe_read(VA) != Err(VA) {
                return Err("pagina demapată este încă accesibilă");
            }
            memory::free_frame(f).map_err(|_| "eliberare respinsă")?;
            Ok(())
        },
    },
    Test {
        id: "MEM-03",
        name: "heap: Vec, Box, String funcționează și memoria se recuperează",
        run: |_| {
            // Ca la MEM-01: fără preempțiune, serviciile care pornesc în paralel (`retea`,
            // `ai`) nu alocă din heap-ul kernelului între cele două citiri.
            let irq = arch::interrupts_enabled();
            arch::disable_interrupts();
            let r = mem03();
            if irq {
                arch::enable_interrupts();
            }
            r
        },
    },
    Test {
        id: "CPU-02b",
        name: "depășirea stivei (pagină de gardă) -> #DF pe stiva IST, fără triple fault",
        run: |_| {
            const GUARD: u64 = 0xFFFF_D100_0000_0000; // rămâne nemapată
            const PAGES: u64 = 4;
            let mut frames = [0u64; PAGES as usize];
            for (i, f) in frames.iter_mut().enumerate() {
                *f = memory::alloc_frame().ok_or("fără cadre")?;
                let va = GUARD + (i as u64 + 1) * 4096;
                memory::map_page(va, *f, memory::flags::WRITABLE | memory::flags::NO_EXECUTE)
                    .map_err(|_| "map_page a eșuat")?;
            }
            let on_ist = interrupts::stack_overflow_test(GUARD + (PAGES + 1) * 4096);
            for (i, f) in frames.iter().enumerate() {
                let _ = memory::unmap_page(GUARD + (i as u64 + 1) * 4096);
                let _ = memory::free_frame(*f);
            }
            if on_ist {
                Ok(())
            } else {
                Err("#DF nu a rulat pe stiva IST")
            }
        },
    },
    Test {
        id: "INT-01",
        name: "timerul APIC: ~50 de tick-uri în 500 ms (±10%)",
        run: |_| {
            if !arch::interrupts_enabled() {
                return Err("întreruperile sunt dezactivate");
            }
            let t0 = apic::ticks();
            let start = time::uptime_ns();
            while time::uptime_ns() - start < 500_000_000 {
                arch::halt();
            }
            let n = apic::ticks() - t0;
            klog!(Info, Interrupts, "INT-01: {n} tick-uri în 500 ms");
            if (45..=55).contains(&n) {
                Ok(())
            } else {
                Err("frecvența timerului e în afara toleranței")
            }
        },
    },
    Test {
        id: "SCH-01",
        name: "3 task-uri fără cedare voluntară progresează sub preempție",
        run: |_| {
            use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
            static COUNTERS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
            static STOP: AtomicBool = AtomicBool::new(false);
            fn work(i: usize) {
                while !STOP.load(Ordering::Relaxed) {
                    COUNTERS[i].fetch_add(1, Ordering::Relaxed);
                }
            }
            let entries: [fn(); 3] = [|| work(0), || work(1), || work(2)];
            let names = ["lucru-0", "lucru-1", "lucru-2"];
            let switches0 = scheduler::switches();
            let mut ids = [0; 3];
            for i in 0..3 {
                ids[i] = scheduler::spawn(names[i], entries[i]).map_err(|_| "spawn a eșuat")?;
            }
            // Trei ferestre de 100 ms: în fiecare, fiecare task trebuie să avanseze.
            for _ in 0..3 {
                let before: [u64; 3] =
                    core::array::from_fn(|i| COUNTERS[i].load(Ordering::Relaxed));
                let start = time::uptime_ns();
                while time::uptime_ns() - start < 100_000_000 {
                    arch::halt();
                }
                for i in 0..3 {
                    if COUNTERS[i].load(Ordering::Relaxed) == before[i] {
                        STOP.store(true, Ordering::Relaxed);
                        return Err("un task nu a primit procesor într-o fereastră de 100 ms");
                    }
                }
            }
            STOP.store(true, Ordering::Relaxed);
            let deadline = time::uptime_ns() + 500_000_000;
            while ids
                .iter()
                .any(|&id| scheduler::state(id).is_some_and(|s| s != scheduler::State::Dead))
            {
                if time::uptime_ns() > deadline {
                    return Err("task-urile nu s-au terminat");
                }
                scheduler::yield_now();
            }
            let sw = scheduler::switches() - switches0;
            klog!(
                Info,
                Scheduler,
                "SCH-01: {} comutări de context; contoare {} / {} / {}",
                sw,
                COUNTERS[0].load(Ordering::Relaxed),
                COUNTERS[1].load(Ordering::Relaxed),
                COUNTERS[2].load(Ordering::Relaxed)
            );
            if sw < 20 {
                Err("prea puține comutări de context")
            } else {
                Ok(())
            }
        },
    },
    Test {
        id: "IPC-01",
        name: "10 000 de mesaje ping-pong între 2 task-uri pe un canal",
        run: |_| {
            use core::sync::atomic::{AtomicU32, Ordering};
            use djenner_abi::cap::Handle;
            use djenner_abi::ipc::{MessageFlags, label};
            static SERVER_END: AtomicU32 = AtomicU32::new(0);
            const ROUNDS: u64 = 10_000;
            fn server() {
                let h = loop {
                    if let Some(h) = Handle::new(SERVER_END.load(Ordering::Acquire)) {
                        break h;
                    }
                    scheduler::yield_now();
                };
                let mut buf = [0u8; 64];
                while let Ok(m) = ipc::recv(h, &mut buf) {
                    if m.label == label::SHUTDOWN {
                        break;
                    }
                    let n = m.payload_len as usize;
                    if ipc::send(h, label::PING, MessageFlags::REPLY, &buf[..n]).is_err() {
                        break;
                    }
                }
                let _ = ipc::close(h);
            }
            let (client, server_end) = ipc::channel_create();
            let id = scheduler::spawn("ipc-ecou", server).map_err(|_| "spawn a eșuat")?;
            let moved =
                cap::transfer(server_end, id).map_err(|_| "transferul capătului a eșuat")?;
            SERVER_END.store(moved.raw(), Ordering::Release);
            if cap::get(server_end).is_ok() {
                return Err("capabilitatea transferată a rămas și la emitent");
            }
            let start = time::uptime_ns();
            let mut buf = [0u8; 64];
            for i in 0..ROUNDS {
                ipc::send(client, label::PING, MessageFlags::NONE, &i.to_le_bytes())
                    .map_err(|_| "send a eșuat")?;
                let m = ipc::recv(client, &mut buf).map_err(|_| "recv a eșuat")?;
                if !m.flags.contains(MessageFlags::REPLY)
                    || m.payload_len != 8
                    || buf[..8] != i.to_le_bytes()
                    || u64::from(m.sender) != id
                {
                    return Err("răspuns greșit");
                }
            }
            let ns = (time::uptime_ns() - start).max(1);
            ipc::send(client, label::SHUTDOWN, MessageFlags::ONEWAY, &[])
                .map_err(|_| "shutdown")?;
            ipc::close(client).map_err(|_| "close")?;
            klog!(
                Info,
                Ipc,
                "IPC-01: {} mesaje în {} ms ({} mesaje/s, {} ns/drum dus-întors)",
                2 * ROUNDS,
                ns / 1_000_000,
                2 * ROUNDS * 1_000_000_000 / ns,
                ns / ROUNDS
            );
            Ok(())
        },
    },
    Test {
        id: "IPC-04",
        name: "un capăt rămas fără partener nu atinge canalul nou care îi refolosește locul",
        run: |_| {
            use djenner_abi::ipc::{MessageFlags, label};
            let mut buf = [0u8; 16];
            for _ in 0..8 {
                let (a, b) = ipc::channel_create();
                ipc::close(a).map_err(|_| "close a")?;
                // Locul lui `a` e liber; canalul nou îl poate refolosi.
                let (c, d) = ipc::channel_create();
                ipc::close(b).map_err(|_| "close b")?;
                ipc::send(c, label::PING, MessageFlags::NONE, b"x")
                    .map_err(|_| "canalul nou a fost închis de capătul vechi")?;
                ipc::recv(d, &mut buf).map_err(|_| "mesajul nu a ajuns pe canalul nou")?;
                ipc::send(d, label::PING, MessageFlags::NONE, b"y")
                    .map_err(|_| "canalul nou a fost închis de capătul vechi")?;
                ipc::recv(c, &mut buf).map_err(|_| "răspunsul nu a ajuns")?;
                ipc::close(c).map_err(|_| "close c")?;
                ipc::close(d).map_err(|_| "close d")?;
            }
            Ok(())
        },
    },
    Test {
        id: "IPC-02",
        name: "drepturi: fără SEND -> PermissionDenied; drepturile nu cresc; canal închis",
        run: |_| {
            use djenner_abi::cap::{Handle, Rights};
            use djenner_abi::error::ErrorCode;
            use djenner_abi::ipc::{MessageFlags, label};
            let (a, b) = ipc::channel_create();
            let recv_only = ipc::derive(a, Rights::RECV).map_err(|_| "derive")?;
            if ipc::send(recv_only, label::PING, MessageFlags::NONE, b"x")
                != Err(ErrorCode::PermissionDenied)
            {
                return Err("trimitere permisă fără SEND");
            }
            let escalated =
                ipc::derive(recv_only, Rights::SEND | Rights::RECV).map_err(|_| "derive")?;
            if ipc::send(escalated, label::PING, MessageFlags::NONE, b"x")
                != Err(ErrorCode::PermissionDenied)
            {
                return Err("drepturile au crescut prin derive");
            }
            if cap::transfer(recv_only, scheduler::current_id()) != Err(ErrorCode::PermissionDenied)
            {
                return Err("transfer permis fără GRANT");
            }
            let bogus = Handle::new(9999).ok_or("handle")?;
            if ipc::send(bogus, label::PING, MessageFlags::NONE, b"x")
                != Err(ErrorCode::InvalidHandle)
            {
                return Err("handle inexistent acceptat");
            }
            ipc::close(b).map_err(|_| "close")?;
            if ipc::send(a, label::PING, MessageFlags::NONE, b"x") != Err(ErrorCode::ChannelClosed)
            {
                return Err("trimitere reușită spre un capăt închis");
            }
            let mut buf = [0u8; 8];
            if ipc::recv(a, &mut buf) != Err(ErrorCode::ChannelClosed) {
                return Err("recv nu raportează canalul închis");
            }
            for h in [escalated, recv_only, a] {
                ipc::close(h).map_err(|_| "close")?;
            }
            if cap::get(a) != Err(ErrorCode::InvalidHandle) {
                return Err("handle-ul închis este încă valid");
            }
            Ok(())
        },
    },
    Test {
        id: "SVC-01",
        name: "serviciile log și monitor (procese în inelul 3) răspund prin IPC la PING și STATUS",
        run: |_| {
            use djenner_abi::ipc::{MessageFlags, label};
            for name in ["log", "monitor"] {
                let pid = services::pid_of(name).ok_or("serviciu negăsit")?;
                if !process::saw_ring3(pid)
                    && process::status(pid) != Some(process::Status::Running)
                {
                    return Err("serviciul nu rulează ca proces");
                }
                let (m, text) =
                    services::call(name, label::PING, &[]).map_err(|e| e.description_ro())?;
                if !m.flags.contains(MessageFlags::REPLY) || text != "pong" {
                    return Err("răspuns PING greșit");
                }
                if u64::from(m.sender) != pid {
                    return Err("răspunsul nu vine de la procesul serviciului");
                }
                let (m, text) =
                    services::call(name, label::STATUS, &[]).map_err(|_| "STATUS a eșuat")?;
                if m.flags.contains(MessageFlags::ERROR) || !text.starts_with(name) {
                    return Err("răspuns STATUS greșit");
                }
                klog!(Info, Services, "STATUS {name}: {text}");
                let (m, _) = services::call(name, 0xFFFF, &[]).map_err(|_| "cerere necunoscută")?;
                if !m.flags.contains(MessageFlags::ERROR) {
                    return Err("eticheta necunoscută nu a fost refuzată");
                }
                if !process::saw_ring3(pid) {
                    return Err("serviciul nu a executat syscall-uri din inelul 3");
                }
            }
            let (m, text) = services::call(
                "log",
                services::LOG_WRITE,
                "salut de la testul SVC-01".as_bytes(),
            )
            .map_err(|_| "LOG_WRITE a eșuat")?;
            if m.flags.contains(MessageFlags::ERROR) || !text.starts_with("scris") {
                return Err("log nu a confirmat scrierea");
            }
            Ok(())
        },
    },
    Test {
        id: "KBD-01",
        name: "tastatura: coduri de scanare -> caractere (Shift, Caps Lock, Enter, săgeți)",
        run: |_| {
            use keyboard::{Key, translate};
            let seq: [(u8, Option<Key>); 10] = [
                (0x23, Some(Key::Char('h'))),
                (0x2A, None), // Shift apăsat
                (0x23, Some(Key::Char('H'))),
                (0x02, Some(Key::Char('!'))),
                (0xAA, None), // Shift eliberat
                (0x39, Some(Key::Char(' '))),
                (0x0E, Some(Key::Backspace)),
                (0x1C, Some(Key::Enter)),
                (0xE0, None),
                (0x48, Some(Key::Up)),
            ];
            for (code, want) in seq {
                if translate(code) != want {
                    return Err("traducere greșită");
                }
            }
            translate(0x3A); // Caps Lock
            let caps = translate(0x1E);
            translate(0x3A);
            if caps != Some(Key::Char('A')) || translate(0x9E).is_some() {
                return Err("Caps Lock sau eliberarea tastei tratate greșit");
            }
            Ok(())
        },
    },
    Test {
        id: "CON-01",
        name: "consola de administrare execută comenzile (fără tastatură)",
        run: |_| {
            for cmd in [
                "ajutor",
                "despre",
                "stare",
                "servicii",
                "memorie",
                "taskuri",
                "ceas",
                "autonomie",
                "log test CON-01",
            ] {
                if !shell::execute(cmd) {
                    return Err("comandă cunoscută respinsă");
                }
            }
            if shell::execute("nu-exista") {
                return Err("comandă necunoscută acceptată");
            }
            Ok(())
        },
    },
];

fn finish(ok: bool) -> ! {
    storage::shutdown_flush();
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
        shell::run()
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

/// Corpul testului MEM-03 (rulat fără întreruperi).
fn mem03() -> Result<(), &'static str> {
    let (free0, _) = memory::heap_stats();
    {
        let v: alloc::vec::Vec<u64> = (0..100_000).collect();
        if v.iter().sum::<u64>() != 100_000 * 99_999 / 2 {
            return Err("Vec a pierdut date");
        }
        let b = alloc::boxed::Box::new([7u8; 4096]);
        let s = alloc::format!("DJENNER {}", 42);
        if b.iter().any(|&x| x != 7) || s != "DJENNER 42" {
            return Err("Box/String corupte");
        }
    }
    if memory::heap_stats().0 != free0 {
        return Err("scurgere în heap");
    }
    Ok(())
}

/// Corpul testului MEM-01 (rulat fără întreruperi).
fn mem01() -> Result<(), &'static str> {
    let (free0, _) = memory::frame_stats();
    let mut frames = alloc::vec::Vec::with_capacity(10_000);
    while frames.len() < 10_000 {
        match memory::alloc_frame() {
            Some(f) => frames.push(f),
            None => break,
        }
    }
    let enough = frames.len() == 10_000;
    let mut sorted = frames.clone();
    sorted.sort_unstable();
    sorted.dedup();
    let distinct = sorted.len() == frames.len();
    for f in frames {
        memory::free_frame(f).map_err(|_| "eliberare respinsă")?;
    }
    if !enough {
        return Err("nu s-au putut aloca 10 000 de cadre");
    }
    if !distinct {
        return Err("același cadru a fost alocat de două ori");
    }
    if memory::frame_stats().0 != free0 {
        return Err("scurgere de cadre");
    }
    Ok(())
}
