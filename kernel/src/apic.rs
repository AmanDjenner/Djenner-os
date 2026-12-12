//! Local APIC: înlocuiește PIC-ul 8259 și dă timerul periodic al kernelului.
//!
//! Registrele APIC sunt MMIO; le mapăm la o adresă proprie, fără cache
//! (PCD|PWT), pentru că maparea generală a memoriei fizice folosește write-back.

use crate::arch::outb;
use crate::interrupts::{self, InterruptFrame};
use crate::memory::{self, flags};
use crate::{klog, pit};
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

pub const TIMER_VECTOR: u8 = 32;
pub const SPURIOUS_VECTOR: u8 = 0xFF;
pub const TIMER_HZ: u64 = 100;

/// Adresa virtuală a registrelor APIC (docs/kernel/MEMORY_DESIGN.md: zona MMIO).
const APIC_VIRT: u64 = 0xFFFF_E000_0000_0000;
const PAGE_CACHE_DISABLE: u64 = (1 << 3) | (1 << 4); // PWT | PCD

const REG_ID: u32 = 0x20;
const REG_EOI: u32 = 0xB0;
const REG_SVR: u32 = 0xF0;
const REG_LVT_TIMER: u32 = 0x320;
const REG_TIMER_INITIAL: u32 = 0x380;
const REG_TIMER_CURRENT: u32 = 0x390;
const REG_TIMER_DIVIDE: u32 = 0x3E0;
const LVT_MASKED: u32 = 1 << 16;
const LVT_PERIODIC: u32 = 1 << 17;

static TICKS: AtomicU64 = AtomicU64::new(0);

fn read(reg: u32) -> u32 {
    // SAFETY: APIC_VIRT este mapată la registrele APIC în `init`.
    unsafe { ((APIC_VIRT + u64::from(reg)) as *const u32).read_volatile() }
}

fn write(reg: u32, value: u32) {
    // SAFETY: ca mai sus.
    unsafe { ((APIC_VIRT + u64::from(reg)) as *mut u32).write_volatile(value) }
}

fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: MSR-ul citit (IA32_APIC_BASE) există pe orice CPU cu APIC.
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack)) };
    (u64::from(hi) << 32) | u64::from(lo)
}

fn has_apic() -> bool {
    // `__cpuid` era `unsafe` în versiunile mai vechi de Rust; rust-version = 1.88.
    // SAFETY: CPUID frunza 1 există pe orice procesor x86-64.
    #[allow(unused_unsafe)]
    let r = unsafe { core::arch::x86_64::__cpuid(1) };
    r.edx & (1 << 9) != 0
}

/// Remapează PIC-ul 8259 peste vectorii 0x20–0x2F și îl maschează complet,
/// ca să nu trimită întreruperi rătăcite peste vectorii excepțiilor.
fn disable_pic() {
    // SAFETY: secvența standard ICW1–ICW4 pentru PIC-urile master (0x20) și slave (0xA0).
    unsafe {
        outb(0x20, 0x11);
        outb(0xA0, 0x11);
        outb(0x21, 0x20);
        outb(0xA1, 0x28);
        outb(0x21, 0x04);
        outb(0xA1, 0x02);
        outb(0x21, 0x01);
        outb(0xA1, 0x01);
        outb(0x21, 0xFF);
        outb(0xA1, 0xFF);
    }
}

fn on_timer(_: &mut InterruptFrame) {
    TICKS.fetch_add(1, Ordering::Relaxed);
    eoi();
    crate::scheduler::on_tick();
}

fn on_spurious(_: &mut InterruptFrame) {
    // Întreruperile false nu primesc EOI (specificația Intel SDM 10.9).
}

/// Identificatorul APIC al procesorului (destinația mesajelor MSI).
pub fn id() -> u32 {
    read(REG_ID) >> 24
}

/// Confirmă sfârșitul întreruperii curente.
pub fn eoi() {
    write(REG_EOI, 0);
}

/// Numărul de tick-uri ale timerului de la pornire.
pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

/// Activează APIC-ul local și pornește timerul periodic la [`TIMER_HZ`].
pub fn init() {
    if !has_apic() {
        panic!("procesorul nu are APIC local");
    }
    disable_pic();
    let base = rdmsr(0x1B) & 0x000F_FFFF_FFFF_F000;
    if let Err(e) = memory::map_page(
        APIC_VIRT,
        base,
        flags::WRITABLE | flags::NO_EXECUTE | PAGE_CACHE_DISABLE,
    ) {
        panic!("nu pot mapa APIC: {}", e.description_ro());
    }
    interrupts::register(TIMER_VECTOR, on_timer).expect("vectorul timerului e liber");
    interrupts::register(SPURIOUS_VECTOR, on_spurious).expect("vectorul fals e liber");
    write(REG_SVR, 0x100 | u32::from(SPURIOUS_VECTOR)); // APIC activat

    // Calibrare: câte unități numără timerul (divizor 16) în 10 ms măsurate cu PIT.
    write(REG_TIMER_DIVIDE, 0b0011);
    write(REG_LVT_TIMER, LVT_MASKED);
    write(REG_TIMER_INITIAL, u32::MAX);
    pit::sleep_ms(10);
    let per_10ms = u32::MAX - read(REG_TIMER_CURRENT);
    write(REG_TIMER_INITIAL, 0);

    let count = (u64::from(per_10ms) * 100 / TIMER_HZ).max(1);
    write(REG_LVT_TIMER, LVT_PERIODIC | u32::from(TIMER_VECTOR));
    write(REG_TIMER_INITIAL, count as u32);
    klog!(
        Info,
        Interrupts,
        "APIC {} la 0x{:x}: timer {} Hz ({} unități/tick, divizor 16); PIC 8259 dezactivat",
        read(REG_ID) >> 24,
        base,
        TIMER_HZ,
        count
    );
}
