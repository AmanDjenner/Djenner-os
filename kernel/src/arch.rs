//! Operații x86-64 de nivel jos folosite în tot kernelul.

use core::arch::asm;

/// # Safety
/// Scrierea într-un port I/O poate afecta hardware-ul; apelantul alege portul.
pub unsafe fn outb(port: u16, value: u8) {
    // SAFETY: delegat apelantului.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags))
    };
}

/// # Safety
/// Ca la [`outb`], pentru 16 biți.
#[cfg_attr(feature = "qemu-exit", allow(dead_code))] // folosit de comanda `oprire`
pub unsafe fn outw(port: u16, value: u16) {
    // SAFETY: delegat apelantului.
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack, preserves_flags))
    };
}

/// # Safety
/// Citirea unui port I/O poate avea efecte secundare asupra dispozitivului.
pub unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: delegat apelantului.
    unsafe {
        asm!("in al, dx", out("al") value, in("dx") port, options(nomem, nostack, preserves_flags))
    };
    value
}

/// # Safety
/// Ca la [`outb`], pentru 32 de biți.
pub unsafe fn outl(port: u16, value: u32) {
    // SAFETY: delegat apelantului.
    unsafe {
        asm!("out dx, eax", in("dx") port, in("eax") value, options(nomem, nostack, preserves_flags))
    };
}

/// # Safety
/// Ca la [`inb`], pentru 32 de biți.
pub unsafe fn inl(port: u16) -> u32 {
    let value: u32;
    // SAFETY: delegat apelantului.
    unsafe {
        asm!("in eax, dx", out("eax") value, in("dx") port, options(nomem, nostack, preserves_flags))
    };
    value
}

/// `true` dacă întreruperile sunt activate (RFLAGS.IF).
pub fn interrupts_enabled() -> bool {
    let flags: u64;
    // SAFETY: citirea RFLAGS nu are efecte secundare.
    unsafe { asm!("pushfq", "pop {}", out(reg) flags, options(nomem, preserves_flags)) };
    flags & (1 << 9) != 0
}

pub fn disable_interrupts() {
    // SAFETY: `cli` doar maschează întreruperile.
    unsafe { asm!("cli", options(nomem, nostack)) };
}

pub fn enable_interrupts() {
    // SAFETY: `sti` activează întreruperile; IDT-ul trebuie să fie încărcat (M3+).
    unsafe { asm!("sti", options(nomem, nostack)) };
}

/// Oprește procesorul până la următoarea întrerupere.
pub fn halt() {
    // SAFETY: `hlt` nu modifică memoria.
    unsafe { asm!("hlt", options(nomem, nostack, preserves_flags)) };
}

/// Oprește definitiv procesorul.
pub fn halt_forever() -> ! {
    disable_interrupts();
    loop {
        halt();
    }
}

/// Contorul de cicluri al procesorului.
pub fn rdtsc() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: `rdtsc` doar citește contorul.
    unsafe {
        asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags))
    };
    (u64::from(hi) << 32) | u64::from(lo)
}
