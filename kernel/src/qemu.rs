//! Ieșirea din QEMU prin dispozitivul isa-debug-exit (docs/TESTING.md).

/// Închide QEMU: succes → cod 33, eșec → cod 35.
#[cfg(feature = "qemu-exit")]
pub fn exit(success: bool) -> ! {
    // SAFETY: feature-ul `qemu-exit` se activează doar pentru QEMU, unde portul
    // 0xF4 este dispozitivul isa-debug-exit.
    unsafe { crate::arch::outb(0xF4, if success { 0x10 } else { 0x11 }) };
    crate::arch::halt_forever()
}
