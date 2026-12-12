//! Temporizatorul PIT 8254, canalul 2 (fără întreruperi): așteptări precise,
//! folosite pentru calibrarea TSC și a timerului APIC.

use crate::arch::{inb, outb};

const PIT_HZ: u64 = 1_193_182;

/// Așteaptă `ms` milisecunde prin polling (max. 50 ms per pas).
pub fn sleep_ms(mut ms: u64) {
    while ms > 0 {
        let step = ms.min(50);
        wait_ticks((PIT_HZ * step / 1000) as u16);
        ms -= step;
    }
}

fn wait_ticks(count: u16) {
    // SAFETY: porturile 0x42/0x43/0x61 aparțin PIT și controllerului de difuzor;
    // difuzorul rămâne oprit (bitul 1 din 0x61 = 0).
    unsafe {
        let gate = inb(0x61) & !0x03;
        outb(0x61, gate); // poarta canalului 2 jos
        outb(0x43, 0b1011_0000); // canal 2, lo/hi, mod 0 (numărătoare unică)
        outb(0x42, (count & 0xFF) as u8);
        outb(0x42, (count >> 8) as u8);
        outb(0x61, gate | 0x01); // poarta sus: începe numărătoarea
        while inb(0x61) & 0x20 == 0 {
            core::hint::spin_loop();
        }
        outb(0x61, gate);
    }
}
