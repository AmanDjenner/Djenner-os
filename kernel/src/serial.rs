//! Driver minim pentru portul serial 16550 (COM1): ieșirea de diagnostic a kernelului.

use crate::arch::{inb, outb};
use crate::sync::SpinLock;
use core::fmt;

const COM1: u16 = 0x3F8;

pub struct Serial;

pub static SERIAL: SpinLock<Serial> = SpinLock::new(Serial);

pub fn init() {
    // SAFETY: secvența standard de inițializare a unui 16550 la COM1.
    unsafe {
        outb(COM1 + 1, 0x00); // fără întreruperi
        outb(COM1 + 3, 0x80); // DLAB
        outb(COM1, 0x01); // divizor 1 = 115200 baud
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03); // 8N1
        outb(COM1 + 2, 0xC7); // FIFO
        outb(COM1 + 4, 0x0B); // DTR, RTS, OUT2
    }
}

impl Serial {
    fn write_byte(&mut self, b: u8) {
        // SAFETY: așteptăm registrul de transmisie gol (LSR bit 5), apoi scriem.
        unsafe {
            while inb(COM1 + 5) & 0x20 == 0 {
                core::hint::spin_loop();
            }
            outb(COM1, b);
        }
    }
}

impl fmt::Write for Serial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(b);
        }
        Ok(())
    }
}
