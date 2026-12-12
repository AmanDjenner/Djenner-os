//! Tastatura PS/2 (controller i8042), citită prin polling din consola interactivă.
//!
//! Firmware-ul lasă activă traducerea în setul de coduri 1. Polling-ul la fiecare
//! tick (10 ms) este suficient pentru tastare; trecerea pe întreruperi (IRQ 1
//! prin I/O APIC) vine odată cu driverele din spațiul utilizator.
//! Aranjament: US. Diacriticele se afișează, dar nu se pot tasta încă.

#[cfg(not(feature = "qemu-exit"))]
use crate::arch::inb;
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(feature = "qemu-exit"))] // doar în imaginea interactivă
const DATA: u16 = 0x60;
#[cfg(not(feature = "qemu-exit"))] // doar în imaginea interactivă
const STATUS: u16 = 0x64;

static SHIFT: AtomicBool = AtomicBool::new(false);
static CAPS: AtomicBool = AtomicBool::new(false);
static EXTENDED: AtomicBool = AtomicBool::new(false);

/// O tastă apăsată, după traducere.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Key {
    Char(char),
    Enter,
    Backspace,
    Up,
    Down,
}

const NORMAL: &[u8; 58] =
    b"\x00\x1b1234567890-=\x08\tqwertyuiop[]\n\x00asdfghjkl;'`\x00\\zxcvbnm,./\x00*\x00 ";
const SHIFTED: &[u8; 58] =
    b"\x00\x1b!@#$%^&*()_+\x08\tQWERTYUIOP{}\n\x00ASDFGHJKL:\"~\x00|ZXCVBNM<>?\x00*\x00 ";

/// Traduce un cod de scanare (setul 1) într-o tastă; ține starea Shift/Caps.
pub fn translate(code: u8) -> Option<Key> {
    if EXTENDED.swap(false, Ordering::Relaxed) {
        return match code {
            0x48 => Some(Key::Up),
            0x50 => Some(Key::Down),
            0x1C => Some(Key::Enter), // Enter de pe tastatura numerică
            _ => None,
        };
    }
    match code {
        0xE0 => {
            EXTENDED.store(true, Ordering::Relaxed);
            None
        }
        0x2A | 0x36 => {
            SHIFT.store(true, Ordering::Relaxed);
            None
        }
        0xAA | 0xB6 => {
            SHIFT.store(false, Ordering::Relaxed);
            None
        }
        0x3A => {
            CAPS.fetch_xor(true, Ordering::Relaxed);
            None
        }
        0x1C => Some(Key::Enter),
        0x0E => Some(Key::Backspace),
        c if (c as usize) < NORMAL.len() => {
            let shift = SHIFT.load(Ordering::Relaxed);
            let mut ch = if shift {
                SHIFTED[c as usize]
            } else {
                NORMAL[c as usize]
            } as char;
            if CAPS.load(Ordering::Relaxed) && ch.is_ascii_alphabetic() {
                ch = if shift {
                    ch.to_ascii_lowercase()
                } else {
                    ch.to_ascii_uppercase()
                };
            }
            (ch >= ' ' && ch != '\x7f').then_some(Key::Char(ch))
        }
        _ => None, // eliberări de taste și coduri neinteresante
    }
}

#[cfg(not(feature = "qemu-exit"))] // doar în imaginea interactivă
/// Următoarea tastă, dacă există una în controller.
pub fn poll() -> Option<Key> {
    loop {
        // SAFETY: porturile 0x60/0x64 aparțin controllerului i8042; citirea
        // statusului nu are efecte, iar citirea datelor golește bufferul.
        let status = unsafe { inb(STATUS) };
        if status & 0x01 == 0 {
            return None;
        }
        // SAFETY: ca mai sus.
        let code = unsafe { inb(DATA) };
        if status & 0x20 != 0 {
            continue; // date de la mouse: ignorate
        }
        if let Some(k) = translate(code) {
            return Some(k);
        }
    }
}
