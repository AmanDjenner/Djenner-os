//! Consola text a kernelului, desenată pe framebuffer-ul primit de la bootloader
//! cu fontul DJENNER (assets/font-djenner.txt, include diacriticele românești).

use crate::sync::SpinLock;
use core::fmt;
use djenner_abi::boot::{BootInfo, PixelFormat};

mod font {
    include!(concat!(env!("OUT_DIR"), "/font.rs"));
}

const SCALE: usize = 2;
const CELL_W: usize = 6 * SCALE;
const CELL_H: usize = 10 * SCALE;
const HEADER_H: usize = 44;

#[derive(Clone, Copy)]
pub struct Rgb(pub u8, pub u8, pub u8);

pub const WHITE: Rgb = Rgb(0xE6, 0xED, 0xF3);
pub const GRAY: Rgb = Rgb(0x8B, 0x98, 0xA5);
pub const CYAN: Rgb = Rgb(0x39, 0xC5, 0xCF);
pub const GREEN: Rgb = Rgb(0x3F, 0xB9, 0x50);
pub const YELLOW: Rgb = Rgb(0xD2, 0x99, 0x22);
pub const RED: Rgb = Rgb(0xF8, 0x51, 0x49);
const BG: Rgb = Rgb(0x0B, 0x0F, 0x14);
const HEADER_BG: Rgb = Rgb(0x0E, 0x2A, 0x30);

pub struct Console {
    base: *mut u32,
    width: usize,
    height: usize,
    stride: usize,
    bgr: bool,
    cols: usize,
    rows: usize,
    col: usize,
    row: usize,
    fg: Rgb,
}

// SAFETY: framebuffer-ul este accesat doar prin lacătul CONSOLE.
unsafe impl Send for Console {}

pub static CONSOLE: SpinLock<Option<Console>> = SpinLock::new(None);

/// Inițializează consola dacă bootloaderul a predat un framebuffer.
pub fn init(info: &BootInfo) {
    let fb = info.framebuffer;
    let bgr = match fb.format {
        f if f == PixelFormat::Bgr as u32 => true,
        f if f == PixelFormat::Rgb as u32 => false,
        _ => return,
    };
    if fb.addr == 0 || fb.width < 320 || fb.height < 200 {
        return;
    }
    let mut c = Console {
        base: (info.physical_memory_offset + fb.addr) as *mut u32,
        width: fb.width as usize,
        height: fb.height as usize,
        stride: fb.stride as usize,
        bgr,
        cols: fb.width as usize / CELL_W,
        rows: (fb.height as usize - HEADER_H - 8) / CELL_H,
        col: 0,
        row: 0,
        fg: WHITE,
    };
    c.fill(0, 0, c.width, c.height, BG);
    c.fill(0, 0, c.width, HEADER_H, HEADER_BG);
    c.fill(0, HEADER_H - 2, c.width, 2, CYAN);
    c.text_at(16, 12, CYAN, "DJENNER OS");
    c.text_at(
        16 + 11 * CELL_W,
        12,
        WHITE,
        concat!(
            "| kernel v",
            env!("CARGO_PKG_VERSION"),
            " | microkernel AI-native"
        ),
    );
    *CONSOLE.lock() = Some(c);
}

impl Console {
    pub fn set_fg(&mut self, color: Rgb) {
        self.fg = color;
    }

    /// Șterge zona de text (antetul rămâne).
    pub fn clear(&mut self) {
        let (w, h) = (self.width, self.height);
        self.fill(0, HEADER_H, w, h - HEADER_H, BG);
        self.col = 0;
        self.row = 0;
    }

    fn pixel(&self, Rgb(r, g, b): Rgb) -> u32 {
        if self.bgr {
            (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b)
        } else {
            (u32::from(b) << 16) | (u32::from(g) << 8) | u32::from(r)
        }
    }

    fn fill(&mut self, x: usize, y: usize, w: usize, h: usize, color: Rgb) {
        let px = self.pixel(color);
        for yy in y..(y + h).min(self.height) {
            for xx in x..(x + w).min(self.width) {
                // SAFETY: (xx, yy) este în interiorul framebuffer-ului (limitat mai sus).
                unsafe { self.base.add(yy * self.stride + xx).write_volatile(px) };
            }
        }
    }

    fn glyph(ch: char) -> &'static [u8; 10] {
        let ch = match ch {
            'ş' => 'ș',
            'ţ' => 'ț',
            'Ş' => 'Ș',
            'Ţ' => 'Ț',
            '—' | '–' => '-',
            '·' => '|',
            '→' => '>',
            c => c,
        };
        let find = |c: char| font::GLYPHS.binary_search_by_key(&c, |(k, _)| *k).ok();
        let idx = find(ch).or_else(|| find('?')).unwrap_or(0);
        &font::GLYPHS[idx].1
    }

    fn draw_char(&mut self, x: usize, y: usize, ch: char, color: Rgb) {
        let fg = self.pixel(color);
        let bg = self.pixel(BG);
        let rows = Self::glyph(ch);
        for (r, bits) in rows.iter().enumerate() {
            for c in 0..6 {
                let on = c < 5 && bits & (1 << (4 - c)) != 0;
                let px = if on { fg } else { bg };
                for dy in 0..SCALE {
                    for dx in 0..SCALE {
                        let (xx, yy) = (x + c * SCALE + dx, y + r * SCALE + dy);
                        if xx < self.width && yy < self.height {
                            // SAFETY: coordonate verificate.
                            unsafe { self.base.add(yy * self.stride + xx).write_volatile(px) };
                        }
                    }
                }
            }
        }
    }

    fn text_at(&mut self, x: usize, y: usize, color: Rgb, s: &str) {
        for (i, ch) in s.chars().enumerate() {
            self.draw_char(x + i * CELL_W, y, ch, color);
        }
    }

    fn newline(&mut self) {
        self.col = 0;
        self.row += 1;
        if self.row >= self.rows {
            self.scroll();
            self.row = self.rows - 1;
        }
    }

    fn scroll(&mut self) {
        let top = HEADER_H + 4;
        let line = CELL_H * self.stride;
        let count = (self.rows - 1) * line;
        // SAFETY: sursa și destinația sunt în framebuffer; `copy` acceptă suprapunerea.
        unsafe {
            core::ptr::copy(
                self.base.add((top + CELL_H) * self.stride),
                self.base.add(top * self.stride),
                count,
            )
        };
        let y = top + (self.rows - 1) * CELL_H;
        let w = self.width;
        self.fill(0, y, w, CELL_H, BG);
    }

    fn put(&mut self, ch: char) {
        match ch {
            '\n' => self.newline(),
            '\r' => self.col = 0,
            // Înapoi o poziție, fără ștergere (consola interactivă desenează peste).
            '\x08' => {
                if self.col > 0 {
                    self.col -= 1;
                } else if self.row > 0 {
                    self.row -= 1;
                    self.col = self.cols - 1;
                }
            }
            _ => {
                if self.col >= self.cols {
                    self.newline();
                }
                let (x, y) = (self.col * CELL_W, HEADER_H + 4 + self.row * CELL_H);
                self.draw_char(x, y, ch, self.fg);
                self.col += 1;
            }
        }
    }
}

impl fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for ch in s.chars() {
            self.put(ch);
        }
        Ok(())
    }
}
