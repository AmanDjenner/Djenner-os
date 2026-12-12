//! Alocator de cadre fizice cu bitmap: bit 1 = ocupat, bit 0 = liber.

/// Erori ale alocatorului de cadre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Indexul depășește numărul de cadre gestionate.
    OutOfRange,
    /// Cadrul era deja liber (eliberare dublă).
    DoubleFree,
}

/// Alocator de cadre peste un bitmap furnizat de apelant.
pub struct FrameBitmap<'a> {
    bits: &'a mut [u64],
    frames: usize,
    free: usize,
    hint: usize,
}

impl<'a> FrameBitmap<'a> {
    /// Câte cuvinte `u64` sunt necesare pentru `frames` cadre.
    pub const fn words_for(frames: usize) -> usize {
        frames.div_ceil(64)
    }

    /// Creează alocatorul cu toate cadrele marcate ocupate.
    /// `bits` trebuie să aibă cel puțin `words_for(frames)` cuvinte.
    pub fn new(bits: &'a mut [u64], frames: usize) -> Self {
        assert!(bits.len() >= Self::words_for(frames), "bitmap prea mic");
        bits.fill(u64::MAX);
        FrameBitmap {
            bits,
            frames,
            free: 0,
            hint: 0,
        }
    }

    /// Numărul total de cadre gestionate.
    pub fn frames(&self) -> usize {
        self.frames
    }

    /// Numărul de cadre libere.
    pub fn free_frames(&self) -> usize {
        self.free
    }

    fn is_used(&self, i: usize) -> bool {
        self.bits[i / 64] & (1 << (i % 64)) != 0
    }

    /// Marchează liber intervalul `[start, end)` (cadrele deja libere sunt ignorate).
    pub fn mark_free(&mut self, start: usize, end: usize) {
        for i in start..end.min(self.frames) {
            if self.is_used(i) {
                self.bits[i / 64] &= !(1 << (i % 64));
                self.free += 1;
            }
        }
        self.hint = self.hint.min(start);
    }

    /// Marchează ocupat intervalul `[start, end)`.
    pub fn mark_used(&mut self, start: usize, end: usize) {
        for i in start..end.min(self.frames) {
            if !self.is_used(i) {
                self.bits[i / 64] |= 1 << (i % 64);
                self.free -= 1;
            }
        }
    }

    /// Alocă un cadru și întoarce indexul lui.
    pub fn alloc(&mut self) -> Option<usize> {
        if self.free == 0 {
            return None;
        }
        let words = Self::words_for(self.frames);
        for k in 0..words {
            let w = (self.hint / 64 + k) % words;
            let word = self.bits[w];
            if word != u64::MAX {
                let bit = (!word).trailing_zeros() as usize;
                let i = w * 64 + bit;
                if i >= self.frames {
                    continue;
                }
                self.bits[w] |= 1 << bit;
                self.free -= 1;
                self.hint = i;
                return Some(i);
            }
        }
        None
    }

    /// Eliberează un cadru.
    pub fn free(&mut self, i: usize) -> Result<(), FrameError> {
        if i >= self.frames {
            return Err(FrameError::OutOfRange);
        }
        if !self.is_used(i) {
            return Err(FrameError::DoubleFree);
        }
        self.bits[i / 64] &= !(1 << (i % 64));
        self.free += 1;
        if i < self.hint {
            self.hint = i;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::vec;

    #[test]
    fn porneste_cu_totul_ocupat() {
        let mut bits = vec![0u64; 4];
        let mut b = FrameBitmap::new(&mut bits, 200);
        assert_eq!(b.free_frames(), 0);
        assert_eq!(b.alloc(), None);
    }

    #[test]
    fn aloca_doar_din_regiunile_libere_si_fara_duplicate() {
        let mut bits = vec![0u64; FrameBitmap::words_for(1000)];
        let mut b = FrameBitmap::new(&mut bits, 1000);
        b.mark_free(100, 300);
        b.mark_free(500, 600);
        b.mark_used(150, 160);
        assert_eq!(b.free_frames(), 290);
        let mut seen = BTreeSet::new();
        while let Some(i) = b.alloc() {
            assert!((100..300).contains(&i) || (500..600).contains(&i));
            assert!(!(150..160).contains(&i));
            assert!(seen.insert(i), "cadrul {i} alocat de două ori");
        }
        assert_eq!(seen.len(), 290);
        assert_eq!(b.free_frames(), 0);
    }

    #[test]
    fn eliberare_si_realocare() {
        let mut bits = vec![0u64; 2];
        let mut b = FrameBitmap::new(&mut bits, 128);
        b.mark_free(0, 128);
        let all: std::vec::Vec<_> = core::iter::from_fn(|| b.alloc()).collect();
        assert_eq!(all.len(), 128);
        for &i in &all {
            b.free(i).unwrap();
        }
        assert_eq!(b.free_frames(), 128);
        assert_eq!(b.free(5), Err(FrameError::DoubleFree));
        assert_eq!(b.free(128), Err(FrameError::OutOfRange));
    }

    #[test]
    fn numar_de_cadre_care_nu_e_multiplu_de_64() {
        let mut bits = vec![0u64; 2];
        let mut b = FrameBitmap::new(&mut bits, 70);
        b.mark_free(0, 1000); // limitat la 70
        assert_eq!(b.free_frames(), 70);
        let n = core::iter::from_fn(|| b.alloc()).count();
        assert_eq!(n, 70);
    }

    #[test]
    fn zece_mii_de_cicluri_fara_scurgeri() {
        let mut bits = vec![0u64; FrameBitmap::words_for(4096)];
        let mut b = FrameBitmap::new(&mut bits, 4096);
        b.mark_free(1, 4096);
        let start = b.free_frames();
        let mut held = std::vec::Vec::new();
        for round in 0..10_000usize {
            if round % 3 == 2 {
                if let Some(i) = held.pop() {
                    b.free(i).unwrap();
                }
            } else {
                held.push(b.alloc().unwrap());
            }
        }
        for i in held {
            b.free(i).unwrap();
        }
        assert_eq!(b.free_frames(), start);
    }
}
