//! Cititor minimal de ELF64 (little-endian, x86-64, executabil static).
//!
//! Validează antetul și oferă segmentele `PT_LOAD`, cu verificarea tuturor
//! limitelor: fișierul vine de pe disc și nu este de încredere.
//! `no_std`, fără `unsafe`, fără alocare.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

/// Erori de validare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    /// Fișier prea scurt pentru structura citită.
    Truncated,
    /// Lipsește semnătura `\x7FELF`.
    BadMagic,
    /// Nu este ELF64 little-endian x86-64.
    Unsupported,
    /// Nu este un executabil (`ET_EXEC`).
    NotExecutable,
    /// Un segment depășește fișierul sau are dimensiuni invalide.
    BadSegment,
}

/// Permisiunile unui segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flags {
    /// Executabil.
    pub execute: bool,
    /// Scriere permisă.
    pub write: bool,
}

/// Un segment `PT_LOAD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    /// Adresa virtuală de încărcare.
    pub vaddr: u64,
    /// Mărimea în memorie (≥ `file_size`; restul se umple cu zero).
    pub mem_size: u64,
    /// Offsetul datelor în fișier.
    pub file_offset: u64,
    /// Octeți de copiat din fișier.
    pub file_size: u64,
    /// Permisiuni.
    pub flags: Flags,
}

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;

/// Un executabil ELF validat.
#[derive(Debug, Clone, Copy)]
pub struct Elf<'a> {
    data: &'a [u8],
    /// Punctul de intrare.
    pub entry: u64,
    phoff: usize,
    phnum: usize,
}

fn u16_at(d: &[u8], o: usize) -> Result<u16, ElfError> {
    d.get(o..o + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or(ElfError::Truncated)
}
fn u32_at(d: &[u8], o: usize) -> Result<u32, ElfError> {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(ElfError::Truncated)
}
fn u64_at(d: &[u8], o: usize) -> Result<u64, ElfError> {
    d.get(o..o + 8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
        .ok_or(ElfError::Truncated)
}

impl<'a> Elf<'a> {
    /// Validează antetul și toate antetele de program.
    pub fn parse(data: &'a [u8]) -> Result<Self, ElfError> {
        if data.len() < EHDR_SIZE {
            return Err(ElfError::Truncated);
        }
        if &data[0..4] != b"\x7FELF" {
            return Err(ElfError::BadMagic);
        }
        // EI_CLASS=2 (64 biți), EI_DATA=1 (LE), EI_VERSION=1, e_machine=0x3E (x86-64).
        if data[4] != 2 || data[5] != 1 || data[6] != 1 || u16_at(data, 18)? != 0x3E {
            return Err(ElfError::Unsupported);
        }
        if u16_at(data, 16)? != 2 {
            return Err(ElfError::NotExecutable);
        }
        let entry = u64_at(data, 24)?;
        let phoff = usize::try_from(u64_at(data, 32)?).map_err(|_| ElfError::Truncated)?;
        let phentsize = usize::from(u16_at(data, 54)?);
        let phnum = usize::from(u16_at(data, 56)?);
        if phentsize != PHDR_SIZE {
            return Err(ElfError::Unsupported);
        }
        let end = phnum
            .checked_mul(PHDR_SIZE)
            .and_then(|n| n.checked_add(phoff))
            .ok_or(ElfError::Truncated)?;
        if end > data.len() {
            return Err(ElfError::Truncated);
        }
        let elf = Elf {
            data,
            entry,
            phoff,
            phnum,
        };
        for seg in elf.load_segments() {
            seg?;
        }
        Ok(elf)
    }

    /// Segmentele `PT_LOAD`, validate.
    pub fn load_segments(&self) -> impl Iterator<Item = Result<Segment, ElfError>> + '_ {
        (0..self.phnum).filter_map(move |i| {
            let o = self.phoff + i * PHDR_SIZE;
            let ty = match u32_at(self.data, o) {
                Ok(t) => t,
                Err(e) => return Some(Err(e)),
            };
            if ty != PT_LOAD {
                return None;
            }
            Some(self.segment_at(o))
        })
    }

    fn segment_at(&self, o: usize) -> Result<Segment, ElfError> {
        let flags = u32_at(self.data, o + 4)?;
        let seg = Segment {
            file_offset: u64_at(self.data, o + 8)?,
            vaddr: u64_at(self.data, o + 16)?,
            file_size: u64_at(self.data, o + 32)?,
            mem_size: u64_at(self.data, o + 40)?,
            flags: Flags {
                execute: flags & PF_X != 0,
                write: flags & PF_W != 0,
            },
        };
        let file_end = seg
            .file_offset
            .checked_add(seg.file_size)
            .ok_or(ElfError::BadSegment)?;
        if file_end > self.data.len() as u64
            || seg.file_size > seg.mem_size
            || seg.vaddr.checked_add(seg.mem_size).is_none()
        {
            return Err(ElfError::BadSegment);
        }
        Ok(seg)
    }

    /// Octeții din fișier ai unui segment (validați la `parse`).
    pub fn segment_data(&self, seg: &Segment) -> &'a [u8] {
        let start = seg.file_offset as usize;
        &self.data[start..start + seg.file_size as usize]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Construiește un ELF sintetic cu segmentele date: (vaddr, file_size, mem_size, flags).
    fn build(segs: &[(u64, u64, u64, u32)]) -> Vec<u8> {
        let phoff = EHDR_SIZE as u64;
        let data_start = phoff + (segs.len() * PHDR_SIZE) as u64;
        let mut v = std::vec![0u8; EHDR_SIZE];
        v[0..4].copy_from_slice(b"\x7FELF");
        v[4] = 2;
        v[5] = 1;
        v[6] = 1;
        v[16..18].copy_from_slice(&2u16.to_le_bytes());
        v[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
        v[24..32].copy_from_slice(&0xFFFF_FFFF_8000_0000u64.to_le_bytes());
        v[32..40].copy_from_slice(&phoff.to_le_bytes());
        v[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        v[56..58].copy_from_slice(&(segs.len() as u16).to_le_bytes());
        let mut off = data_start;
        for &(vaddr, fsz, msz, flags) in segs {
            let mut ph = [0u8; PHDR_SIZE];
            ph[0..4].copy_from_slice(&PT_LOAD.to_le_bytes());
            ph[4..8].copy_from_slice(&flags.to_le_bytes());
            ph[8..16].copy_from_slice(&off.to_le_bytes());
            ph[16..24].copy_from_slice(&vaddr.to_le_bytes());
            ph[32..40].copy_from_slice(&fsz.to_le_bytes());
            ph[40..48].copy_from_slice(&msz.to_le_bytes());
            v.extend_from_slice(&ph);
            off += fsz;
        }
        for &(_, fsz, _, _) in segs {
            v.extend(std::iter::repeat_n(0xAB, fsz as usize));
        }
        v
    }

    #[test]
    fn executabil_valid_cu_doua_segmente() {
        let bytes = build(&[
            (0xFFFF_FFFF_8000_0000, 16, 16, PF_X),
            (0xFFFF_FFFF_8000_1000, 8, 64, PF_W),
        ]);
        let elf = Elf::parse(&bytes).unwrap();
        assert_eq!(elf.entry, 0xFFFF_FFFF_8000_0000);
        let segs: Vec<_> = elf.load_segments().map(Result::unwrap).collect();
        assert_eq!(segs.len(), 2);
        assert!(segs[0].flags.execute && !segs[0].flags.write);
        assert!(segs[1].flags.write && segs[1].mem_size == 64);
        assert_eq!(elf.segment_data(&segs[1]), &[0xAB; 8]);
    }

    #[test]
    fn respinge_semnatura_si_arhitectura_gresita() {
        let mut b = build(&[]);
        b[0] = 0;
        assert_eq!(Elf::parse(&b).unwrap_err(), ElfError::BadMagic);
        let mut b = build(&[]);
        b[18] = 0x28; // ARM
        assert_eq!(Elf::parse(&b).unwrap_err(), ElfError::Unsupported);
        let mut b = build(&[]);
        b[16] = 3; // ET_DYN
        assert_eq!(Elf::parse(&b).unwrap_err(), ElfError::NotExecutable);
    }

    #[test]
    fn respinge_segmente_in_afara_fisierului() {
        let mut b = build(&[(0x1000, 16, 16, PF_X)]);
        // file_size uriaș
        let o = EHDR_SIZE + 32;
        b[o..o + 8].copy_from_slice(&(1u64 << 40).to_le_bytes());
        assert_eq!(Elf::parse(&b).unwrap_err(), ElfError::BadSegment);
    }

    #[test]
    fn respinge_file_size_mai_mare_decat_mem_size() {
        let b = build(&[(0x1000, 16, 8, PF_X)]);
        assert_eq!(Elf::parse(&b).unwrap_err(), ElfError::BadSegment);
    }

    #[test]
    fn respinge_fisier_trunchiat() {
        let b = build(&[(0x1000, 16, 16, PF_X)]);
        assert_eq!(Elf::parse(&b[..40]).unwrap_err(), ElfError::Truncated);
        assert_eq!(
            Elf::parse(&b[..EHDR_SIZE + 10]).unwrap_err(),
            ElfError::Truncated
        );
    }
}
