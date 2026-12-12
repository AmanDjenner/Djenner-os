//! Predarea controlului de la bootloaderul UEFI către kernel.
//!
//! Bootloaderul (`boot/`) construiește o structură [`BootInfo`] și sare în
//! kernel cu adresa ei în `rdi` (System V). Toate tipurile sunt `#[repr(C)]`
//! cu mărime verificată la compilare.
//!
//! Câmpurile de tip enum sunt transmise ca `u32` brut: o valoare invalidă
//! într-un enum Rust ar fi comportament nedefinit, așa că kernelul le
//! convertește explicit și respinge valorile necunoscute.

use crate::error::{AbiResult, ErrorCode};

/// `"DJENNER\0"` în little-endian.
pub const BOOT_INFO_MAGIC: u64 = u64::from_le_bytes(*b"DJENNER\0");
/// Versiunea structurii [`BootInfo`].
pub const BOOT_INFO_VERSION: u32 = 1;
/// Mărimea paginii de bază.
pub const PAGE_SIZE: u64 = 4096;

/// Tipul unei regiuni din harta memoriei.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryKind {
    /// Liberă, la dispoziția kernelului.
    Usable = 1,
    /// Rezervată de firmware sau hardware.
    Reserved = 2,
    /// Tabele ACPI; recuperabilă după citirea lor.
    AcpiReclaimable = 3,
    /// ACPI NVS; nu se atinge niciodată.
    AcpiNvs = 4,
    /// Folosită de bootloader; recuperabilă după inițializarea kernelului.
    BootloaderReclaimable = 5,
    /// Imaginea kernelului.
    KernelImage = 6,
    /// Framebuffer-ul grafic.
    Framebuffer = 7,
    /// Memorie defectă raportată de firmware.
    Defective = 8,
}

impl MemoryKind {
    /// Conversie din valoarea brută.
    pub const fn from_raw(value: u32) -> Option<Self> {
        Some(match value {
            1 => Self::Usable,
            2 => Self::Reserved,
            3 => Self::AcpiReclaimable,
            4 => Self::AcpiNvs,
            5 => Self::BootloaderReclaimable,
            6 => Self::KernelImage,
            7 => Self::Framebuffer,
            8 => Self::Defective,
            _ => return None,
        })
    }
}

/// O regiune contiguă de memorie fizică.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion {
    /// Adresa fizică de început.
    pub base: u64,
    /// Lungimea în octeți.
    pub length: u64,
    /// Valoarea brută a unui [`MemoryKind`].
    pub kind: u32,
    /// Rezervat, trebuie să fie 0.
    pub reserved: u32,
}

impl MemoryRegion {
    /// Tipul regiunii, dacă e cunoscut.
    pub const fn kind(&self) -> Option<MemoryKind> {
        MemoryKind::from_raw(self.kind)
    }

    /// Sfârșitul exclusiv; `None` la depășire.
    pub const fn end(&self) -> Option<u64> {
        self.base.checked_add(self.length)
    }

    /// Intervalul `[start, end)` aliniat la pagină aflat complet în regiune,
    /// sau `None` dacă nu conține nicio pagină întreagă.
    pub const fn whole_pages(&self) -> Option<(u64, u64)> {
        let Some(end) = self.end() else { return None };
        let Some(start) = self.base.checked_add(PAGE_SIZE - 1) else {
            return None;
        };
        let start = start & !(PAGE_SIZE - 1);
        let end = end & !(PAGE_SIZE - 1);
        if start < end {
            Some((start, end))
        } else {
            None
        }
    }
}

/// Verifică harta memoriei: tipuri cunoscute, fără depășiri, sortată după
/// adresă și fără suprapuneri. Bootloaderul are obligația să o sorteze.
pub fn validate_memory_map(regions: &[MemoryRegion]) -> AbiResult<()> {
    let mut prev_end = 0u64;
    for (i, r) in regions.iter().enumerate() {
        if r.kind().is_none() || r.reserved != 0 || r.length == 0 {
            return Err(ErrorCode::InvalidArgument);
        }
        let end = r.end().ok_or(ErrorCode::InvalidArgument)?;
        if i > 0 && r.base < prev_end {
            return Err(ErrorCode::InvalidArgument);
        }
        prev_end = end;
    }
    Ok(())
}

/// Formatul pixelilor framebuffer-ului.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    /// Nu există framebuffer.
    None = 0,
    /// 32 biți, ordinea R, G, B, rezervat.
    Rgb = 1,
    /// 32 biți, ordinea B, G, R, rezervat.
    Bgr = 2,
}

/// Descrierea framebuffer-ului oferit de UEFI GOP.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramebufferInfo {
    /// Adresa fizică; 0 dacă nu există.
    pub addr: u64,
    /// Lățimea în pixeli.
    pub width: u32,
    /// Înălțimea în pixeli.
    pub height: u32,
    /// Pixeli pe linie (poate fi > `width`).
    pub stride: u32,
    /// Valoarea brută a unui [`PixelFormat`].
    pub format: u32,
}

/// Informațiile predate kernelului de bootloader.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootInfo {
    /// Trebuie să fie [`BOOT_INFO_MAGIC`].
    pub magic: u64,
    /// Trebuie să fie [`BOOT_INFO_VERSION`].
    pub version: u32,
    /// Rezervat, trebuie să fie 0.
    pub reserved: u32,
    /// Adresa virtuală a vectorului de [`MemoryRegion`].
    pub memory_map_addr: u64,
    /// Numărul de regiuni.
    pub memory_map_len: u64,
    /// Framebuffer (opțional).
    pub framebuffer: FramebufferInfo,
    /// Adresa fizică a RSDP (ACPI); 0 dacă lipsește.
    pub rsdp_addr: u64,
    /// Adresa fizică la care a fost încărcat kernelul.
    pub kernel_phys_base: u64,
    /// Mărimea imaginii kernelului în octeți.
    pub kernel_size: u64,
    /// Offsetul la care este mapată toată memoria fizică în higher half.
    pub physical_memory_offset: u64,
}

const _: () = assert!(core::mem::size_of::<MemoryRegion>() == 24);
const _: () = assert!(core::mem::size_of::<FramebufferInfo>() == 24);
const _: () = assert!(core::mem::size_of::<BootInfo>() == 88);

impl BootInfo {
    /// Verificările pe care kernelul le face înainte de a folosi structura.
    pub const fn validate(&self) -> AbiResult<()> {
        if self.magic != BOOT_INFO_MAGIC {
            return Err(ErrorCode::InvalidArgument);
        }
        if self.version != BOOT_INFO_VERSION {
            return Err(ErrorCode::VersionMismatch);
        }
        if self.reserved != 0 || self.memory_map_len == 0 {
            return Err(ErrorCode::InvalidArgument);
        }
        if self.memory_map_addr == 0 || !self.memory_map_addr.is_multiple_of(8) {
            return Err(ErrorCode::InvalidArgument);
        }
        if !self.kernel_phys_base.is_multiple_of(PAGE_SIZE) || self.kernel_size == 0 {
            return Err(ErrorCode::InvalidArgument);
        }
        if !self.physical_memory_offset.is_multiple_of(PAGE_SIZE) {
            return Err(ErrorCode::InvalidArgument);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(base: u64, length: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion {
            base,
            length,
            kind: kind as u32,
            reserved: 0,
        }
    }

    fn info() -> BootInfo {
        BootInfo {
            magic: BOOT_INFO_MAGIC,
            version: BOOT_INFO_VERSION,
            reserved: 0,
            memory_map_addr: 0xFFFF_8000_0010_0000,
            memory_map_len: 3,
            framebuffer: FramebufferInfo {
                addr: 0,
                width: 0,
                height: 0,
                stride: 0,
                format: PixelFormat::None as u32,
            },
            rsdp_addr: 0,
            kernel_phys_base: 0x20_0000,
            kernel_size: 0x4_0000,
            physical_memory_offset: 0xFFFF_8000_0000_0000,
        }
    }

    #[test]
    fn magic_este_djenner() {
        assert_eq!(&BOOT_INFO_MAGIC.to_le_bytes(), b"DJENNER\0");
    }

    #[test]
    fn boot_info_valid_si_invalid() {
        assert_eq!(info().validate(), Ok(()));

        let mut b = info();
        b.magic ^= 1;
        assert_eq!(b.validate(), Err(ErrorCode::InvalidArgument));

        let mut b = info();
        b.version = 2;
        assert_eq!(b.validate(), Err(ErrorCode::VersionMismatch));

        let mut b = info();
        b.kernel_phys_base += 1;
        assert_eq!(b.validate(), Err(ErrorCode::InvalidArgument));

        let mut b = info();
        b.memory_map_len = 0;
        assert_eq!(b.validate(), Err(ErrorCode::InvalidArgument));
    }

    #[test]
    fn pagini_intregi_aliniate() {
        let r = region(0x1001, 0x3000, MemoryKind::Usable);
        assert_eq!(r.whole_pages(), Some((0x2000, 0x4000)));
        assert_eq!(
            region(0x1001, 0xFFF, MemoryKind::Usable).whole_pages(),
            None
        );
        assert_eq!(
            region(u64::MAX - 10, 100, MemoryKind::Usable).whole_pages(),
            None
        );
    }

    #[test]
    fn harta_memoriei_valida() {
        let map = [
            region(0, 0x9_F000, MemoryKind::Usable),
            region(0x9_F000, 0x6_1000, MemoryKind::Reserved),
            region(0x10_0000, 0x7F0_0000, MemoryKind::Usable),
        ];
        assert_eq!(validate_memory_map(&map), Ok(()));
    }

    #[test]
    fn harta_memoriei_invalida() {
        let suprapusa = [
            region(0, 0x2000, MemoryKind::Usable),
            region(0x1000, 0x1000, MemoryKind::Reserved),
        ];
        assert!(validate_memory_map(&suprapusa).is_err());

        let nesortata = [
            region(0x10_0000, 0x1000, MemoryKind::Usable),
            region(0, 0x1000, MemoryKind::Usable),
        ];
        assert!(validate_memory_map(&nesortata).is_err());

        let mut tip_necunoscut = region(0, 0x1000, MemoryKind::Usable);
        tip_necunoscut.kind = 99;
        assert!(validate_memory_map(&[tip_necunoscut]).is_err());

        let depasire = [region(u64::MAX, 2, MemoryKind::Usable)];
        assert!(validate_memory_map(&depasire).is_err());
    }
}
