//! Dispozitive PCI date driverelor din spațiul utilizator (ADR-0010).
//!
//! Kernelul enumeră PCI și creează o capabilitate [`crate::cap::ObjectKind::Device`]
//! doar pentru serviciul care deservește dispozitivul. Syscall-urile `Device*` și
//! `DmaAlloc` cer această capabilitate.

use crate::error::ErrorCode;

/// Câte BAR-uri are un dispozitiv PCI de tip 0.
pub const BAR_COUNT: usize = 6;

/// Producătorul virtio.
pub const VIRTIO_VENDOR: u16 = 0x1AF4;
/// Placa de rețea virtio „modernă” (virtio 1.x).
pub const VIRTIO_NET_MODERN: u16 = 0x1041;
/// Placa de rețea virtio „de tranziție” (expune și interfața modernă).
pub const VIRTIO_NET_TRANSITIONAL: u16 = 0x1000;

/// Discul virtio „modern” (virtio 1.x).
pub const VIRTIO_BLK_MODERN: u16 = 0x1042;
/// Discul virtio „de tranziție” (expune și interfața modernă).
pub const VIRTIO_BLK_TRANSITIONAL: u16 = 0x1001;

/// Un BAR (Base Address Register).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Bar {
    /// Adresa fizică (memorie) sau portul (I/O); 0 = BAR absent.
    pub base: u64,
    /// Dimensiunea în octeți.
    pub size: u64,
    /// Indicatori: [`Bar::IO`], [`Bar::PREFETCH`].
    pub flags: u32,
}

impl Bar {
    /// BAR în spațiul de porturi I/O (nu poate fi mapat cu `DeviceMap`).
    pub const IO: u32 = 1;
    /// Memorie „prefetchable”.
    pub const PREFETCH: u32 = 2;
}

/// Descrierea unui dispozitiv (rezultatul `DeviceInfo`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceInfo {
    /// Identificatorul producătorului.
    pub vendor: u16,
    /// Identificatorul dispozitivului.
    pub device: u16,
    /// Clasa (bitii 16..24), subclasa (8..16), interfața (0..8).
    pub class: u32,
    /// Adresa PCI: magistrală (16..24), dispozitiv (8..16), funcție (0..8).
    pub address: u32,
    /// Vectorul de întrerupere programat de kernel (MSI-X), 0 = fără întreruperi.
    pub irq_vector: u32,
    /// BAR-urile, după indice.
    pub bars: [Bar; BAR_COUNT],
}

impl DeviceInfo {
    /// Dimensiunea codificată: 16 octeți de antet + 20 pentru fiecare BAR.
    pub const ENCODED_SIZE: usize = 16 + 20 * BAR_COUNT;

    /// Codificare little-endian cu format fix.
    pub fn encode(&self) -> [u8; Self::ENCODED_SIZE] {
        let mut b = [0u8; Self::ENCODED_SIZE];
        b[0..2].copy_from_slice(&self.vendor.to_le_bytes());
        b[2..4].copy_from_slice(&self.device.to_le_bytes());
        b[4..8].copy_from_slice(&self.class.to_le_bytes());
        b[8..12].copy_from_slice(&self.address.to_le_bytes());
        b[12..16].copy_from_slice(&self.irq_vector.to_le_bytes());
        for (i, bar) in self.bars.iter().enumerate() {
            let o = 16 + 20 * i;
            b[o..o + 8].copy_from_slice(&bar.base.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&bar.size.to_le_bytes());
            b[o + 16..o + 20].copy_from_slice(&bar.flags.to_le_bytes());
        }
        b
    }

    /// Decodificare; `InvalidArgument` dacă bufferul e prea scurt.
    pub fn decode(b: &[u8]) -> Result<Self, ErrorCode> {
        if b.len() < Self::ENCODED_SIZE {
            return Err(ErrorCode::InvalidArgument);
        }
        let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let u64_at = |o: usize| u64::from(u32_at(o)) | (u64::from(u32_at(o + 4)) << 32);
        let mut bars = [Bar::default(); BAR_COUNT];
        for (i, bar) in bars.iter_mut().enumerate() {
            let o = 16 + 20 * i;
            *bar = Bar {
                base: u64_at(o),
                size: u64_at(o + 8),
                flags: u32_at(o + 16),
            };
        }
        Ok(Self {
            vendor: u16_at(0),
            device: u16_at(2),
            class: u32_at(4),
            address: u32_at(8),
            irq_vector: u32_at(12),
            bars,
        })
    }

    /// `true` pentru o placă de rețea virtio.
    pub fn is_virtio_net(&self) -> bool {
        self.vendor == VIRTIO_VENDOR
            && (self.device == VIRTIO_NET_MODERN || self.device == VIRTIO_NET_TRANSITIONAL)
            && self.class >> 16 == 0x02
    }

    /// `true` pentru un disc virtio (clasa 0x01, stocare în masă).
    pub fn is_virtio_blk(&self) -> bool {
        self.vendor == VIRTIO_VENDOR
            && (self.device == VIRTIO_BLK_MODERN || self.device == VIRTIO_BLK_TRANSITIONAL)
            && self.class >> 16 == 0x01
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_info_round_trip_si_buffer_scurt() {
        let mut d = DeviceInfo {
            vendor: VIRTIO_VENDOR,
            device: VIRTIO_NET_MODERN,
            class: 0x02_00_00,
            address: 0x00_03_00,
            irq_vector: 0x50,
            ..Default::default()
        };
        d.bars[4] = Bar {
            base: 0x80_0000_0000,
            size: 0x4000,
            flags: Bar::PREFETCH,
        };
        let e = d.encode();
        assert_eq!(DeviceInfo::decode(&e), Ok(d));
        assert!(d.is_virtio_net());
        assert_eq!(
            DeviceInfo::decode(&e[..DeviceInfo::ENCODED_SIZE - 1]),
            Err(ErrorCode::InvalidArgument)
        );
    }
}
