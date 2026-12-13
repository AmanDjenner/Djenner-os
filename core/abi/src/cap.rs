//! Capabilități: singurul mecanism prin care un task obține acces la resurse.
//!
//! Un task nu are acces „ambiental” la nimic. Fiecare resursă (canal, memorie,
//! IRQ, port I/O, serviciu, jurnal de audit) se accesează printr-un [`Handle`]
//! care indică o capabilitate cu un set de [`Rights`].
//!
//! Invariant de securitate: **drepturile pot doar să scadă**. O capabilitate
//! derivată ([`Rights::restrict`]) nu poate avea mai multe drepturi decât
//! sursa. Așa limităm agenții AI: primesc capabilități restrânse, nu root.

use core::ops::BitOr;

/// Set de drepturi asupra unui obiect.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rights(u32);

impl Rights {
    /// Niciun drept.
    pub const NONE: Rights = Rights(0);
    /// Citire (memorie, stare).
    pub const READ: Rights = Rights(1 << 0);
    /// Scriere (memorie, configurare).
    pub const WRITE: Rights = Rights(1 << 1);
    /// Trimitere de mesaje pe un canal.
    pub const SEND: Rights = Rights(1 << 2);
    /// Primire de mesaje de pe un canal.
    pub const RECV: Rights = Rights(1 << 3);
    /// Mapare în spațiul de adrese.
    pub const MAP: Rights = Rights(1 << 4);
    /// Transfer al capabilității către alt task.
    pub const GRANT: Rights = Rights(1 << 5);
    /// Administrare (oprire serviciu, schimbare politici).
    pub const MANAGE: Rights = Rights(1 << 6);
    /// Doar adăugare (jurnalul de securitate, ADR-0012): nu implică `WRITE`; nu există drept
    /// de ștergere.
    pub const APPEND: Rights = Rights(1 << 7);

    const KNOWN_BITS: u32 = (1 << 8) - 1;

    /// Construiește din biți; `None` dacă sunt setați biți nedefiniți.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::KNOWN_BITS != 0 {
            None
        } else {
            Some(Rights(bits))
        }
    }

    /// Reprezentarea pe biți.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Reuniunea a două seturi.
    pub const fn union(self, other: Rights) -> Rights {
        Rights(self.0 | other.0)
    }

    /// `true` dacă `self` include toate drepturile din `other`.
    pub const fn contains(self, other: Rights) -> bool {
        self.0 & other.0 == other.0
    }

    /// Derivare: păstrează doar drepturile din `mask`. Rezultatul este
    /// întotdeauna un subset al lui `self`.
    pub const fn restrict(self, mask: Rights) -> Rights {
        Rights(self.0 & mask.0)
    }

    /// O capabilitate poate fi transferată doar dacă are `GRANT`.
    pub const fn can_transfer(self) -> bool {
        self.contains(Self::GRANT)
    }
}

impl BitOr for Rights {
    type Output = Rights;
    fn bitor(self, rhs: Rights) -> Rights {
        self.union(rhs)
    }
}

/// Referință locală (per task) la o capabilitate. Valoarea 0 este invalidă.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Handle(u32);

impl Handle {
    /// Construiește un handle; `None` pentru 0.
    pub const fn new(raw: u32) -> Option<Self> {
        if raw == 0 { None } else { Some(Handle(raw)) }
    }

    /// Valoarea numerică.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Tipul obiectului indicat de o capabilitate.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    /// Capăt de canal IPC.
    Channel = 1,
    /// Regiune de memorie.
    Memory = 2,
    /// Linie de întrerupere (pentru drivere).
    Irq = 3,
    /// Interval de porturi I/O (pentru drivere).
    IoPort = 4,
    /// Task / proces.
    Task = 5,
    /// Serviciu înregistrat.
    Service = 6,
    /// Jurnalul de audit (doar adăugare).
    AuditLog = 7,
    /// Dispozitiv PCI dat unui driver din spațiul utilizator (ADR-0010).
    Device = 8,
    /// Primitivele de izolare (ADR-0012): doar serviciul `aparare`; niciodată într-un mandat.
    Containment = 9,
}

impl ObjectKind {
    /// Conversie din valoarea numerică.
    pub const fn from_raw(value: u32) -> Option<Self> {
        Some(match value {
            1 => Self::Channel,
            2 => Self::Memory,
            3 => Self::Irq,
            4 => Self::IoPort,
            5 => Self::Task,
            6 => Self::Service,
            7 => Self::AuditLog,
            8 => Self::Device,
            9 => Self::Containment,
            _ => return None,
        })
    }
}

/// Obiecte cu identificator fix ale tipului [`ObjectKind::Service`].
pub mod service_object {
    /// Directorul de servicii: permite `ServiceConnect`.
    pub const DIRECTORY: u64 = 0;
    /// Statisticile sistemului: permite `SystemInfo`.
    pub const SYSTEM_INFO: u64 = 1;
}

/// Obiecte cu identificator fix ale tipului [`ObjectKind::Task`].
pub mod task_object {
    /// „Fabrica” de procese: permite `ProcessCreate` (cu dreptul `MANAGE`).
    pub const FACTORY: u64 = 0;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restrict_nu_adauga_niciodata_drepturi() {
        // Verificare exhaustivă pe tot spațiul de drepturi definite (2^8 × 2^8).
        for a in 0..=Rights::KNOWN_BITS {
            for m in 0..=Rights::KNOWN_BITS {
                let src = Rights::from_bits(a).unwrap();
                let derived = src.restrict(Rights::from_bits(m).unwrap());
                assert!(src.contains(derived));
            }
        }
    }

    #[test]
    fn bitii_nedefiniti_sunt_respinsi() {
        assert_eq!(Rights::from_bits(1 << 8), None);
        assert!(Rights::from_bits(1 << 7).is_some_and(|r| r == Rights::APPEND));
        assert!(!Rights::APPEND.contains(Rights::WRITE));
        assert_eq!(Rights::from_bits(u32::MAX), None);
        assert!(Rights::from_bits(Rights::KNOWN_BITS).is_some());
    }

    #[test]
    fn transferul_cere_grant() {
        assert!(!(Rights::SEND | Rights::RECV).can_transfer());
        assert!((Rights::SEND | Rights::GRANT).can_transfer());
    }

    #[test]
    fn handle_zero_este_invalid() {
        assert_eq!(Handle::new(0), None);
        assert_eq!(Handle::new(7).map(Handle::raw), Some(7));
    }

    #[test]
    fn object_kind_round_trip() {
        for v in 1..=9 {
            assert_eq!(ObjectKind::from_raw(v).map(|k| k as u32), Some(v));
        }
        assert_eq!(ObjectKind::from_raw(0), None);
        assert_eq!(ObjectKind::from_raw(10), None);
    }
}
