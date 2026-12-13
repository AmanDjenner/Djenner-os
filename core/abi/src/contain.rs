//! Primitivele de izolare (ADR-0012 §5, docs/security/API.md §3) — **pregătire v0.5**.
//!
//! Doar acțiuni reversibile sunt implementate: observare, carantină (procesul e suspendat),
//! izolarea de rețea (v0.5, P3), eliberare. Acțiunile ireversibile (revocare, oprire) rămân la consolă (oprirea de urgență)
//! și nu au număr aici. Capabilitatea `Containment` o are doar serviciul `aparare`.

/// Acțiunea cerută prin `Contain` (0x88).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Doar marcaj și eveniment în jurnal.
    Observe = 1,
    /// Carantină: procesul e suspendat până la eliberare (`ContainRelease`) sau consolă.
    Quarantine = 2,
    /// Izolarea de rețea: kernelul blochează cererile procesului către serviciile de rețea
    /// (`retea`, `ai`), iar conexiunile lui deschise sunt închise. Reversibilă, cu termen.
    IsolateNetwork = 3,
}

impl Action {
    /// Conversie din valoarea numerică; acțiunile neimplementate întorc `None`.
    pub const fn from_raw(v: u64) -> Option<Self> {
        match v {
            1 => Some(Self::Observe),
            2 => Some(Self::Quarantine),
            3 => Some(Self::IsolateNetwork),
            _ => None,
        }
    }

    /// Numele în română.
    pub const fn name_ro(self) -> &'static str {
        match self {
            Self::Observe => "observare",
            Self::Quarantine => "carantină",
            Self::IsolateNetwork => "izolare de rețea",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doar_actiunile_reversibile_exista() {
        assert_eq!(Action::from_raw(1), Some(Action::Observe));
        assert_eq!(Action::from_raw(2), Some(Action::Quarantine));
        assert_eq!(Action::from_raw(3), Some(Action::IsolateNetwork));
        // Nicio acțiune ireversibilă (revocare, oprire) nu are număr.
        for v in [0, 4, 5, 6, u64::MAX] {
            assert_eq!(Action::from_raw(v), None);
        }
    }
}
