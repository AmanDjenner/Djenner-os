//! Primitivele de izolare (ADR-0012 §5, docs/security/API.md §3) — **pregătire v0.5**.
//!
//! Doar acțiuni reversibile sunt implementate: observare, carantină (procesul e suspendat),
//! eliberare. Acțiunile ireversibile (revocare, oprire) rămân la consolă (oprirea de urgență)
//! și nu au număr aici. Capabilitatea `Containment` o are doar serviciul `aparare`.

/// Acțiunea cerută prin `Contain` (0x88).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Doar marcaj și eveniment în jurnal.
    Observe = 1,
    /// Carantină: procesul e suspendat până la eliberare (`ContainRelease`) sau consolă.
    Quarantine = 2,
}

impl Action {
    /// Conversie din valoarea numerică; acțiunile neimplementate întorc `None`.
    pub const fn from_raw(v: u64) -> Option<Self> {
        match v {
            1 => Some(Self::Observe),
            2 => Some(Self::Quarantine),
            _ => None,
        }
    }

    /// Numele în română.
    pub const fn name_ro(self) -> &'static str {
        match self {
            Self::Observe => "observare",
            Self::Quarantine => "carantină",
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
        for v in [0, 3, 4, 5, 6, u64::MAX] {
            assert_eq!(Action::from_raw(v), None);
        }
    }
}
