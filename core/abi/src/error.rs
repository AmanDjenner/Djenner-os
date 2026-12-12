//! Coduri de eroare comune pentru syscall-uri, IPC și servicii.
//!
//! Convenție: la syscall-uri, `rax = 0` înseamnă succes, iar orice altă
//! valoare este un [`ErrorCode`].

/// Eroare la nivel de ABI. Valoarea numerică este stabilă.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// Un argument este invalid sau în afara domeniului.
    InvalidArgument = 1,
    /// Memorie insuficientă.
    NoMemory = 2,
    /// Capabilitatea nu are drepturile necesare.
    PermissionDenied = 3,
    /// Obiectul cerut nu există.
    NotFound = 4,
    /// Operația ar bloca, iar apelantul a cerut mod neblocant.
    WouldBlock = 5,
    /// Celălalt capăt al canalului a fost închis.
    ChannelClosed = 6,
    /// Mesajul depășește dimensiunea maximă.
    MessageTooLarge = 7,
    /// Operația nu este suportată.
    Unsupported = 8,
    /// Timpul de așteptare a expirat.
    Timeout = 9,
    /// Handle-ul nu desemnează o capabilitate validă.
    InvalidHandle = 10,
    /// Versiunea structurii nu este suportată.
    VersionMismatch = 11,
}

impl ErrorCode {
    /// Toate codurile, în ordinea valorilor.
    pub const ALL: [ErrorCode; 11] = [
        Self::InvalidArgument,
        Self::NoMemory,
        Self::PermissionDenied,
        Self::NotFound,
        Self::WouldBlock,
        Self::ChannelClosed,
        Self::MessageTooLarge,
        Self::Unsupported,
        Self::Timeout,
        Self::InvalidHandle,
        Self::VersionMismatch,
    ];

    /// Valoarea numerică stabilă.
    pub const fn as_raw(self) -> u32 {
        self as u32
    }

    /// Conversie din valoarea numerică; `None` pentru 0 (succes) sau coduri necunoscute.
    pub const fn from_raw(value: u32) -> Option<Self> {
        Some(match value {
            1 => Self::InvalidArgument,
            2 => Self::NoMemory,
            3 => Self::PermissionDenied,
            4 => Self::NotFound,
            5 => Self::WouldBlock,
            6 => Self::ChannelClosed,
            7 => Self::MessageTooLarge,
            8 => Self::Unsupported,
            9 => Self::Timeout,
            10 => Self::InvalidHandle,
            11 => Self::VersionMismatch,
            _ => return None,
        })
    }

    /// Descriere în limba română, pentru loguri și consola de administrare.
    pub const fn description_ro(self) -> &'static str {
        match self {
            Self::InvalidArgument => "argument invalid",
            Self::NoMemory => "memorie insuficientă",
            Self::PermissionDenied => "permisiune refuzată",
            Self::NotFound => "obiect inexistent",
            Self::WouldBlock => "operația ar bloca",
            Self::ChannelClosed => "canal închis",
            Self::MessageTooLarge => "mesaj prea mare",
            Self::Unsupported => "operație nesuportată",
            Self::Timeout => "timp de așteptare expirat",
            Self::InvalidHandle => "handle invalid",
            Self::VersionMismatch => "versiune nesuportată",
        }
    }
}

/// Rezultat standard al interfețelor ABI.
pub type AbiResult<T> = Result<T, ErrorCode>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_round_trip_pentru_toate_codurile() {
        for code in ErrorCode::ALL {
            assert_eq!(ErrorCode::from_raw(code.as_raw()), Some(code));
            assert!(!code.description_ro().is_empty());
        }
    }

    #[test]
    fn zero_si_valori_necunoscute_nu_sunt_erori() {
        assert_eq!(ErrorCode::from_raw(0), None);
        assert_eq!(ErrorCode::from_raw(12), None);
        assert_eq!(ErrorCode::from_raw(u32::MAX), None);
    }
}
