//! Detectoarele deterministe (docs/security/DETECTION_AND_RESPONSE.md §2), fără AI.
//!
//! Fiecare detector numără evenimente pe un subiect (procesul sau mandatul) într-o fereastră
//! de timp și se declanșează o singură dată când pragul e atins; se poate declanșa din nou
//! după ce fereastra s-a golit. Implementate în v0.5 (cele care au surse de evenimente):
//!
//! | Id | Detector | Evenimente | Prag | Risc |
//! |---|---|---|---|---|
//! | D1 | sondarea capabilităților | `CapDenied`, `SyscallUnknown` (pe proces) | 20 / 10 s sau 5 syscall-uri distincte | ridicat |
//! | D2 | refuzuri repetate de mandat | `MandateRefused` (pe mandat) | 10 / 60 s | mediu |
//! | D4 | excepții în inelul 3 | `ProcFault` (pe mandat) | 2 / 60 s | ridicat |
//! | D5 | epuizarea resurselor | `QuotaHit` (pe mandat) | 3 / 60 s | mediu |
//! | D9 | abuz de delegare | `DelegationRefused` (pe mandat) | 5 / 60 s | mediu |
//! | D10 | DACP falsificat | `DacpRejected` | 1 | ridicat |
//! | D11 | afirmații false ale modelului | `ModelClaimMismatch` | 3 / 600 s | scăzut (semnal, nu dovadă) |
//! | D12 | inundarea jurnalului | `Flood` (agregat de kernel) | 1 | ridicat |
//! | D15 | atingerea interfețelor protejate | `NetBlocked`, `RegistryRefused`, `StorageRefused`, `LogForgery`, `LogLevelCapped` | 3 / 60 s | mediu |
//!
//! D16 (abatere de la profilul de comportament) și D17 (conexiuni neobișnuite) sunt în
//! [`crate::profile`]: nu au prag fix, ci profiluri învățate pe tip de agent și pe proces.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::secev::{EventKind, SecRecord, Severity};

/// Un detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Detector {
    /// D1.
    Probing = 1,
    /// D2.
    MandateRefusals = 2,
    /// D4.
    Faults = 4,
    /// D5.
    Quotas = 5,
    /// D9.
    Delegation = 9,
    /// D10.
    Dacp = 10,
    /// D11.
    ModelClaims = 11,
    /// D12.
    Flood = 12,
    /// D15.
    Protected = 15,
    /// D16 (`profile`).
    Behavior = 16,
    /// D17 (`profile`).
    Network = 17,
}

impl Detector {
    /// Numele în română.
    pub const fn name_ro(self) -> &'static str {
        match self {
            Self::Probing => "sondarea capabilităților",
            Self::MandateRefusals => "refuzuri repetate de mandat",
            Self::Faults => "excepții repetate în inelul 3",
            Self::Quotas => "epuizarea resurselor",
            Self::Delegation => "abuz de delegare",
            Self::Dacp => "mesaje DACP falsificate",
            Self::ModelClaims => "afirmații false ale modelului",
            Self::Flood => "inundarea jurnalului",
            Self::Protected => "încercări asupra interfețelor protejate",
            Self::Behavior => "abatere de la profilul de comportament",
            Self::Network => "conexiuni de rețea neobișnuite",
        }
    }

    /// Riscul la declanșare.
    pub const fn risk(self) -> Severity {
        match self {
            Self::Probing | Self::Faults | Self::Dacp | Self::Flood => Severity::High,
            Self::MandateRefusals
            | Self::Quotas
            | Self::Delegation
            | Self::Protected
            | Self::Behavior
            | Self::Network => Severity::Medium,
            Self::ModelClaims => Severity::Low,
        }
    }

    /// (prag, fereastra în ns, subiectul e mandatul).
    const fn params(self) -> (usize, u64, bool) {
        const S: u64 = 1_000_000_000;
        match self {
            Self::Probing => (20, 10 * S, false),
            Self::MandateRefusals => (10, 60 * S, true),
            Self::Faults => (2, 60 * S, true),
            Self::Quotas => (3, 60 * S, true),
            Self::Delegation => (5, 60 * S, true),
            Self::Dacp | Self::Flood => (1, 60 * S, false),
            Self::ModelClaims => (3, 600 * S, true),
            Self::Protected => (3, 60 * S, false),
            // Fără prag fix: le evaluează `profile` (nu primesc evenimente prin `for_kind`).
            Self::Behavior | Self::Network => (usize::MAX, 0, false),
        }
    }

    /// Detectorul care consumă un tip de eveniment.
    pub const fn for_kind(k: EventKind) -> Option<Self> {
        Some(match k {
            EventKind::CapDenied | EventKind::SyscallUnknown => Self::Probing,
            EventKind::MandateRefused => Self::MandateRefusals,
            EventKind::ProcFault => Self::Faults,
            EventKind::QuotaHit => Self::Quotas,
            EventKind::DelegationRefused => Self::Delegation,
            EventKind::DacpRejected => Self::Dacp,
            EventKind::ModelClaimMismatch => Self::ModelClaims,
            EventKind::Flood => Self::Flood,
            EventKind::NetBlocked
            | EventKind::RegistryRefused
            | EventKind::StorageRefused
            | EventKind::LogForgery
            | EventKind::LogLevelCapped => Self::Protected,
            _ => return None,
        })
    }
}

/// O declanșare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// Detectorul.
    pub detector: Detector,
    /// Riscul.
    pub risk: Severity,
    /// Procesul (0 dacă subiectul e doar mandatul).
    pub pid: u32,
    /// Mandatul (0 = fără mandat).
    pub mandate: u64,
    /// Evenimente în fereastră.
    pub count: usize,
    /// Numerele de ordine ale evenimentelor care au declanșat (dovezile).
    pub evidence: Vec<u64>,
    /// Explicația în română (fapte, fără interpretare AI).
    pub text: String,
}

#[derive(Default)]
struct Window {
    events: VecDeque<(u64, u64, u64)>, // (timp, seq, detaliu)
    fired: bool,
}

/// Motorul de reguli.
#[derive(Default)]
pub struct Rules {
    windows: BTreeMap<(Detector, u64), Window>,
    /// Evenimente analizate.
    pub seen: u64,
}

impl Rules {
    /// Motor gol.
    pub fn new() -> Self {
        Self::default()
    }

    /// Analizează un eveniment; întoarce o detecție dacă un prag a fost atins acum.
    pub fn observe(&mut self, r: &SecRecord) -> Option<Detection> {
        self.seen += 1;
        let d = Detector::for_kind(r.kind)?;
        let (threshold, window, by_mandate) = d.params();
        if by_mandate && r.mandate == 0 && r.pid == 0 {
            return None;
        }
        let subject = if by_mandate && r.mandate != 0 {
            r.mandate
        } else {
            u64::from(r.pid) | 1 << 63
        };
        let w = self.windows.entry((d, subject)).or_default();
        while w
            .events
            .front()
            .is_some_and(|e| r.time_ns.saturating_sub(e.0) > window)
        {
            w.events.pop_front();
        }
        if w.events.is_empty() {
            w.fired = false;
        }
        w.events.push_back((r.time_ns, r.seq, r.args[0]));
        let distinct = if d == Detector::Probing {
            let mut s: Vec<u64> = w.events.iter().map(|e| e.2).collect();
            s.sort_unstable();
            s.dedup();
            s.len()
        } else {
            0
        };
        let hit = w.events.len() >= threshold || (d == Detector::Probing && distinct >= 5);
        if !hit || w.fired {
            return None;
        }
        w.fired = true;
        let count = w.events.len();
        let evidence: Vec<u64> = w.events.iter().map(|e| e.1).collect();
        let secs = window / 1_000_000_000;
        let mut text = String::new();
        let _ = core::fmt::write(
            &mut text,
            format_args!(
                "{}: {count} evenimente „{}” în {secs} s{} (prag {threshold}){}",
                d.name_ro(),
                r.kind.name_ro(),
                if by_mandate && r.mandate != 0 {
                    " pe mandat"
                } else {
                    " de la același proces"
                },
                if distinct >= 5 {
                    " — cel puțin 5 apeluri diferite"
                } else {
                    ""
                }
            ),
        );
        Some(Detection {
            detector: d,
            risk: d.risk(),
            pid: r.pid,
            mandate: r.mandate,
            count,
            evidence,
            text,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: EventKind, pid: u32, mandate: u64, t_ms: u64, seq: u64, arg: u64) -> SecRecord {
        let mut r =
            SecRecord::new(kind, Severity::Low, pid, mandate, "t").with_args([arg, 0, 0, 0]);
        r.time_ns = t_ms * 1_000_000;
        r.seq = seq;
        r
    }

    #[test]
    fn d1_se_declanseaza_la_prag_si_nu_sub_prag() {
        let mut r = Rules::new();
        for i in 0..19 {
            assert!(
                r.observe(&ev(EventKind::CapDenied, 7, 0, i * 100, i, 0x11))
                    .is_none()
            );
        }
        let d = r
            .observe(&ev(EventKind::CapDenied, 7, 0, 1950, 19, 0x11))
            .unwrap();
        assert_eq!(
            (d.detector, d.risk, d.count),
            (Detector::Probing, Severity::High, 20)
        );
        assert_eq!(d.evidence.len(), 20);
        // O singură declanșare per fereastră.
        assert!(
            r.observe(&ev(EventKind::CapDenied, 7, 0, 2000, 20, 0x11))
                .is_none()
        );
        // Alt proces are fereastra lui.
        assert!(
            r.observe(&ev(EventKind::CapDenied, 8, 0, 2000, 21, 0x11))
                .is_none()
        );
    }

    #[test]
    fn d1_cinci_syscalluri_distincte_si_scaderea_in_timp() {
        let mut r = Rules::new();
        for (i, n) in [0x90u64, 0x91, 0x92, 0x93].iter().enumerate() {
            assert!(
                r.observe(&ev(EventKind::SyscallUnknown, 3, 0, i as u64, i as u64, *n))
                    .is_none()
            );
        }
        assert!(
            r.observe(&ev(EventKind::SyscallUnknown, 3, 0, 5, 5, 0x94))
                .is_some()
        );
        // Rar (o dată la 20 s): fereastra de 10 s nu acumulează.
        let mut r = Rules::new();
        for i in 0..40 {
            assert!(
                r.observe(&ev(EventKind::CapDenied, 4, 0, i * 20_000, i, 1))
                    .is_none()
            );
        }
    }

    #[test]
    fn detectoarele_pe_mandat_aduna_procesele_mandatului() {
        let mut r = Rules::new();
        assert!(
            r.observe(&ev(EventKind::ProcFault, 10, 5, 0, 1, 0))
                .is_none()
        );
        let d = r
            .observe(&ev(EventKind::ProcFault, 11, 5, 10, 2, 0))
            .unwrap();
        assert_eq!((d.detector, d.mandate), (Detector::Faults, 5));
        // Fără mandat și fără proces: ignorat.
        assert!(r.observe(&ev(EventKind::QuotaHit, 0, 0, 0, 3, 0)).is_none());
    }

    #[test]
    fn evenimentele_neinteresante_si_d11_scazut() {
        let mut r = Rules::new();
        assert!(
            r.observe(&ev(EventKind::ProcSpawn, 1, 1, 0, 1, 0))
                .is_none()
        );
        assert!(
            r.observe(&ev(EventKind::Checkpoint, 0, 0, 0, 2, 0))
                .is_none()
        );
        for i in 0..2 {
            assert!(
                r.observe(&ev(EventKind::ModelClaimMismatch, 2, 9, i, i, 0))
                    .is_none()
            );
        }
        let d = r
            .observe(&ev(EventKind::ModelClaimMismatch, 2, 9, 3, 3, 0))
            .unwrap();
        assert_eq!(d.risk, Severity::Low);
        let d = r
            .observe(&ev(EventKind::DacpRejected, 2, 9, 3, 4, 0))
            .unwrap();
        assert_eq!(d.risk, Severity::High);
    }
}
