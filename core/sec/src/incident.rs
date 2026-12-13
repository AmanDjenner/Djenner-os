//! Incidentele, scorul de risc și politica de răspuns (DETECTION_AND_RESPONSE.md §3–4).
//!
//! * Un incident grupează detecțiile pe același subiect (mandatul; altfel procesul).
//! * Riscul = maximul detecțiilor; **critic** doar din cel puțin două detectoare deterministe
//!   diferite de risc ridicat (niciodată din D11 sau din AI).
//! * Politica e a administratorului. Implicit răspunsul automat e **dezactivat**: `aparare`
//!   doar recomandă. Chiar activat, automat se aplică doar carantina (reversibilă); oprirea
//!   rămâne recomandare pentru administrator (ADR-0012 §5, ADR-0016 §5).

use crate::rules::{Detection, Detector};
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::secev::Severity;

/// Ce recomandă politica.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recommendation {
    /// Doar observare.
    Observe,
    /// Alertă la consolă.
    Alert,
    /// Carantină (reversibilă).
    Quarantine,
    /// Carantină + cererea către administrator de a opri mandatul (ireversibil, doar uman).
    QuarantineAndAskStop,
}

impl Recommendation {
    /// Textul în română.
    pub const fn ro(self) -> &'static str {
        match self {
            Self::Observe => "observare",
            Self::Alert => "alertă pentru administrator",
            Self::Quarantine => "carantină (reversibilă)",
            Self::QuarantineAndAskStop => {
                "carantină (reversibilă) și decizia administratorului privind oprirea"
            }
        }
    }
}

/// Politica de răspuns (doar din consolă).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Policy {
    /// Carantina se aplică automat la risc ridicat/critic (implicit: nu).
    pub auto_quarantine: bool,
}

impl Policy {
    /// Recomandarea pentru un risc și dacă se aplică automat.
    pub const fn decide(&self, risk: Severity) -> (Recommendation, bool) {
        match risk {
            Severity::Info | Severity::Low => (Recommendation::Observe, true),
            Severity::Medium => (Recommendation::Alert, true),
            Severity::High => (Recommendation::Quarantine, self.auto_quarantine),
            Severity::Critical => (Recommendation::QuarantineAndAskStop, self.auto_quarantine),
        }
    }
}

/// Starea unui incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Deschis.
    Open,
    /// Închis de administrator: confirmat.
    Confirmed,
    /// Închis de administrator: fals pozitiv.
    FalsePositive,
}

/// Un incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    /// Numărul.
    pub id: u32,
    /// Procesul care a declanșat prima detecție.
    pub pid: u32,
    /// Mandatul (0 = proces fără mandat).
    pub mandate: u64,
    /// Riscul curent.
    pub risk: Severity,
    /// Detectoarele declanșate (fără repetiții).
    pub detectors: Vec<Detector>,
    /// Numerele de ordine ale evenimentelor-dovadă (cel mult 64).
    pub evidence: Vec<u64>,
    /// Explicațiile detecțiilor (cel mult 8).
    pub facts: Vec<String>,
    /// Deschis la (ns).
    pub opened_ns: u64,
    /// Starea.
    pub state: State,
    /// Recomandarea curentă.
    pub recommendation: Recommendation,
    /// Recomandarea se aplică automat (după politică).
    pub automatic: bool,
}

/// Registrul incidentelor.
#[derive(Default)]
pub struct Book {
    incidents: Vec<Incident>,
    next: u32,
    /// Politica activă.
    pub policy: Policy,
}

/// Ce s-a schimbat la o detecție.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Incident nou.
    Opened(u32),
    /// Incident existent, risc mărit.
    Escalated(u32),
    /// Incident existent, același risc.
    Updated(u32),
}

impl Book {
    /// Registru gol, cu politica implicită (fără răspuns automat).
    pub fn new() -> Self {
        Self {
            incidents: Vec::new(),
            next: 1,
            policy: Policy::default(),
        }
    }

    /// Adaugă o detecție la incidentul subiectului (sau deschide unul).
    pub fn add(&mut self, d: Detection, now_ns: u64) -> Change {
        let policy = self.policy;
        let open = self.incidents.iter_mut().find(|i| {
            i.state == State::Open
                && if d.mandate != 0 {
                    i.mandate == d.mandate
                } else {
                    i.mandate == 0 && i.pid == d.pid
                }
        });
        let (inc, new) = match open {
            Some(i) => (i, false),
            None => {
                let id = self.next;
                self.next += 1;
                self.incidents.push(Incident {
                    id,
                    pid: d.pid,
                    mandate: d.mandate,
                    risk: Severity::Info,
                    detectors: Vec::new(),
                    evidence: Vec::new(),
                    facts: Vec::new(),
                    opened_ns: now_ns,
                    state: State::Open,
                    recommendation: Recommendation::Observe,
                    automatic: true,
                });
                (self.incidents.last_mut().expect("tocmai adăugat"), true)
            }
        };
        let before = inc.risk;
        if !inc.detectors.contains(&d.detector) {
            inc.detectors.push(d.detector);
        }
        for s in d.evidence {
            if inc.evidence.len() < 64 && !inc.evidence.contains(&s) {
                inc.evidence.push(s);
            }
        }
        if inc.facts.len() < 8 {
            inc.facts.push(d.text);
        }
        let highs = inc
            .detectors
            .iter()
            .filter(|x| x.risk() == Severity::High)
            .count();
        inc.risk = if highs >= 2 {
            Severity::Critical
        } else {
            inc.risk.max(d.risk)
        };
        (inc.recommendation, inc.automatic) = policy.decide(inc.risk);
        if new {
            Change::Opened(inc.id)
        } else if inc.risk > before {
            Change::Escalated(inc.id)
        } else {
            Change::Updated(inc.id)
        }
    }

    /// Un incident.
    pub fn get(&self, id: u32) -> Option<&Incident> {
        self.incidents.iter().find(|i| i.id == id)
    }

    /// Toate incidentele (cele mai noi la sfârșit).
    pub fn all(&self) -> &[Incident] {
        &self.incidents
    }

    /// Închiderea de către administrator.
    pub fn close(&mut self, id: u32, false_positive: bool) -> Result<(), &'static str> {
        let i = self
            .incidents
            .iter_mut()
            .find(|i| i.id == id)
            .ok_or("incidentul nu există")?;
        if i.state != State::Open {
            return Err("incidentul este deja închis");
        }
        i.state = if false_positive {
            State::FalsePositive
        } else {
            State::Confirmed
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn det(d: Detector, pid: u32, mandate: u64) -> Detection {
        Detection {
            detector: d,
            risk: d.risk(),
            pid,
            mandate,
            count: 1,
            evidence: vec![1, 2],
            text: "fapt".into(),
        }
    }

    #[test]
    fn detectiile_pe_acelasi_mandat_formeaza_un_incident() {
        let mut b = Book::new();
        assert_eq!(
            b.add(det(Detector::MandateRefusals, 5, 3), 0),
            Change::Opened(1)
        );
        assert_eq!(b.add(det(Detector::Faults, 6, 3), 1), Change::Escalated(1));
        assert_eq!(b.add(det(Detector::Probing, 9, 0), 2), Change::Opened(2));
        let i = b.get(1).unwrap();
        assert_eq!(i.risk, Severity::High);
        assert_eq!(
            i.detectors,
            vec![Detector::MandateRefusals, Detector::Faults]
        );
        assert_eq!(i.evidence, vec![1, 2]);
    }

    #[test]
    fn critic_doar_din_doua_detectoare_deterministe_ridicate() {
        let mut b = Book::new();
        for _ in 0..10 {
            b.add(det(Detector::ModelClaims, 1, 1), 0);
        }
        assert_eq!(
            b.get(1).unwrap().risk,
            Severity::Low,
            "D11 singur rămâne scăzut"
        );
        b.add(det(Detector::Probing, 1, 1), 0);
        assert_eq!(b.get(1).unwrap().risk, Severity::High);
        b.add(det(Detector::Probing, 1, 1), 0);
        assert_eq!(
            b.get(1).unwrap().risk,
            Severity::High,
            "același detector nu escaladează"
        );
        assert_eq!(b.add(det(Detector::Faults, 1, 1), 0), Change::Escalated(1));
        assert_eq!(b.get(1).unwrap().risk, Severity::Critical);
    }

    #[test]
    fn politica_implicita_nu_actioneaza_automat_si_oprirea_e_doar_umana() {
        let p = Policy::default();
        assert_eq!(
            p.decide(Severity::High),
            (Recommendation::Quarantine, false)
        );
        assert_eq!(
            p.decide(Severity::Critical),
            (Recommendation::QuarantineAndAskStop, false)
        );
        assert_eq!(p.decide(Severity::Medium), (Recommendation::Alert, true));
        let p = Policy {
            auto_quarantine: true,
        };
        assert_eq!(p.decide(Severity::High), (Recommendation::Quarantine, true));
        let mut b = Book::new();
        b.add(det(Detector::Dacp, 2, 0), 0);
        assert_eq!(b.close(1, true), Ok(()));
        assert!(b.close(1, false).is_err());
        assert_eq!(b.get(1).unwrap().state, State::FalsePositive);
        // După închidere, o detecție nouă deschide alt incident.
        assert_eq!(b.add(det(Detector::Dacp, 2, 0), 0), Change::Opened(2));
    }
}
