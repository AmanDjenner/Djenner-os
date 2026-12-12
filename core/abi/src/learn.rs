//! Fundația subsistemului de învățare locală (ADR-0011): formatele memoriei unui agent.
//!
//! **Nu este învățare neuronală.** Sunt înregistrări de experiență (episodice) și fapte
//! (semantice) pe care runtime-ul de agent le păstrează, le rezumă și le poate da
//! modelului ca context. În v0.3 trăiesc doar în procesul agentului.

/// Rezultatul unei acțiuni, așa cum l-a raportat kernelul sau serviciul.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Acțiunea a fost executată.
    Done,
    /// Kernelul sau serviciul a refuzat acțiunea (mandat, capabilitate, validare).
    Refused,
    /// Acțiunea a fost încercată și a eșuat (ex. rețea, timp expirat).
    Failed,
    /// Doar propusă de model, neexecutată (ex. acțiune necunoscută).
    Proposed,
}

impl Outcome {
    /// Textul în română.
    pub const fn ro(self) -> &'static str {
        match self {
            Self::Done => "executată",
            Self::Refused => "refuzată de kernel",
            Self::Failed => "eșuată",
            Self::Proposed => "doar propusă de model",
        }
    }
}

/// O înregistrare episodică: ce a încercat agentul și ce s-a întâmplat efectiv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Episode<S> {
    /// Momentul (ns de la pornire).
    pub time_ns: u64,
    /// Acțiunea (din `crate::ai::ACTIONS`).
    pub action: S,
    /// Argumentul dat de model.
    pub argument: S,
    /// Rezultatul real.
    pub outcome: Outcome,
    /// Detaliul rezultatului (valoare sau explicația erorii).
    pub detail: S,
}

/// Un fapt semantic extras din experiență (cheie → valoare), cu sursa lui.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact<S> {
    /// Cheia (ex. „adresa llm”).
    pub key: S,
    /// Valoarea (ex. „172.21.0.2”).
    pub value: S,
    /// Doar faptele confirmate de o acțiune executată au `verified = true`.
    pub verified: bool,
}

/// Cine poate primi faptele unui agent (partajare controlată, ADR-0011).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sharing {
    /// Doar agentul însuși.
    Private,
    /// Sub-agenții lui (care au oricum drepturi mai mici sau egale).
    Children,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rezultatele_au_texte_distincte() {
        let all = [
            Outcome::Done,
            Outcome::Refused,
            Outcome::Failed,
            Outcome::Proposed,
        ];
        for (i, a) in all.iter().enumerate() {
            assert!(all[i + 1..].iter().all(|b| a.ro() != b.ro()));
        }
        let e = Episode {
            time_ns: 1,
            action: "ping",
            argument: "llm",
            outcome: Outcome::Done,
            detail: "3 ms",
        };
        assert_eq!(e.clone(), e);
        let f = Fact {
            key: "adresa llm",
            value: "172.21.0.2",
            verified: true,
        };
        assert!(f.verified && Sharing::Private != Sharing::Children);
    }
}
