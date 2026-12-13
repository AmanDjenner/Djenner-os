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

// ---------------------------------------------------------------- formatul persistent
//
// Memoria unui agent se păstrează pe disc (ADR-0014) ca text, o înregistrare pe linie,
// câmpuri separate prin TAB. Tab-urile și liniile noi din câmpuri devin spații, deci o
// valoare nu poate crea o înregistrare falsă.
//
//   E <TAB> d|r|f|p <TAB> acțiune <TAB> argument <TAB> detaliu
//   F <TAB> cheie <TAB> valoare
//   T <TAB> cine <TAB> text

/// Fișierul cu episoadele agentului (în spațiul lui de stocare).
pub const FILE_EPISODES: &str = "memorie/episoade";
/// Fișierul cu faptele agentului.
pub const FILE_FACTS: &str = "memorie/fapte";
/// Fișierul cu conversația cu administratorul.
pub const FILE_CONVERSATION: &str = "memorie/conversatie";
/// Fișierul cu ultimul raport.
pub const FILE_REPORT: &str = "memorie/raport";
/// Episoadele păstrate (cele mai vechi se elimină).
pub const KEEP_EPISODES: usize = 200;
/// Faptele păstrate.
pub const KEEP_FACTS: usize = 100;
/// Replicile păstrate.
pub const KEEP_LINES: usize = 40;
/// Lungimea maximă a unui câmp (caractere).
pub const FIELD_MAX: usize = 300;

impl Outcome {
    /// Codul de o literă din formatul persistent.
    pub const fn code(self) -> char {
        match self {
            Self::Done => 'd',
            Self::Refused => 'r',
            Self::Failed => 'f',
            Self::Proposed => 'p',
        }
    }

    /// Conversie din cod.
    pub fn from_code(c: &str) -> Option<Self> {
        Some(match c {
            "d" => Self::Done,
            "r" => Self::Refused,
            "f" => Self::Failed,
            "p" => Self::Proposed,
            _ => return None,
        })
    }
}

/// Scrie un câmp neutralizat (fără TAB și linii noi, cel mult [`FIELD_MAX`] caractere).
fn field(out: &mut impl core::fmt::Write, s: &str) -> core::fmt::Result {
    for c in s.chars().take(FIELD_MAX) {
        out.write_char(if c == '\t' || c.is_control() { ' ' } else { c })?;
    }
    Ok(())
}

/// O linie de episod.
pub fn write_episode(
    out: &mut impl core::fmt::Write,
    action: &str,
    argument: &str,
    outcome: Outcome,
    detail: &str,
) -> core::fmt::Result {
    write!(out, "E\t{}\t", outcome.code())?;
    field(out, action)?;
    out.write_char('\t')?;
    field(out, argument)?;
    out.write_char('\t')?;
    field(out, detail)?;
    out.write_char('\n')
}

/// O linie de fapt.
pub fn write_fact(out: &mut impl core::fmt::Write, key: &str, value: &str) -> core::fmt::Result {
    out.write_str("F\t")?;
    field(out, key)?;
    out.write_char('\t')?;
    field(out, value)?;
    out.write_char('\n')
}

/// O replică din conversație.
pub fn write_line(out: &mut impl core::fmt::Write, who: &str, text: &str) -> core::fmt::Result {
    out.write_str("T\t")?;
    field(out, who)?;
    out.write_char('\t')?;
    field(out, text)?;
    out.write_char('\n')
}

/// O înregistrare citită de pe disc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored<'a> {
    /// `(acțiune, argument, rezultat, detaliu)`.
    Episode(&'a str, &'a str, Outcome, &'a str),
    /// `(cheie, valoare)`.
    Fact(&'a str, &'a str),
    /// `(cine, text)`.
    Line(&'a str, &'a str),
}

/// Decodifică o linie; liniile invalide (trunchiate, alt format) dau `None` și se ignoră.
pub fn parse(line: &str) -> Option<Stored<'_>> {
    let mut f = line.trim_end_matches('\r').split('\t');
    let r = match f.next()? {
        "E" => {
            let o = Outcome::from_code(f.next()?)?;
            Stored::Episode(f.next()?, f.next()?, o, f.next()?)
        }
        "F" => Stored::Fact(f.next()?, f.next()?),
        "T" => Stored::Line(f.next()?, f.next()?),
        _ => return None,
    };
    f.next().is_none().then_some(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;

    #[test]
    fn formatul_persistent_dus_intors_si_neutralizat() {
        let mut s = String::new();
        write_episode(&mut s, "ping", "llm", Outcome::Done, "3 ms").unwrap();
        write_episode(&mut s, "dns", "a\tb\nE\td\tfals", Outcome::Refused, "x\ny").unwrap();
        write_fact(&mut s, "adresa llm", "172.21.0.2").unwrap();
        write_line(&mut s, "administrator", "salut\nF\tinjectat\tda").unwrap();
        let v: std::vec::Vec<_> = s.lines().map(parse).collect();
        assert_eq!(v.len(), 4, "o valoare a creat o linie nouă: {s:?}");
        assert_eq!(
            v[0],
            Some(Stored::Episode("ping", "llm", Outcome::Done, "3 ms"))
        );
        assert_eq!(
            v[1],
            Some(Stored::Episode(
                "dns",
                "a b E d fals",
                Outcome::Refused,
                "x y"
            ))
        );
        assert_eq!(v[2], Some(Stored::Fact("adresa llm", "172.21.0.2")));
        assert_eq!(
            v[3],
            Some(Stored::Line("administrator", "salut F injectat da"))
        );
        for bad in [
            "",
            "X\ta",
            "E\tz\ta\tb\tc",
            "E\td\ta\tb",
            "F\tk",
            "F\tk\tv\textra",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
        let mut long = String::new();
        write_fact(&mut long, "k", &"ă".repeat(1000)).unwrap();
        assert_eq!(long.chars().count(), 2 + 1 + 1 + FIELD_MAX + 1);
        for o in [
            Outcome::Done,
            Outcome::Refused,
            Outcome::Failed,
            Outcome::Proposed,
        ] {
            assert_eq!(Outcome::from_code(&String::from(o.code())), Some(o));
        }
    }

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
