//! Registrul persistent al stării incidentelor (v0.5, P1; ADR-0016 §5).
//!
//! Fișier doar de adăugare, în spațiul de stocare `serviciu/aparare` (legat de kernel de PID-ul
//! serviciului `aparare`; niciun agent nu îl poate scrie). Fiecare schimbare de stare e o
//! înregistrare de [`RECORD`] octeți, scrisă atomic (o singură scriere DJFS), înlănțuită SHA-256:
//!
//! ```text
//! 0..4   "DJIS"            4  versiune (1)      5  acțiune      6  risc     7  rezervat
//! 8..16  indice            16..24 pornirea      24..32 cheia (seq-ul primei dovezi)
//! 32..40 poziția în jurnal (ultimul seq analizat la momentul acțiunii)
//! 40..48 timp (ns)         48..52 proces        52..56 nr. incidentului (în acea instanță)
//! 56..64 mandat            64..96 SHA-256 al înregistrării-dovadă (`SecRecord`, 160 o)
//! 96..128 hash-ul înregistrării anterioare      128..160 SHA-256(octeții 0..128)
//! ```
//!
//! Incidentul e identificat de (pornire, seq-ul primei dovezi din jurnalul de securitate):
//! starea rămâne corelată cu dovada originală, care nu e niciodată ștearsă sau modificată.
//!
//! Recuperarea ([`load`]): o coadă incompletă (scriere întreruptă) e eliminată; la prima
//! înregistrare invalidă se păstrează doar prefixul verificat, iar apelantul păstrează copia
//! originală (dovada) și raportează corupția. Limita: SHA-256 fără cheie — cine rescrie discul
//! poate recalcula lanțul; martorul extern rămâne jurnalul de securitate (fiecare închidere e
//! și acolo), sigilat pe serial.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// Mărimea unei înregistrări.
pub const RECORD: usize = 160;
/// Peste atâtea înregistrări, registrul se compactează (rescriere atomică).
pub const COMPACT_AT: usize = 2048;
/// Câte incidente (cele mai noi) păstrează compactarea.
pub const COMPACT_KEEP: usize = 512;

const MAGIC: &[u8; 4] = b"DJIS";
const VERSION: u8 = 1;

/// O schimbare de stare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Action {
    /// Incident deschis (rezumatul lui).
    Opened = 1,
    /// Închis de administrator: confirmat.
    Confirmed = 2,
    /// Închis de administrator: fals pozitiv.
    FalsePositive = 3,
}

impl Action {
    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Opened),
            2 => Some(Self::Confirmed),
            3 => Some(Self::FalsePositive),
            _ => None,
        }
    }

    /// Închidere (de către administrator).
    pub const fn is_close(self) -> bool {
        !matches!(self, Self::Opened)
    }
}

/// O înregistrare decodată.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// Acțiunea.
    pub action: Action,
    /// Riscul (`Severity` ca u8) la momentul acțiunii.
    pub risk: u8,
    /// Pornirea sistemului în care a apărut incidentul.
    pub boot: u64,
    /// Cheia: seq-ul primei dovezi în jurnalul de securitate.
    pub key: u64,
    /// Ultimul seq analizat la momentul acțiunii (ordinea față de jurnal).
    pub at_seq: u64,
    /// Momentul (ns de la pornire).
    pub time_ns: u64,
    /// Procesul care a declanșat incidentul.
    pub pid: u32,
    /// Numărul incidentului în instanța `aparare` care a scris înregistrarea.
    pub id: u32,
    /// Mandatul.
    pub mandate: u64,
    /// SHA-256 al înregistrării-dovadă (zero dacă nu mai era în memorie).
    pub evidence: [u8; 32],
}

/// Ce s-a găsit la citire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// Ultima scriere a fost întreruptă: `bytes` octeți incompleți la sfârșit.
    TornTail {
        /// Octeții eliminați.
        bytes: usize,
    },
    /// Înregistrarea `index` nu se verifică; tot ce urmează e ignorat.
    Corrupt {
        /// Indicele primei înregistrări invalide.
        index: usize,
        /// Explicația.
        why: &'static str,
    },
}

/// `prev` al primei înregistrări.
pub fn genesis() -> [u8; 32] {
    Sha256::digest(b"DJENNER-INCIDENTE-v1").into()
}

/// SHA-256 al unei înregistrări-dovadă.
pub fn evidence_digest(rec: &[u8]) -> [u8; 32] {
    Sha256::digest(rec).into()
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(x)
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    let mut x = [0u8; 4];
    x.copy_from_slice(&b[o..o + 4]);
    u32::from_le_bytes(x)
}

/// Codifică `e` ca înregistrarea `index`, legată de `prev`.
pub fn encode(e: &Entry, index: u64, prev: &[u8; 32]) -> [u8; RECORD] {
    let mut b = [0u8; RECORD];
    b[0..4].copy_from_slice(MAGIC);
    b[4] = VERSION;
    b[5] = e.action as u8;
    b[6] = e.risk;
    b[8..16].copy_from_slice(&index.to_le_bytes());
    b[16..24].copy_from_slice(&e.boot.to_le_bytes());
    b[24..32].copy_from_slice(&e.key.to_le_bytes());
    b[32..40].copy_from_slice(&e.at_seq.to_le_bytes());
    b[40..48].copy_from_slice(&e.time_ns.to_le_bytes());
    b[48..52].copy_from_slice(&e.pid.to_le_bytes());
    b[52..56].copy_from_slice(&e.id.to_le_bytes());
    b[56..64].copy_from_slice(&e.mandate.to_le_bytes());
    b[64..96].copy_from_slice(&e.evidence);
    b[96..128].copy_from_slice(prev);
    let h: [u8; 32] = Sha256::digest(&b[..128]).into();
    b[128..160].copy_from_slice(&h);
    b
}

fn decode(b: &[u8], index: usize, prev: &[u8; 32]) -> Result<Entry, &'static str> {
    if &b[0..4] != MAGIC {
        return Err("semnătură invalidă");
    }
    if b[4] != VERSION {
        return Err("versiune necunoscută");
    }
    let h: [u8; 32] = Sha256::digest(&b[..128]).into();
    if b[128..160] != h {
        return Err("hash-ul înregistrării nu se potrivește (conținut modificat)");
    }
    if b[96..128] != *prev {
        return Err("lanț rupt (înregistrare lipsă, mutată sau înlocuită)");
    }
    if u64_at(b, 8) != index as u64 {
        return Err("indice greșit (înregistrare lipsă sau duplicată)");
    }
    let action = Action::from_u8(b[5]).ok_or("acțiune necunoscută")?;
    let mut evidence = [0u8; 32];
    evidence.copy_from_slice(&b[64..96]);
    Ok(Entry {
        action,
        risk: b[6],
        boot: u64_at(b, 16),
        key: u64_at(b, 24),
        at_seq: u64_at(b, 32),
        time_ns: u64_at(b, 40),
        pid: u32_at(b, 48),
        id: u32_at(b, 52),
        mandate: u64_at(b, 56),
        evidence,
    })
}

/// Registrul în memorie: înregistrările verificate și capătul lanțului.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    entries: Vec<Entry>,
    head: [u8; 32],
}

impl Default for Ledger {
    fn default() -> Self {
        Self::new()
    }
}

/// Rezultatul citirii.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    /// Prefixul verificat.
    pub ledger: Ledger,
    /// Octeții verificați (prefixul de păstrat).
    pub valid_bytes: usize,
    /// Problema găsită, dacă există.
    pub problem: Option<Problem>,
}

/// Citește și verifică un registru.
pub fn load(data: &[u8]) -> Loaded {
    let mut l = Ledger::new();
    let whole = data.len() / RECORD;
    for i in 0..whole {
        let b = &data[i * RECORD..(i + 1) * RECORD];
        match decode(b, i, &l.head) {
            Ok(e) => {
                l.entries.push(e);
                l.head.copy_from_slice(&b[128..160]);
            }
            Err(why) => {
                return Loaded {
                    valid_bytes: i * RECORD,
                    ledger: l,
                    problem: Some(Problem::Corrupt { index: i, why }),
                };
            }
        }
    }
    let rest = data.len() - whole * RECORD;
    Loaded {
        valid_bytes: whole * RECORD,
        ledger: l,
        problem: (rest > 0).then_some(Problem::TornTail { bytes: rest }),
    }
}

impl Ledger {
    /// Registru gol.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            head: genesis(),
        }
    }

    /// Înregistrările, în ordine.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Câte înregistrări.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Registru gol.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Capătul lanțului.
    pub fn head(&self) -> [u8; 32] {
        self.head
    }

    /// Prima înregistrare „deschis” a incidentului.
    pub fn opened(&self, boot: u64, key: u64) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.boot == boot && e.key == key && e.action == Action::Opened)
    }

    /// Închiderea incidentului, dacă există.
    pub fn closed(&self, boot: u64, key: u64) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.boot == boot && e.key == key && e.action.is_close())
    }

    /// Înregistrarea de scris pentru `e` (nu schimbă registrul: [`Ledger::commit`] după ce a
    /// ajuns pe disc). Refuză tranzițiile invalide.
    pub fn prepare(&self, e: &Entry) -> Result<[u8; RECORD], &'static str> {
        match e.action {
            Action::Opened if self.opened(e.boot, e.key).is_some() => {
                return Err("incidentul este deja în registru");
            }
            a if a.is_close() && self.closed(e.boot, e.key).is_some() => {
                return Err("incidentul este deja închis");
            }
            _ => {}
        }
        Ok(encode(e, self.entries.len() as u64, &self.head))
    }

    /// Înregistrarea pregătită a fost scrisă.
    pub fn commit(&mut self, rec: &[u8; RECORD]) {
        if let Ok(e) = decode(rec, self.entries.len(), &self.head) {
            self.entries.push(e);
            self.head.copy_from_slice(&rec[128..160]);
        }
    }

    /// Registrul complet, codificat (pentru rescrierea atomică a prefixului verificat).
    pub fn encode_all(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.entries.len() * RECORD);
        let mut prev = genesis();
        for (i, e) in self.entries.iter().enumerate() {
            let b = encode(e, i as u64, &prev);
            prev.copy_from_slice(&b[128..160]);
            out.extend_from_slice(&b);
        }
        out
    }

    /// Compactarea: doar înregistrările celor mai noi `keep` incidente, reînlănțuite.
    pub fn compacted(&self, keep: usize) -> Ledger {
        let mut keys: Vec<(u64, u64)> = Vec::new();
        for e in self.entries.iter().rev() {
            if !keys.contains(&(e.boot, e.key)) {
                if keys.len() == keep {
                    continue;
                }
                keys.push((e.boot, e.key));
            }
        }
        let mut l = Ledger::new();
        for e in self
            .entries
            .iter()
            .filter(|e| keys.contains(&(e.boot, e.key)))
        {
            let b = encode(e, l.entries.len() as u64, &l.head);
            l.commit(&b);
        }
        l
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(action: Action, boot: u64, key: u64) -> Entry {
        Entry {
            action,
            risk: 3,
            boot,
            key,
            at_seq: key + 10,
            time_ns: 5,
            pid: 9,
            id: 1,
            mandate: 2,
            evidence: [7; 32],
        }
    }

    fn build(items: &[Entry]) -> (Ledger, Vec<u8>) {
        let mut l = Ledger::new();
        let mut disk = Vec::new();
        for x in items {
            let r = l.prepare(x).unwrap();
            disk.extend_from_slice(&r);
            l.commit(&r);
        }
        (l, disk)
    }

    #[test]
    fn inchiderea_si_falsul_pozitiv_supravietuiesc_recitirii() {
        let (l, disk) = build(&[
            e(Action::Opened, 1, 100),
            e(Action::Opened, 1, 200),
            e(Action::Confirmed, 1, 100),
            e(Action::FalsePositive, 1, 200),
        ]);
        let r = load(&disk);
        assert_eq!(r.problem, None);
        assert_eq!(r.ledger, l);
        assert_eq!(r.valid_bytes, disk.len());
        assert_eq!(
            r.ledger.closed(1, 100).map(|x| x.action),
            Some(Action::Confirmed)
        );
        assert_eq!(
            r.ledger.closed(1, 200).map(|x| x.action),
            Some(Action::FalsePositive)
        );
        assert_eq!(r.ledger.closed(2, 100), None, "cheia include pornirea");
        assert_eq!(r.ledger.encode_all(), disk);
    }

    #[test]
    fn tranzitiile_invalide_sunt_refuzate() {
        let (l, _) = build(&[e(Action::Opened, 1, 1), e(Action::Confirmed, 1, 1)]);
        assert!(l.prepare(&e(Action::Opened, 1, 1)).is_err());
        assert!(l.prepare(&e(Action::FalsePositive, 1, 1)).is_err());
        assert!(l.prepare(&e(Action::Opened, 2, 1)).is_ok());
    }

    #[test]
    fn scrierea_intrerupta_e_eliminata_fara_pierderea_restului() {
        let (l, mut disk) = build(&[e(Action::Opened, 1, 1), e(Action::Confirmed, 1, 1)]);
        let full = disk.len();
        let more = l.prepare(&e(Action::Opened, 1, 2)).unwrap();
        disk.extend_from_slice(&more[..77]);
        let r = load(&disk);
        assert_eq!(r.problem, Some(Problem::TornTail { bytes: 77 }));
        assert_eq!(r.valid_bytes, full);
        assert_eq!(r.ledger, l);
    }

    #[test]
    fn orice_modificare_e_detectata_si_doar_prefixul_e_pastrat() {
        let (_, disk) = build(&[
            e(Action::Opened, 1, 1),
            e(Action::Opened, 1, 2),
            e(Action::Confirmed, 1, 1),
        ]);
        // Un octet modificat în a doua înregistrare (fără recalcularea hash-ului).
        let mut d = disk.clone();
        d[RECORD + 30] ^= 1;
        let r = load(&d);
        assert!(matches!(r.problem, Some(Problem::Corrupt { index: 1, .. })));
        assert_eq!(r.ledger.len(), 1);
        assert_eq!(r.valid_bytes, RECORD);
        // Hash recalculat, dar lanțul rupt (înregistrare rescrisă cu alt conținut).
        let mut d = disk.clone();
        let mut forged = e(Action::FalsePositive, 1, 1);
        forged.pid = 66;
        let b = encode(&forged, 1, &[0; 32]);
        d[RECORD..2 * RECORD].copy_from_slice(&b);
        assert!(matches!(
            load(&d).problem,
            Some(Problem::Corrupt { index: 1, .. })
        ));
        // Înregistrare ștearsă din mijloc.
        let mut d = disk[..RECORD].to_vec();
        d.extend_from_slice(&disk[2 * RECORD..]);
        assert!(matches!(
            load(&d).problem,
            Some(Problem::Corrupt { index: 1, .. })
        ));
        // Ordine schimbată.
        let mut d = disk[RECORD..2 * RECORD].to_vec();
        d.extend_from_slice(&disk[..RECORD]);
        assert!(matches!(
            load(&d).problem,
            Some(Problem::Corrupt { index: 0, .. })
        ));
        // Gunoi.
        assert!(matches!(
            load(&[0xAB; RECORD * 2]).problem,
            Some(Problem::Corrupt { index: 0, .. })
        ));
    }

    #[test]
    fn compactarea_pastreaza_starea_celor_mai_noi_incidente() {
        let mut items = Vec::new();
        for k in 0..20u64 {
            items.push(e(Action::Opened, 1, k));
            if k % 2 == 0 {
                items.push(e(Action::FalsePositive, 1, k));
            }
        }
        let (l, _) = build(&items);
        let c = l.compacted(5);
        let r = load(&c.encode_all());
        assert_eq!(r.problem, None);
        assert_eq!(r.ledger, c);
        for k in 15..20u64 {
            assert!(c.opened(1, k).is_some());
            assert_eq!(c.closed(1, k).is_some(), k % 2 == 0);
        }
        assert!(c.opened(1, 14).is_none());
    }
}
