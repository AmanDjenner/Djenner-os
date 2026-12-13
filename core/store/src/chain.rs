//! Lanțul de hash-uri al jurnalului persistent (ADR-0013 §5; formatul generic pe care îl va
//! folosi și `secjournal`, ADR-0012).
//!
//! O înregistrare: `lungime:u32 · seq:u64 · timp_ns:u64 · tip:u8 · rezervat[3] · prev[32] ·
//! date`. Hash-ul ei este `SHA-256(înregistrarea completă)` și devine `prev` pentru următoarea.
//! Orice modificare, ștergere, inserare sau inversare rupe lanțul la înregistrarea exactă.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// Antetul fix al unei înregistrări.
pub const HEADER: usize = 4 + 8 + 8 + 1 + 3 + 32;
/// Datele maxime dintr-o înregistrare.
pub const MAX_DATA: usize = 1024;

/// Tipul unei înregistrări.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// O linie a jurnalului kernelului.
    Line = 1,
    /// O pornire a sistemului.
    Boot = 2,
    /// Linii pierdute (inel depășit, coadă plină): datele spun câte și de unde.
    Gap = 3,
    /// O notă a serviciului de stocare (montare, verificare, rotație).
    Note = 4,
}

impl Kind {
    /// Conversie din octet.
    pub const fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Line,
            2 => Self::Boot,
            3 => Self::Gap,
            4 => Self::Note,
            _ => return None,
        })
    }
}

/// Hash-ul inițial al lanțului.
pub fn genesis() -> [u8; 32] {
    Sha256::digest(b"DJENNER-JURNAL-v1").into()
}

/// Codifică o înregistrare; întoarce octeții și hash-ul ei. Datele peste [`MAX_DATA`] se taie.
pub fn encode(
    seq: u64,
    time_ns: u64,
    kind: Kind,
    prev: &[u8; 32],
    data: &[u8],
) -> (Vec<u8>, [u8; 32]) {
    let data = &data[..data.len().min(MAX_DATA)];
    let len = (HEADER + data.len()) as u32;
    let mut r = Vec::with_capacity(len as usize);
    r.extend_from_slice(&len.to_le_bytes());
    r.extend_from_slice(&seq.to_le_bytes());
    r.extend_from_slice(&time_ns.to_le_bytes());
    r.push(kind as u8);
    r.extend_from_slice(&[0; 3]);
    r.extend_from_slice(prev);
    r.extend_from_slice(data);
    let h: [u8; 32] = Sha256::digest(&r).into();
    (r, h)
}

/// O înregistrare decodificată.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record<'a> {
    pub seq: u64,
    pub time_ns: u64,
    pub kind: Kind,
    pub data: &'a [u8],
}

/// Rezultatul verificării unui lanț.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Înregistrări valide.
    pub records: u64,
    /// Ultimul `seq` (0 dacă nu există înregistrări).
    pub last_seq: u64,
    /// Hash-ul ultimei înregistrări (sau `prev` dacă nu există).
    pub head: [u8; 32],
}

/// De ce s-a rupt lanțul.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Broken {
    /// Înregistrare trunchiată sau lungime imposibilă.
    Truncated,
    /// `prev` nu corespunde hash-ului înregistrării anterioare (modificare / ștergere / inserare).
    HashMismatch,
    /// `seq` nu crește strict.
    Sequence,
    /// Tip necunoscut.
    Kind,
}

impl Broken {
    /// Explicația în română.
    pub const fn ro(self) -> &'static str {
        match self {
            Self::Truncated => "înregistrare trunchiată",
            Self::HashMismatch => {
                "hash-ul nu corespunde (înregistrare modificată, ștearsă sau inserată)"
            }
            Self::Sequence => "numerele de ordine nu cresc",
            Self::Kind => "tip de înregistrare necunoscut",
        }
    }
}

/// Parcurge și verifică înregistrările din `bytes`, pornind de la hash-ul `prev`. La
/// eroare întoarce `(poziția, numărul înregistrării, motivul)`.
///
/// Atenție: modificarea **ultimei** înregistrări nu rupe lanțul (nu are urmaș); ea se vede
/// doar comparând `Verified::head` cu un capăt sigilat păstrat în altă parte (serial, ADR-0012).
pub fn verify(bytes: &[u8], prev: [u8; 32]) -> Result<Verified, (usize, u64, Broken)> {
    let mut v = Verified {
        records: 0,
        last_seq: 0,
        head: prev,
    };
    let mut off = 0;
    while off < bytes.len() {
        let (rec, len) = decode_at(bytes, off).map_err(|b| (off, v.records + 1, b))?;
        if bytes[off + 24..off + 24 + 32] != v.head {
            return Err((off, v.records + 1, Broken::HashMismatch));
        }
        if v.records > 0 && rec.seq <= v.last_seq {
            return Err((off, v.records + 1, Broken::Sequence));
        }
        v.head = Sha256::digest(&bytes[off..off + len]).into();
        v.last_seq = rec.seq;
        v.records += 1;
        off += len;
    }
    Ok(v)
}

/// Decodifică înregistrarea de la `off`; întoarce și lungimea ei.
pub fn decode_at(bytes: &[u8], off: usize) -> Result<(Record<'_>, usize), Broken> {
    let b = &bytes[off..];
    if b.len() < HEADER {
        return Err(Broken::Truncated);
    }
    let len = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize;
    if !(HEADER..=HEADER + MAX_DATA).contains(&len) || len > b.len() {
        return Err(Broken::Truncated);
    }
    let u64_at = |o: usize| {
        let mut x = [0u8; 8];
        x.copy_from_slice(&b[o..o + 8]);
        u64::from_le_bytes(x)
    };
    let kind = Kind::from_u8(b[20]).ok_or(Broken::Kind)?;
    Ok((
        Record {
            seq: u64_at(4),
            time_ns: u64_at(12),
            kind,
            data: &b[HEADER..len],
        },
        len,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(n: u64) -> (Vec<u8>, [u8; 32]) {
        let mut out = Vec::new();
        let mut prev = genesis();
        for i in 1..=n {
            let text = alloc::format!("linia {i}");
            let (r, h) = encode(i, i * 1000, Kind::Line, &prev, text.as_bytes());
            out.extend_from_slice(&r);
            prev = h;
        }
        (out, prev)
    }

    #[test]
    fn lant_valid_si_capat() {
        let (b, head) = chain(50);
        let v = verify(&b, genesis()).unwrap();
        assert_eq!((v.records, v.last_seq, v.head), (50, 50, head));
        let (r, len) = decode_at(&b, 0).unwrap();
        assert_eq!((r.seq, r.kind, r.data), (1, Kind::Line, &b"linia 1"[..]));
        assert_eq!(len, HEADER + 7);
    }

    #[test]
    fn orice_modificare_e_detectata_la_inregistrarea_exacta() {
        let (b, head) = chain(10);
        // Fiecare octet modificat rupe lanțul la următoarea înregistrare; ultima înregistrare
        // nu are urmaș, deci modificarea ei se vede doar față de capătul sigilat (`head`).
        for pos in 0..b.len() {
            let mut c = b.clone();
            c[pos] ^= 0x01;
            let detected = match verify(&c, genesis()) {
                Err(_) => true,
                Ok(v) => v.head != head,
            };
            assert!(detected, "modificarea octetului {pos} nedetectată");
        }
        // Ștergerea înregistrării 3.
        let len = HEADER + 7;
        let mut del = b.clone();
        del.drain(2 * len..3 * len);
        assert_eq!(verify(&del, genesis()).unwrap_err().1, 3);
        // Inversarea înregistrărilor 4 și 5.
        let mut sw = b.clone();
        let r4: Vec<u8> = b[3 * len..4 * len].to_vec();
        let r5: Vec<u8> = b[4 * len..5 * len].to_vec();
        sw[3 * len..4 * len].copy_from_slice(&r5);
        sw[4 * len..5 * len].copy_from_slice(&r4);
        assert!(verify(&sw, genesis()).is_err());
        // Trunchiere.
        assert_eq!(
            verify(&b[..b.len() - 3], genesis()).unwrap_err().2,
            Broken::Truncated
        );
        // Alt început de lanț.
        assert_eq!(verify(&b, [0; 32]).unwrap_err().2, Broken::HashMismatch);
    }

    #[test]
    fn datele_lungi_se_taie() {
        let big = [b'x'; MAX_DATA + 100];
        let (r, _) = encode(1, 0, Kind::Note, &genesis(), &big);
        assert_eq!(r.len(), HEADER + MAX_DATA);
        assert!(verify(&r, genesis()).is_ok());
    }
}
