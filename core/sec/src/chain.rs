//! Lanțul jurnalului de securitate (docs/security/AUDIT_AND_EVIDENCE.md §2).
//!
//! `hash_n = SHA-256(înregistrarea_n codificată)`, iar înregistrarea `n` conține `hash_{n-1}`
//! în `prev_hash`. Prima înregistrare a fiecărei porniri (`Boot`, `seq = 1`) are
//! `prev_hash = SHA-256("DJENNER-SEC" ‖ nr_pornire ‖ capătul pornirii anterioare)`, deci
//! pornirile succesive formează un singur lanț pe disc.
//!
//! Limita (G5): SHA-256 fără cheie — cine poate rescrie copia poate recalcula lanțul.
//! Detectarea cere un martor extern: sigiliile (`seq`, hash) scrise de kernel pe serial.

use djenner_abi::secev::{EventKind, RECORD_SIZE, SecRecord};
use sha2::{Digest, Sha256};

/// Hash-ul unei înregistrări codificate.
pub fn record_hash(rec: &[u8]) -> [u8; 32] {
    Sha256::digest(&rec[..RECORD_SIZE]).into()
}

/// `prev_hash` al primei înregistrări a pornirii `boot`.
pub fn genesis(boot: u64, prev_head: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"DJENNER-SEC");
    h.update(boot.to_le_bytes());
    h.update(prev_head);
    h.finalize().into()
}

/// Starea lanțului unei porniri (ținută de kernel).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chain {
    /// Numărul pornirii.
    pub boot: u64,
    /// Ultimul `seq` scris.
    pub seq: u64,
    /// Hash-ul ultimei înregistrări (capătul lanțului).
    pub head: [u8; 32],
}

impl Chain {
    /// Lanț nou pentru pornirea `boot`, legat de capătul pornirii anterioare.
    pub fn new(boot: u64, prev_head: &[u8; 32]) -> Self {
        Chain {
            boot,
            seq: 0,
            head: genesis(boot, prev_head),
        }
    }

    /// Completează `seq` și `prev_hash`, codifică și avansează capătul.
    pub fn append(&mut self, rec: &mut SecRecord) -> [u8; RECORD_SIZE] {
        self.seq += 1;
        rec.seq = self.seq;
        rec.prev_hash = self.head;
        let b = rec.encode();
        self.head = record_hash(&b);
        b
    }
}

/// Unde se rupe lanțul.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Break {
    /// Înregistrarea nu se poate decodifica (tip, text, câmpuri).
    Invalid {
        /// Indicele în șir (de la 0).
        index: usize,
    },
    /// `prev_hash` nu corespunde înregistrării anterioare.
    Link {
        /// Indicele.
        index: usize,
        /// `seq` al înregistrării.
        seq: u64,
    },
    /// Numerotarea nu e consecutivă (fără gol declarat).
    Sequence {
        /// Indicele.
        index: usize,
        /// `seq` găsit.
        seq: u64,
    },
    /// Un gol (înregistrări lipsă) nedeclarat printr-o înregistrare `Gap` a kernelului.
    UndeclaredGap {
        /// Prima înregistrare lipsă.
        from: u64,
        /// Ultima înregistrare lipsă.
        to: u64,
    },
    /// Capătul nu corespunde sigiliului dat.
    Seal {
        /// `seq` sigilat.
        seq: u64,
    },
    /// Sigiliul se referă la o înregistrare care lipsește (trunchiere).
    Truncated {
        /// `seq` sigilat.
        seq: u64,
        /// Ultimul `seq` prezent.
        last: u64,
    },
}

impl Break {
    /// Explicația în română.
    pub fn ro(&self, out: &mut impl core::fmt::Write) -> core::fmt::Result {
        match *self {
            Break::Invalid { index } => write!(out, "înregistrarea {} e invalidă", index + 1),
            Break::Link { index, seq } => write!(
                out,
                "lanț rupt la înregistrarea {} (seq {seq}): hash-ul precedent nu corespunde",
                index + 1
            ),
            Break::Sequence { index, seq } => write!(
                out,
                "numerotare greșită la înregistrarea {} (seq {seq})",
                index + 1
            ),
            Break::UndeclaredGap { from, to } => write!(
                out,
                "lipsesc înregistrările {from}–{to}, fără gol declarat de kernel"
            ),
            Break::Seal { seq } => write!(
                out,
                "înregistrarea {seq} nu corespunde sigiliului (modificată după sigilare)"
            ),
            Break::Truncated { seq, last } => write!(
                out,
                "jurnal trunchiat: sigiliul cere seq {seq}, ultima înregistrare e {last}"
            ),
        }
    }
}

/// Rezultatul verificării.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified {
    /// Înregistrări verificate.
    pub records: usize,
    /// Porniri găsite.
    pub boots: usize,
    /// Pornirea și `seq`-ul ultimei înregistrări.
    pub last: (u64, u64),
    /// Capătul lanțului.
    pub head: [u8; 32],
    /// Goluri declarate (înregistrări care n-au ajuns pe disc).
    pub declared_gaps: u64,
}

/// De unde începe verificarea.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// Începutul unui fișier: prima înregistrare e `Boot`, legată de acest capăt anterior
    /// (zero pentru un disc nou; capătul segmentului rotit altfel).
    File([u8; 32]),
    /// Continuarea după o înregistrare cunoscută: (hash-ul ei, `seq`-ul ei).
    After([u8; 32], u64),
}

/// Verifică un șir de înregistrări (multiplu de 160 o), de la începutul fișierului
/// sau în continuarea unei înregistrări cunoscute.
///
/// Reguli: fiecare `prev_hash` = hash-ul înregistrării anterioare; o înregistrare `Boot` cu
/// `seq = 1` deschide o pornire nouă și trebuie legată prin [`genesis`]; un salt de `seq`
/// e permis doar dacă lipsa e declarată ulterior, în aceeași pornire, de o înregistrare `Gap`
/// a kernelului (`args = [prima, ultima]`). Salturile succesive încă nedeclarate se unesc într-un
/// singur interval, pe care declarația trebuie să-l acopere integral.
pub fn verify(data: &[u8], start: Start) -> Result<Verified, Break> {
    match verify_with(data, start, None)? {
        (v, None) => Ok(v),
        (_, Some((from, to, _))) => Err(Break::UndeclaredGap { from, to }),
    }
}

/// Golul încă nedeclarat: (prima, ultima, câte lipsesc efectiv).
pub type PendingGap = (u64, u64, u64);

/// Ca [`verify`], pentru loturi succesive (copia pe disc): golul nedeclarat la sfârșitul
/// lotului nu e o eroare, ci se întoarce, iar lotul următor îl primește în `pending`.
/// Verificarea întregului fișier ([`verify`]) rămâne strictă: un gol nedeclarat până la capăt
/// e o ruptură.
pub fn verify_with(
    data: &[u8],
    start: Start,
    pending: Option<PendingGap>,
) -> Result<(Verified, Option<PendingGap>), Break> {
    let (mut head, mut last, base) = match start {
        Start::File(b) => (None, (0u64, 0u64), b),
        Start::After(h, s) => (Some(h), (0, s), [0; 32]),
    };
    let mut boots = 0;
    let mut pending: Option<PendingGap> = pending;
    let mut declared = 0u64;
    let n = data.len() / RECORD_SIZE;
    for i in 0..n {
        let raw = &data[i * RECORD_SIZE..(i + 1) * RECORD_SIZE];
        let r = SecRecord::decode(raw).map_err(|_| Break::Invalid { index: i })?;
        if r.kind == EventKind::Boot && r.seq == 1 {
            if let Some((from, to, _)) = pending {
                return Err(Break::UndeclaredGap { from, to });
            }
            let expect = genesis(r.args[0], &head.unwrap_or(base));
            if r.prev_hash != expect {
                return Err(Break::Link {
                    index: i,
                    seq: r.seq,
                });
            }
            boots += 1;
            last = (r.args[0], 1);
        } else {
            let Some(h) = head else {
                return Err(Break::Link {
                    index: i,
                    seq: r.seq,
                });
            };
            if r.seq == last.1 + 1 {
                if r.prev_hash != h {
                    return Err(Break::Link {
                        index: i,
                        seq: r.seq,
                    });
                }
            } else if r.seq > last.1 + 1 {
                // Înregistrări lipsă: legătura nu se poate verifica; golul trebuie declarat.
                let missing = r.seq - last.1 - 1;
                pending = Some(match pending {
                    Some((from, _, n)) => (from, r.seq - 1, n + missing),
                    None => (last.1 + 1, r.seq - 1, missing),
                });
            } else {
                return Err(Break::Sequence {
                    index: i,
                    seq: r.seq,
                });
            }
            if r.kind == EventKind::Gap
                && let Some((from, to, n)) = pending
                && r.args[0] <= from
                && r.args[1] >= to
            {
                declared += n;
                pending = None;
            }
            last.1 = r.seq;
        }
        head = Some(record_hash(raw));
    }
    if !data.len().is_multiple_of(RECORD_SIZE) {
        return Err(Break::Invalid { index: n });
    }
    Ok((
        Verified {
            records: n,
            boots,
            last,
            head: head.unwrap_or([0; 32]),
            declared_gaps: declared,
        },
        pending,
    ))
}

/// Compară o copie cu un sigiliu extern (`pornire`, `seq`, hash): înregistrarea sigilată
/// trebuie să existe și să aibă exact acel hash.
pub fn check_seal(data: &[u8], boot: u64, seq: u64, hash: &[u8; 32]) -> Result<(), Break> {
    let mut cur_boot = 0;
    let mut last = 0;
    for raw in data.as_chunks::<RECORD_SIZE>().0 {
        let r = SecRecord::decode(raw).map_err(|_| Break::Seal { seq })?;
        if r.kind == EventKind::Boot && r.seq == 1 {
            cur_boot = r.args[0];
        }
        if cur_boot == boot {
            last = r.seq;
            if r.seq == seq {
                return if &record_hash(raw) == hash {
                    Ok(())
                } else {
                    Err(Break::Seal { seq })
                };
            }
        }
    }
    Err(Break::Truncated { seq, last })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use djenner_abi::secev::Severity;

    fn boot_records(chain: &mut Chain, n: usize, out: &mut Vec<u8>) {
        let mut b = SecRecord::new(EventKind::Boot, Severity::Info, 0, 0, "pornire")
            .with_args([chain.boot, 0, 0, 0]);
        out.extend_from_slice(&chain.append(&mut b));
        for i in 1..n {
            let mut r = SecRecord::new(EventKind::CapDenied, Severity::Low, i as u32, 0, "x");
            out.extend_from_slice(&chain.append(&mut r));
        }
    }

    fn two_boots() -> (Vec<u8>, Chain) {
        let mut v = Vec::new();
        let mut c1 = Chain::new(1, &[0; 32]);
        boot_records(&mut c1, 5, &mut v);
        let mut c2 = Chain::new(2, &c1.head);
        boot_records(&mut c2, 4, &mut v);
        (v, c2)
    }

    #[test]
    fn lantul_corect_se_verifica_peste_porniri() {
        let (v, c2) = two_boots();
        let ok = verify(&v, Start::File([0; 32])).unwrap();
        assert_eq!((ok.records, ok.boots, ok.last), (9, 2, (2, 4)));
        assert_eq!(ok.head, c2.head);
        assert_eq!(check_seal(&v, 2, 4, &c2.head), Ok(()));
    }

    #[test]
    fn orice_octet_modificat_e_detectat_la_inregistrarea_exacta() {
        let (v, _) = two_boots();
        for i in 0..v.len() {
            let mut t = v.clone();
            t[i] ^= 0x01;
            let r = verify(&t, Start::File([0; 32]));
            let rec = i / RECORD_SIZE;
            // Ultima înregistrare: modificarea ei e vizibilă doar față de un sigiliu.
            if rec == 8 && i % RECORD_SIZE < 128 {
                continue;
            }
            assert!(
                r.is_err(),
                "octetul {i} (înregistrarea {rec}) nu a fost detectat"
            );
        }
    }

    #[test]
    fn modificarea_ultimei_inregistrari_e_prinsa_de_sigiliu() {
        let (mut v, c2) = two_boots();
        let off = v.len() - RECORD_SIZE + 66;
        v[off] ^= 1;
        assert!(
            verify(&v, Start::File([0; 32])).is_ok(),
            "fără sigiliu nu se poate detecta"
        );
        assert_eq!(check_seal(&v, 2, 4, &c2.head), Err(Break::Seal { seq: 4 }));
    }

    #[test]
    fn stergerea_inversarea_trunchierea_sunt_detectate() {
        let (v, c2) = two_boots();
        // Ștergerea unei înregistrări din mijloc (salt de seq, fără Gap).
        let mut t = v.clone();
        t.drain(2 * RECORD_SIZE..3 * RECORD_SIZE);
        assert!(matches!(
            verify(&t, Start::File([0; 32])),
            Err(Break::UndeclaredGap { .. })
        ));
        // Inversarea a două înregistrări.
        let mut t = v.clone();
        let a: Vec<u8> = t[RECORD_SIZE..2 * RECORD_SIZE].to_vec();
        let b: Vec<u8> = t[2 * RECORD_SIZE..3 * RECORD_SIZE].to_vec();
        t[RECORD_SIZE..2 * RECORD_SIZE].copy_from_slice(&b);
        t[2 * RECORD_SIZE..3 * RECORD_SIZE].copy_from_slice(&a);
        assert!(verify(&t, Start::File([0; 32])).is_err());
        // Trunchierea finală: lanțul rămas e valid, dar sigiliul o prinde.
        let t = &v[..v.len() - 2 * RECORD_SIZE];
        assert!(verify(t, Start::File([0; 32])).is_ok());
        assert_eq!(
            check_seal(t, 2, 4, &c2.head),
            Err(Break::Truncated { seq: 4, last: 2 })
        );
        // O pornire scoasă cu totul: legătura dintre porniri se rupe.
        let t = [&v[..0], &v[5 * RECORD_SIZE..]].concat();
        assert!(verify(&t, Start::File([0; 32])).is_err());
        // Bucată incompletă.
        assert!(verify(&v[..v.len() - 1], Start::File([0; 32])).is_err());
    }

    #[test]
    fn golul_declarat_de_kernel_e_acceptat() {
        let mut c = Chain::new(1, &[0; 32]);
        let mut v = Vec::new();
        boot_records(&mut c, 3, &mut v);
        // Înregistrările 4 și 5 există în lanț, dar nu ajung pe disc.
        for _ in 0..2 {
            let mut r = SecRecord::new(EventKind::Finding, Severity::Info, 0, 0, "pierdut");
            c.append(&mut r);
        }
        let mut r = SecRecord::new(EventKind::CapDenied, Severity::Low, 0, 0, "după");
        v.extend_from_slice(&c.append(&mut r));
        assert_eq!(
            verify(&v, Start::File([0; 32])),
            Err(Break::UndeclaredGap { from: 4, to: 5 })
        );
        let mut g =
            SecRecord::new(EventKind::Gap, Severity::Medium, 0, 0, "gol").with_args([4, 5, 0, 0]);
        v.extend_from_slice(&c.append(&mut g));
        let ok = verify(&v, Start::File([0; 32])).unwrap();
        assert_eq!(ok.declared_gaps, 2);
        // Verificarea pe loturi: continuarea după o înregistrare cunoscută.
        let (w, _) = two_boots();
        let h = verify(&w[..2 * RECORD_SIZE], Start::File([0; 32]))
            .unwrap()
            .head;
        assert!(verify(&w[2 * RECORD_SIZE..], Start::After(h, 2)).is_ok());
        assert!(verify(&w[2 * RECORD_SIZE..], Start::After([7; 32], 2)).is_err());
        // Segment rotit: începutul fișierului se leagă de capătul segmentului anterior.
        let mut c2 = Chain::new(2, &c.head);
        let mut nv = Vec::new();
        boot_records(&mut c2, 2, &mut nv);
        assert!(verify(&nv, Start::File(c.head)).is_ok());
        assert!(verify(&nv, Start::File([0; 32])).is_err());
    }

    #[test]
    fn golul_declarat_in_alt_lot_si_golurile_succesive() {
        // Pe disc ajung: 1–3, (4–5 lipsă), 6, (7 lipsă), 8, apoi declarația cumulativă [4, 7].
        let mut c = Chain::new(1, &[0; 32]);
        let mut v = Vec::new();
        boot_records(&mut c, 3, &mut v);
        let lost = |c: &mut Chain| {
            let mut r = SecRecord::new(EventKind::Finding, Severity::Info, 0, 0, "pierdut");
            c.append(&mut r);
        };
        lost(&mut c);
        lost(&mut c);
        let mut r = SecRecord::new(EventKind::CapDenied, Severity::Low, 0, 0, "6");
        v.extend_from_slice(&c.append(&mut r));
        lost(&mut c);
        let mut r = SecRecord::new(EventKind::CapDenied, Severity::Low, 0, 0, "8");
        v.extend_from_slice(&c.append(&mut r));
        let split = v.len();
        let mut g =
            SecRecord::new(EventKind::Gap, Severity::Medium, 0, 0, "gol").with_args([4, 7, 0, 0]);
        v.extend_from_slice(&c.append(&mut g));
        // Fișierul întreg: golurile unite (4–7, 3 lipsă) sunt acoperite de declarație.
        assert_eq!(verify(&v, Start::File([0; 32])).unwrap().declared_gaps, 3);
        // Pe loturi: primul lot lasă golul în așteptare, al doilea îl declară.
        let (a, p) = verify_with(&v[..split], Start::File([0; 32]), None).unwrap();
        assert_eq!(p, Some((4, 7, 3)));
        assert_eq!(
            verify(&v[..split], Start::File([0; 32])),
            Err(Break::UndeclaredGap { from: 4, to: 7 })
        );
        let (b, p) = verify_with(&v[split..], Start::After(a.head, a.last.1), p).unwrap();
        assert_eq!((p, b.declared_gaps), (None, 3));
        // O declarație care nu acoperă primul gol nu e acceptată.
        let mut c = Chain::new(1, &[0; 32]);
        let mut v = Vec::new();
        boot_records(&mut c, 3, &mut v);
        lost(&mut c);
        let mut r = SecRecord::new(EventKind::CapDenied, Severity::Low, 0, 0, "5");
        v.extend_from_slice(&c.append(&mut r));
        lost(&mut c);
        let mut g =
            SecRecord::new(EventKind::Gap, Severity::Medium, 0, 0, "gol").with_args([6, 6, 0, 0]);
        v.extend_from_slice(&c.append(&mut g));
        assert_eq!(
            verify(&v, Start::File([0; 32])),
            Err(Break::UndeclaredGap { from: 4, to: 6 })
        );
    }
}
