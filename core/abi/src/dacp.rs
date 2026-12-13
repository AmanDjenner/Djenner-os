//! DACP — DJENNER Agent Communication Protocol (ADR-0011).
//!
//! Mesaje binare între agenți, independente de limba naturală a modelului. Identitatea
//! expeditorului este PID-ul pus de kernel în antetul IPC (nu un câmp al mesajului), iar
//! mandatul destinatarului e garantat de kernel la `ProcessCreate`: un sub-agent nu poate
//! avea mai multe drepturi decât părintele.

use crate::error::ErrorCode;
use crate::ipc::label::SERVICE_BASE;

/// Eticheta IPC a mesajelor DACP.
pub const LABEL: u32 = SERVICE_BASE + 0x40;
/// Versiunea protocolului.
pub const VERSION: u8 = 1;

/// Tipul unui mesaj DACP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// „Cine ești și ce poți face?” (răspuns: `RESULT` cu acțiunile permise).
    Discover = 1,
    /// O sarcină: acțiunea și argumentul ei.
    Task = 2,
    /// Rezultatul unei sarcini.
    Result = 3,
    /// Cerere de colaborare (destinatarul poate refuza).
    Collab = 4,
    /// Delegarea unei sub-sarcini către un sub-agent.
    Delegate = 5,
}

impl Kind {
    /// Conversie din octet.
    pub const fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Discover,
            2 => Self::Task,
            3 => Self::Result,
            4 => Self::Collab,
            5 => Self::Delegate,
            _ => return None,
        })
    }
}

/// Antetul unui mesaj DACP (8 octeți), urmat de `len` octeți de conținut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Tipul mesajului.
    pub kind: Kind,
    /// Identificatorul sarcinii (corelează `TASK` cu `RESULT`).
    pub task: u32,
    /// Pentru `RESULT`: 0 = reușită, altfel codul `ErrorCode` al kernelului.
    pub status: u8,
    /// Lungimea conținutului.
    pub len: u8,
}

impl Header {
    /// Dimensiunea codificată.
    pub const SIZE: usize = 8;

    /// Codificare: `versiune, tip, stare, lungime, sarcină:u32`.
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let t = self.task.to_le_bytes();
        [
            VERSION,
            self.kind as u8,
            self.status,
            self.len,
            t[0],
            t[1],
            t[2],
            t[3],
        ]
    }

    /// Decodificare cu validare (versiune, tip, lungime față de buffer).
    pub fn decode(b: &[u8]) -> Result<Self, ErrorCode> {
        if b.len() < Self::SIZE || b[0] != VERSION {
            return Err(ErrorCode::InvalidArgument);
        }
        let kind = Kind::from_u8(b[1]).ok_or(ErrorCode::InvalidArgument)?;
        let h = Self {
            kind,
            task: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            status: b[2],
            len: b[3],
        };
        if b.len() < Self::SIZE + usize::from(h.len) {
            return Err(ErrorCode::InvalidArgument);
        }
        Ok(h)
    }
}

/// Conținutul maxim al unui mesaj (lungimea e un octet).
pub const MAX_CONTENT: usize = 255;

/// Codifică un mesaj complet (antet + conținut, trunchiat la [`MAX_CONTENT`] la o limită
/// de caracter UTF-8) în `out`; întoarce lungimea.
pub fn encode(kind: Kind, task: u32, status: u8, content: &str, out: &mut [u8]) -> usize {
    let mut n = content.len().min(MAX_CONTENT);
    while !content.is_char_boundary(n) {
        n -= 1;
    }
    let n = n.min(out.len().saturating_sub(Header::SIZE));
    let h = Header {
        kind,
        task,
        status,
        len: n as u8,
    };
    out[..Header::SIZE].copy_from_slice(&h.encode());
    out[Header::SIZE..Header::SIZE + n].copy_from_slice(&content.as_bytes()[..n]);
    Header::SIZE + n
}

/// Un mesaj decodificat: antetul și conținutul (text UTF-8).
pub fn decode(b: &[u8]) -> Result<(Header, &str), ErrorCode> {
    let h = Header::decode(b)?;
    let c = &b[Header::SIZE..Header::SIZE + usize::from(h.len)];
    let text = core::str::from_utf8(c).map_err(|_| ErrorCode::InvalidArgument)?;
    Ok((h, text))
}

/// Valoarea cheii `key` dintr-un conținut `cheie=valoare;cheie=valoare` (răspunsul
/// la `Discover`).
pub fn field<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    content
        .split(';')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn antet_round_trip_si_validare() {
        let h = Header {
            kind: Kind::Delegate,
            task: 7,
            status: 0,
            len: 3,
        };
        let mut b = [0u8; 11];
        b[..8].copy_from_slice(&h.encode());
        assert_eq!(Header::decode(&b), Ok(h));
        assert!(Header::decode(&b[..10]).is_err()); // conținut trunchiat
        let mut bad = b;
        bad[0] = 9;
        assert!(Header::decode(&bad).is_err()); // versiune necunoscută
        bad = b;
        bad[1] = 0;
        assert!(Header::decode(&bad).is_err()); // tip necunoscut
        for v in 1..=5 {
            assert_eq!(Kind::from_u8(v).map(|k| k as u8), Some(v));
        }
    }

    #[test]
    fn mesaj_complet_si_campuri() {
        let mut out = [0u8; 300];
        let n = encode(Kind::Result, 9, 0, "actiuni=mandat,memorie;mib=2", &mut out);
        let (h, c) = decode(&out[..n]).unwrap();
        assert_eq!((h.kind, h.task, h.status), (Kind::Result, 9, 0));
        assert_eq!(field(c, "mib"), Some("2"));
        assert_eq!(field(c, "actiuni"), Some("mandat,memorie"));
        assert_eq!(field(c, "lipsa"), None);
        // Conținut prea lung: trunchiat la 255 de octeți, la o limită de caracter.
        let long = "ă".repeat(200);
        let n = encode(Kind::Task, 1, 0, &long, &mut out);
        let (h, c) = decode(&out[..n]).unwrap();
        assert!(usize::from(h.len) <= MAX_CONTENT && c.chars().all(|x| x == 'ă'));
        // UTF-8 invalid în conținut: refuzat.
        let mut bad = out;
        bad[Header::SIZE] = 0xFF;
        assert!(decode(&bad[..n]).is_err());
    }
}
