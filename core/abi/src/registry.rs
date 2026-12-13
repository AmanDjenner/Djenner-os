//! Protocolul registrului agenților (`registru`, ADR-0016 §3).
//!
//! Sursa adevărului este kernelul: doar mesajele cu expeditorul 0 pot înregistra, actualiza sau
//! elimina un agent (`AGENT_UP`, `AGENT_STATE`, `AGENT_DOWN`, `USAGE`). Un agent poate afla doar
//! propria identitate (`WHOAMI`) și agenții activi (`DISCOVER`). Gateway-ul AI (PID comunicat
//! de kernel) poate raporta consumul AI (`AI_USAGE`). Orice altă scriere e refuzată.

use crate::error::{AbiResult, ErrorCode};
use crate::ipc::label::SERVICE_BASE;

/// Doar kernelul: un agent nou — [`AgentRecord`] codificat.
pub const AGENT_UP: u32 = SERVICE_BASE + 0x60;
/// Doar kernelul: `pid:u32 stare:u8`.
pub const AGENT_STATE: u32 = SERVICE_BASE + 0x61;
/// Doar kernelul: `pid:u32` + motivul (text).
pub const AGENT_DOWN: u32 = SERVICE_BASE + 0x62;
/// Identitatea expeditorului, așa cum o vede sistemul → [`AgentRecord`].
pub const WHOAMI: u32 = SERVICE_BASE + 0x63;
/// Agenții activi → `n:u8` + [`AgentRecord`] × n (fără consumul altor agenți).
pub const DISCOVER: u32 = SERVICE_BASE + 0x64;
/// Lista completă, text (consola).
pub const LIST: u32 = SERVICE_BASE + 0x65;
/// Un agent după PID: `pid:u32` → [`AgentRecord`] (inclusiv agenți opriți).
pub const GET: u32 = SERVICE_BASE + 0x66;
/// Doar kernelul: consumul măsurat, repetat `pid:u32 pagini:u32 tick-uri:u64`.
pub const USAGE: u32 = SERVICE_BASE + 0x67;
/// Doar gateway-ul AI: `pid:u32 cereri:u32 erori:u32 tokeni:u64 ms:u64` (totaluri).
pub const AI_USAGE: u32 = SERVICE_BASE + 0x68;
/// Doar kernelul: `pid_gateway:u32`.
pub const CONFIG: u32 = SERVICE_BASE + 0x69;
/// Încercare de înregistrare de către un agent: refuzată întotdeauna (exemplu de scriere
/// neautorizată; păstrată ca etichetă ca refuzul să fie explicit și jurnalizat).
pub const REGISTER: u32 = SERVICE_BASE + 0x6A;

/// Starea unui agent.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentState {
    /// Rulează.
    Running = 1,
    /// Suspendat (pauză din consolă).
    Paused = 2,
    /// În carantină (aparare / consolă).
    Quarantined = 3,
    /// Încheiat.
    Stopped = 4,
}

impl AgentState {
    /// Conversie.
    pub const fn from_raw(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Running,
            2 => Self::Paused,
            3 => Self::Quarantined,
            4 => Self::Stopped,
            _ => return None,
        })
    }
    /// Numele în română.
    pub const fn name_ro(self) -> &'static str {
        match self {
            Self::Running => "rulează",
            Self::Paused => "suspendat",
            Self::Quarantined => "carantină",
            Self::Stopped => "oprit",
        }
    }
}

/// Un agent, așa cum îl descrie sistemul.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentRecord<'a> {
    /// PID-ul (unic, monoton) — identitatea de execuție.
    pub pid: u32,
    /// Procesul părinte (0 = pornit din consolă).
    pub parent: u32,
    /// Mandatul.
    pub mandate: u64,
    /// Mandatul părinte (0 = niciunul).
    pub parent_mandate: u64,
    /// Starea.
    pub state: AgentState,
    /// Nodul (0 = local).
    pub node: u16,
    /// Domeniile mandatului (bit = valoarea `Domain`).
    pub domains: u32,
    /// Pagini de memorie folosite.
    pub mem_pages: u32,
    /// Tick-uri de procesor consumate.
    pub cpu_ticks: u64,
    /// Momentul pornirii (ns).
    pub started_ns: u64,
    /// Cereri AI (raportate de gateway).
    pub ai_requests: u32,
    /// Tokeni AI (raportați de gateway).
    pub ai_tokens: u64,
    /// Programul.
    pub program: &'a str,
    /// Numele mandatului.
    pub mandate_name: &'a str,
    /// Spațiul de stocare (`agent/<nume>`, gol dacă nu are).
    pub namespace: &'a str,
}

const FIXED: usize = 4 + 4 + 8 + 8 + 1 + 2 + 4 + 4 + 8 + 8 + 4 + 8;

impl<'a> AgentRecord<'a> {
    /// Adaugă înregistrarea la `out[*at..]`.
    pub fn encode(&self, out: &mut [u8], at: &mut usize) -> AbiResult<()> {
        let strs = [self.program, self.mandate_name, self.namespace];
        let need = FIXED + strs.iter().map(|s| 1 + s.len()).sum::<usize>();
        if strs.iter().any(|s| s.len() > 255) {
            return Err(ErrorCode::InvalidArgument);
        }
        if out.len() < *at + need {
            return Err(ErrorCode::MessageTooLarge);
        }
        let b = &mut out[*at..];
        let mut o = 0;
        let mut put = |x: &[u8]| {
            b[o..o + x.len()].copy_from_slice(x);
            o += x.len();
        };
        put(&self.pid.to_le_bytes());
        put(&self.parent.to_le_bytes());
        put(&self.mandate.to_le_bytes());
        put(&self.parent_mandate.to_le_bytes());
        put(&[self.state as u8]);
        put(&self.node.to_le_bytes());
        put(&self.domains.to_le_bytes());
        put(&self.mem_pages.to_le_bytes());
        put(&self.cpu_ticks.to_le_bytes());
        put(&self.started_ns.to_le_bytes());
        put(&self.ai_requests.to_le_bytes());
        put(&self.ai_tokens.to_le_bytes());
        for s in strs {
            put(&[s.len() as u8]);
            put(s.as_bytes());
        }
        *at += need;
        Ok(())
    }

    /// Decodifică o înregistrare de la `b[*at..]`.
    pub fn decode(b: &'a [u8], at: &mut usize) -> AbiResult<Self> {
        let r = b.get(*at..).ok_or(ErrorCode::InvalidArgument)?;
        if r.len() < FIXED {
            return Err(ErrorCode::InvalidArgument);
        }
        let u32_at = |o: usize| u32::from_le_bytes([r[o], r[o + 1], r[o + 2], r[o + 3]]);
        let u64_at = |o: usize| {
            let mut x = [0u8; 8];
            x.copy_from_slice(&r[o..o + 8]);
            u64::from_le_bytes(x)
        };
        let state = AgentState::from_raw(r[24]).ok_or(ErrorCode::InvalidArgument)?;
        let mut o = FIXED;
        let mut text = || -> AbiResult<&'a str> {
            let n = *r.get(o).ok_or(ErrorCode::InvalidArgument)? as usize;
            let s = r.get(o + 1..o + 1 + n).ok_or(ErrorCode::InvalidArgument)?;
            o += 1 + n;
            core::str::from_utf8(s).map_err(|_| ErrorCode::InvalidArgument)
        };
        let (program, mandate_name, namespace) = (text()?, text()?, text()?);
        let rec = AgentRecord {
            pid: u32_at(0),
            parent: u32_at(4),
            mandate: u64_at(8),
            parent_mandate: u64_at(16),
            state,
            node: u16::from_le_bytes([r[25], r[26]]),
            domains: u32_at(27),
            mem_pages: u32_at(31),
            cpu_ticks: u64_at(35),
            started_ns: u64_at(43),
            ai_requests: u32_at(51),
            ai_tokens: u64_at(55),
            program,
            mandate_name,
            namespace,
        };
        *at += o;
        Ok(rec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> AgentRecord<'static> {
        AgentRecord {
            pid: 42,
            parent: 7,
            mandate: 3,
            parent_mandate: 1,
            state: AgentState::Running,
            node: 0,
            domains: 1 << 4 | 1,
            mem_pages: 512,
            cpu_ticks: 99,
            started_ns: 1_000,
            ai_requests: 2,
            ai_tokens: 300,
            program: "agent_ai",
            mandate_name: "analiză-rețea",
            namespace: "agent/analiza-retea",
        }
    }

    #[test]
    fn inregistrarea_face_round_trip_si_se_inlantuie() {
        let mut b = [0u8; 512];
        let mut at = 0;
        sample().encode(&mut b, &mut at).unwrap();
        let mut second = sample();
        second.pid = 43;
        second.state = AgentState::Quarantined;
        second.encode(&mut b, &mut at).unwrap();
        let mut r = 0;
        assert_eq!(AgentRecord::decode(&b[..at], &mut r), Ok(sample()));
        assert_eq!(AgentRecord::decode(&b[..at], &mut r), Ok(second));
        assert_eq!(r, at);
    }

    #[test]
    fn date_invalide_sunt_respinse() {
        let mut b = [0u8; 512];
        let mut at = 0;
        sample().encode(&mut b, &mut at).unwrap();
        let mut bad = b;
        bad[24] = 9; // stare
        assert!(AgentRecord::decode(&bad[..at], &mut 0).is_err());
        assert!(AgentRecord::decode(&b[..at - 1], &mut 0).is_err()); // trunchiat
        assert!(AgentRecord::decode(&b[..10], &mut 0).is_err());
        let mut small = [0u8; 20];
        assert_eq!(
            sample().encode(&mut small, &mut 0),
            Err(ErrorCode::MessageTooLarge)
        );
        let labels = [
            AGENT_UP,
            AGENT_STATE,
            AGENT_DOWN,
            WHOAMI,
            DISCOVER,
            LIST,
            GET,
            USAGE,
            AI_USAGE,
            CONFIG,
            REGISTER,
        ];
        for (i, a) in labels.iter().enumerate() {
            assert!(labels[i + 1..].iter().all(|x| x != a));
        }
    }
}
