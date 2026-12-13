//! Protocolul managerului de resurse (`resurse`, ADR-0016 §4) și pregătirea identității
//! nodurilor pentru v0.6.
//!
//! Rezervările agenților (`PLACE`, `RELEASE`) și modificarea nodurilor (`NODE_ADD`,
//! `NODE_REMOVE`) vin doar de la kernel (expeditor 0). Tichetele de inferență (`ACQUIRE`,
//! `DONE`, `NODE_DOWN`) vin doar de la gateway-ul AI (PID comunicat de kernel prin `CONFIG`).

use crate::error::{AbiResult, ErrorCode};
use crate::ipc::label::SERVICE_BASE;

/// Doar kernelul: `pid:u32 mandat:u64 ram_mib:u32 cpu:u16` → `nod:u16`, sau eroare (text).
pub const PLACE: u32 = SERVICE_BASE + 0x70;
/// Doar kernelul: `pid:u32` (fără răspuns).
pub const RELEASE: u32 = SERVICE_BASE + 0x71;
/// Doar gateway-ul: `preferat:u8 (0 = oricare) obligatoriu:u8 n:u8 noduri_excluse:[u16; n]`
/// → [`Ticket`] codificat, sau eroare (text).
pub const ACQUIRE: u32 = SERVICE_BASE + 0x72;
/// Doar gateway-ul: `tichet:u32 reușit:u8 ms:u32 tokeni:u32` (fără răspuns).
pub const DONE: u32 = SERVICE_BASE + 0x73;
/// Doar gateway-ul: `nod:u16` — nodul nu răspunde (scos temporar din rutare).
pub const NODE_DOWN: u32 = SERVICE_BASE + 0x74;
/// Doar kernelul: `roluri:u8 backend:u8 sloturi:u16 port:u16 n:u8 gazdă n:u8 nume`.
pub const NODE_ADD: u32 = SERVICE_BASE + 0x75;
/// Doar kernelul: `nod:u16`.
pub const NODE_REMOVE: u32 = SERVICE_BASE + 0x76;
/// Tabelul nodurilor și al rezervărilor (text, consola).
pub const NODES: u32 = SERVICE_BASE + 0x77;
/// Doar kernelul: `pid_gateway:u32 ram_total_mib:u32 stocare_mib:u32`.
pub const CONFIG: u32 = SERVICE_BASE + 0x78;
/// Lista punctelor de inferență (pentru `retea`, prin kernel): `n:u8` + (`port:u16 n:u8 gazdă`) × n.
pub const ENDPOINTS: u32 = SERVICE_BASE + 0x79;
/// Doar gateway-ul: `nod:u16` — nodul răspunde din nou (ex. după `ai model`).
pub const NODE_UP: u32 = SERVICE_BASE + 0x7A;

/// Primul octet al unui refuz `ACQUIRE` (urmat de explicația în română).
pub mod acquire_error {
    /// Backend-ul obligatoriu nu există pe niciun nod.
    pub const REQUIRED_UNAVAILABLE: u8 = 1;
    /// Toate nodurile potrivite sunt ocupate (se poate reîncerca).
    pub const BUSY: u8 = 2;
    /// Niciun nod de inferență utilizabil (căzute sau excluse).
    pub const NONE: u8 = 3;
    /// Alt motiv (neconfigurat, cerere invalidă).
    pub const OTHER: u8 = 4;
}

/// Rolurile unui nod (mască de biți; HYBRID_AI_CLOUD.md).
pub mod role {
    /// Nod de agenți: rulează procese sub mandat.
    pub const AGENT: u8 = 1;
    /// Nod de inferență: servește cereri `AIRequest`.
    pub const INFERENCE: u8 = 2;
    /// Nod de control și stocare: planul de control, jurnalele, datele persistente.
    pub const CONTROL_STORAGE: u8 = 4;
}

/// Un tichet de inferență: unde merge cererea.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket<'a> {
    /// Numărul tichetului.
    pub id: u32,
    /// Nodul.
    pub node: u16,
    /// Backend-ul (`BackendKind`).
    pub backend: u8,
    /// Backend-ul preferat lipsea: s-a ales CPU.
    pub fallback: bool,
    /// Portul punctului de inferență.
    pub port: u16,
    /// Gazda.
    pub host: &'a str,
    /// Numele nodului.
    pub name: &'a str,
}

impl<'a> Ticket<'a> {
    /// Codificare.
    pub fn encode(&self, out: &mut [u8]) -> AbiResult<usize> {
        let need = 4 + 2 + 1 + 1 + 2 + 2 + self.host.len() + self.name.len();
        if self.host.len() > 255 || self.name.len() > 255 {
            return Err(ErrorCode::InvalidArgument);
        }
        if out.len() < need {
            return Err(ErrorCode::MessageTooLarge);
        }
        out[0..4].copy_from_slice(&self.id.to_le_bytes());
        out[4..6].copy_from_slice(&self.node.to_le_bytes());
        out[6] = self.backend;
        out[7] = u8::from(self.fallback);
        out[8..10].copy_from_slice(&self.port.to_le_bytes());
        out[10] = self.host.len() as u8;
        out[11..11 + self.host.len()].copy_from_slice(self.host.as_bytes());
        let o = 11 + self.host.len();
        out[o] = self.name.len() as u8;
        out[o + 1..o + 1 + self.name.len()].copy_from_slice(self.name.as_bytes());
        Ok(need)
    }

    /// Decodificare.
    pub fn decode(b: &'a [u8]) -> AbiResult<Self> {
        if b.len() < 12 || b[7] > 1 {
            return Err(ErrorCode::InvalidArgument);
        }
        let hl = b[10] as usize;
        let host = b.get(11..11 + hl).ok_or(ErrorCode::InvalidArgument)?;
        let nl = *b.get(11 + hl).ok_or(ErrorCode::InvalidArgument)? as usize;
        let name = b
            .get(12 + hl..12 + hl + nl)
            .ok_or(ErrorCode::InvalidArgument)?;
        Ok(Ticket {
            id: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            node: u16::from_le_bytes([b[4], b[5]]),
            backend: b[6],
            fallback: b[7] == 1,
            port: u16::from_le_bytes([b[8], b[9]]),
            host: core::str::from_utf8(host).map_err(|_| ErrorCode::InvalidArgument)?,
            name: core::str::from_utf8(name).map_err(|_| ErrorCode::InvalidArgument)?,
        })
    }
}

/// Identitatea unui nod — **pregătire v0.6** (recenzia ADR, P4): doar formatul. În v0.5
/// nu există chei, înrolare sau verificare: `verified` e mereu `false` pentru nodurile la
/// distanță, iar comunicarea cu ele **nu** este considerată securizată.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeIdentity<'a> {
    /// Identificatorul nodului în registru.
    pub node: u16,
    /// Numele.
    pub name: &'a str,
    /// Rolurile ([`role`]).
    pub roles: u8,
    /// Amprenta cheii publice (zero = nicio cheie; algoritmul se decide în v0.6).
    pub key_fingerprint: [u8; 32],
    /// Identitatea a fost verificată criptografic.
    pub verified: bool,
}

impl NodeIdentity<'_> {
    /// Un nod fără cheie nu poate fi verificat.
    pub fn trustworthy(&self) -> bool {
        self.verified && self.key_fingerprint != [0; 32]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tichetul_face_round_trip() {
        let t = Ticket {
            id: 9,
            node: 2,
            backend: 1,
            fallback: true,
            port: 8080,
            host: "10.0.2.100",
            name: "llm",
        };
        let mut b = [0u8; 64];
        let n = t.encode(&mut b).unwrap();
        assert_eq!(Ticket::decode(&b[..n]), Ok(t));
        assert!(Ticket::decode(&b[..n - 1]).is_err());
        let mut bad = b;
        bad[7] = 2;
        assert!(Ticket::decode(&bad[..n]).is_err());
        assert_eq!(t.encode(&mut [0u8; 8]), Err(ErrorCode::MessageTooLarge));
    }

    #[test]
    fn un_nod_fara_cheie_verificata_nu_e_de_incredere() {
        let mut id = NodeIdentity {
            node: 1,
            name: "llm",
            roles: role::INFERENCE,
            key_fingerprint: [0; 32],
            verified: true,
        };
        assert!(!id.trustworthy());
        id.key_fingerprint = [1; 32];
        id.verified = false;
        assert!(!id.trustworthy());
        let labels = [
            PLACE,
            RELEASE,
            ACQUIRE,
            DONE,
            NODE_DOWN,
            NODE_ADD,
            NODE_REMOVE,
            NODES,
            CONFIG,
            ENDPOINTS,
            NODE_UP,
        ];
        for (i, a) in labels.iter().enumerate() {
            assert!(labels[i + 1..].iter().all(|x| x != a));
        }
    }
}
