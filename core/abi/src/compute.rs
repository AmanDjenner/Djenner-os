//! Abstracția de calcul AI (ADR-0015): `ComputeBackend` descris ca date ([`BackendInfo`]),
//! cererea și răspunsul de inferență ([`AIRequest`], [`AIResponse`]) independente de
//! motorul de inferență (llama.cpp, vLLM, nativ) și de producătorul hardware.
//!
//! Regula de onestitate: un backend e folosit doar dacă e `Available` **și** `verified`
//! (implementat și testat real). GPU și NPU sunt raportate `NotImplemented` până când
//! există implementare și test real; nu sunt simulate.

use crate::error::{AbiResult, ErrorCode as AbiError};
use crate::ipc::label::SERVICE_BASE;

/// Inferență fără stare: `AIRequest` → `AIResponse` (serviciul `ai`).
pub const INFER: u32 = SERVICE_BASE + 0x25;
/// Backend-urile de calcul cunoscute: listă de [`BackendInfo`] codificate.
pub const BACKENDS: u32 = SERVICE_BASE + 0x26;
/// Streaming (ADR-0016 §2, model „pull”): `AIRequest` → `id:u32`; cererea rulează în
/// gateway, iar textul se ia cu [`INFER_POLL`].
pub const INFER_START: u32 = SERVICE_BASE + 0x27;
/// `id:u32` → `stare:u8` ([`stream`]) + textul nou de la interogarea anterioară; la
/// `FAILED`, textul e explicația. Doar procesul care a pornit cererea o poate citi.
pub const INFER_POLL: u32 = SERVICE_BASE + 0x28;
/// Evidența utilizării gateway-ului (text: totaluri, pe proces, pe nod).
pub const USAGE: u32 = SERVICE_BASE + 0x29;
/// Doar kernelul: termenul implicit al cererilor, `ms:u32` (testele de timeout).
pub const SET_TIMEOUT: u32 = SERVICE_BASE + 0x2A;
/// Doar kernelul (modul fără model, v0.5): `dezactivat:u8`. Dezactivat, gateway-ul refuză
/// explicit orice cerere de inferență sau conversație și nu mai contactează modelul (nici
/// pentru stare); nu simulează niciun răspuns. Detecția și răspunsul deterministe nu depind
/// de el.
pub const DISABLE: u32 = SERVICE_BASE + 0x2B;

/// Stările unei cereri în flux.
pub mod stream {
    /// Generarea continuă.
    pub const RUNNING: u8 = 0;
    /// Gata: textul primit e ultimul.
    pub const DONE: u8 = 1;
    /// Eșuată: textul e explicația.
    pub const FAILED: u8 = 2;
}

/// Versiunea formatului binar.
pub const VERSION: u8 = 1;
/// Mesaje maxime într-o cerere.
pub const MAX_MESSAGES: usize = 16;

/// Tipul de hardware al unui backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum BackendKind {
    /// Procesor (obligatoriu: orice nod are CPU).
    Cpu = 1,
    /// Accelerator grafic (opțional).
    Gpu = 2,
    /// Accelerator neuronal (opțional).
    Npu = 3,
}

impl BackendKind {
    /// Conversie din octet.
    pub const fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Cpu,
            2 => Self::Gpu,
            3 => Self::Npu,
            _ => return None,
        })
    }
    /// Numele afișat.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Cpu => "CPU",
            Self::Gpu => "GPU",
            Self::Npu => "NPU",
        }
    }
}

/// Starea unui backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BackendStatus {
    /// Funcțional acum.
    Available = 1,
    /// Implementat, dar indisponibil acum (ex. nodul nu răspunde).
    Unavailable = 2,
    /// Nu există implementare.
    NotImplemented = 3,
}

impl BackendStatus {
    /// Conversie din octet.
    pub const fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Available,
            2 => Self::Unavailable,
            3 => Self::NotImplemented,
            _ => return None,
        })
    }
    /// Textul în română.
    pub const fn ro(self) -> &'static str {
        match self {
            Self::Available => "disponibil",
            Self::Unavailable => "indisponibil",
            Self::NotImplemented => "neimplementat",
        }
    }
}

/// Unde rulează backend-ul.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Location {
    /// Pe nodul DJENNER local.
    Local = 0,
    /// Pe un nod la distanță (neîncrezător: primește doar cereri fără stare).
    Remote = 1,
}

/// Rolul unui mesaj din cerere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Role {
    /// Instrucțiunile de sistem.
    System = 1,
    /// Utilizatorul / agentul.
    User = 2,
    /// Răspunsuri anterioare ale modelului.
    Assistant = 3,
}

impl Role {
    /// Conversie din octet.
    pub const fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::System,
            2 => Self::User,
            3 => Self::Assistant,
            _ => return None,
        })
    }
    /// Numele din API-urile compatibile OpenAI.
    pub const fn api_name(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
            Self::Assistant => "assistant",
        }
    }
}

/// Modul răspunsului.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    /// Text liber.
    Text = 0,
    /// Un pas JSON conform `crate::ai::step_schema`.
    Step = 1,
}

/// Descrierea unui backend de calcul (`ComputeBackend`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendInfo<'a> {
    /// Hardware-ul.
    pub kind: BackendKind,
    /// Starea.
    pub status: BackendStatus,
    /// Implementarea a fost testată în condiții reale (QEMU / laborator).
    pub verified: bool,
    /// Local sau la distanță.
    pub location: Location,
    /// Furnizorul (ex. `openai-compat-http`, `cpu-nativ`).
    pub provider: &'a str,
    /// Nodul (ex. `local`, `llm`).
    pub node: &'a str,
    /// Detalii (ex. rezultatul autotestului).
    pub detail: &'a str,
}

fn put(out: &mut [u8], at: &mut usize, b: &[u8]) -> AbiResult<()> {
    let end = at.checked_add(b.len()).ok_or(AbiError::MessageTooLarge)?;
    out.get_mut(*at..end)
        .ok_or(AbiError::MessageTooLarge)?
        .copy_from_slice(b);
    *at = end;
    Ok(())
}

fn put_str8(out: &mut [u8], at: &mut usize, s: &str) -> AbiResult<()> {
    let n = u8::try_from(s.len()).map_err(|_| AbiError::MessageTooLarge)?;
    put(out, at, &[n])?;
    put(out, at, s.as_bytes())
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> AbiResult<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(AbiError::InvalidArgument)?;
        let s = self.b.get(self.at..end).ok_or(AbiError::InvalidArgument)?;
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> AbiResult<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> AbiResult<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> AbiResult<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn str_n(&mut self, n: usize) -> AbiResult<&'a str> {
        core::str::from_utf8(self.take(n)?).map_err(|_| AbiError::InvalidArgument)
    }
    fn str8(&mut self) -> AbiResult<&'a str> {
        let n = self.u8()? as usize;
        self.str_n(n)
    }
    fn rest(&mut self) -> AbiResult<&'a str> {
        let n = self.b.len() - self.at;
        self.str_n(n)
    }
}

impl<'a> BackendInfo<'a> {
    /// Codifică la sfârșitul `out[at..]`.
    pub fn encode(&self, out: &mut [u8], at: &mut usize) -> AbiResult<()> {
        put(
            out,
            at,
            &[
                self.kind as u8,
                self.status as u8,
                u8::from(self.verified),
                self.location as u8,
            ],
        )?;
        put_str8(out, at, self.provider)?;
        put_str8(out, at, self.node)?;
        let n = u16::try_from(self.detail.len()).map_err(|_| AbiError::MessageTooLarge)?;
        put(out, at, &n.to_le_bytes())?;
        put(out, at, self.detail.as_bytes())
    }

    /// Decodifică o listă `număr:u8` + înregistrări; apelează `f` pentru fiecare.
    pub fn decode_list(b: &'a [u8], mut f: impl FnMut(BackendInfo<'a>)) -> AbiResult<()> {
        let mut r = Reader { b, at: 0 };
        let n = r.u8()?;
        for _ in 0..n {
            let kind = BackendKind::from_u8(r.u8()?).ok_or(AbiError::InvalidArgument)?;
            let status = BackendStatus::from_u8(r.u8()?).ok_or(AbiError::InvalidArgument)?;
            let verified = r.u8()? != 0;
            let location = if r.u8()? == 0 {
                Location::Local
            } else {
                Location::Remote
            };
            let provider = r.str8()?;
            let node = r.str8()?;
            let dl = r.u16()? as usize;
            let detail = r.str_n(dl)?;
            f(BackendInfo {
                kind,
                status,
                verified,
                location,
                provider,
                node,
                detail,
            });
        }
        if r.at != b.len() {
            return Err(AbiError::InvalidArgument);
        }
        Ok(())
    }

    /// Poate servi cereri acum (disponibil și verificat).
    pub fn usable(&self) -> bool {
        self.status == BackendStatus::Available && self.verified
    }
}

/// Parametrii unei cereri de inferență.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// Text sau pas JSON.
    pub mode: Mode,
    /// Backend-ul preferat (`None` = oricare).
    pub prefer: Option<BackendKind>,
    /// `true` = doar backend-ul preferat; fără el, cererea e refuzată (nu simulată).
    pub required: bool,
    /// Tokeni maximi generați.
    pub max_tokens: u16,
    /// Temperatura × 1000 (fără virgulă mobilă în ABI).
    pub temperature_milli: u16,
    /// Termenul cererii (ms).
    pub deadline_ms: u32,
}

/// Antetul fix al unei cereri.
pub const REQUEST_HEADER: usize = 13;

/// Codifică o cerere: parametrii și mesajele `(rol, text)`.
pub fn encode_request(p: &Params, msgs: &[(Role, &str)], out: &mut [u8]) -> AbiResult<usize> {
    if msgs.is_empty() || msgs.len() > MAX_MESSAGES {
        return Err(AbiError::InvalidArgument);
    }
    let mut at = 0;
    put(
        out,
        &mut at,
        &[
            VERSION,
            p.mode as u8,
            p.prefer.map_or(0, |k| k as u8),
            u8::from(p.required),
        ],
    )?;
    put(out, &mut at, &p.max_tokens.to_le_bytes())?;
    put(out, &mut at, &p.temperature_milli.to_le_bytes())?;
    put(out, &mut at, &p.deadline_ms.to_le_bytes())?;
    put(out, &mut at, &[msgs.len() as u8])?;
    for (role, text) in msgs {
        let n = u16::try_from(text.len()).map_err(|_| AbiError::MessageTooLarge)?;
        put(out, &mut at, &[*role as u8])?;
        put(out, &mut at, &n.to_le_bytes())?;
        put(out, &mut at, text.as_bytes())?;
    }
    Ok(at)
}

/// O cerere decodificată (mesajele rămân în bufferul original).
#[derive(Debug, Clone, Copy)]
pub struct AIRequest<'a> {
    /// Parametrii.
    pub params: Params,
    count: usize,
    body: &'a [u8],
}

impl<'a> AIRequest<'a> {
    /// Decodifică și validează (versiune, valori, UTF-8, lungimi exacte).
    pub fn decode(b: &'a [u8]) -> AbiResult<Self> {
        let mut r = Reader { b, at: 0 };
        if r.u8()? != VERSION {
            return Err(AbiError::InvalidArgument);
        }
        let mode = match r.u8()? {
            0 => Mode::Text,
            1 => Mode::Step,
            _ => return Err(AbiError::InvalidArgument),
        };
        let prefer = match r.u8()? {
            0 => None,
            k => Some(BackendKind::from_u8(k).ok_or(AbiError::InvalidArgument)?),
        };
        let required = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(AbiError::InvalidArgument),
        };
        if required && prefer.is_none() {
            return Err(AbiError::InvalidArgument);
        }
        let max_tokens = r.u16()?;
        let temperature_milli = r.u16()?;
        let deadline_ms = r.u32()?;
        let count = r.u8()? as usize;
        if count == 0 || count > MAX_MESSAGES {
            return Err(AbiError::InvalidArgument);
        }
        let start = r.at;
        for _ in 0..count {
            Role::from_u8(r.u8()?).ok_or(AbiError::InvalidArgument)?;
            let n = r.u16()? as usize;
            r.str_n(n)?;
        }
        if r.at != b.len() {
            return Err(AbiError::InvalidArgument);
        }
        Ok(Self {
            params: Params {
                mode,
                prefer,
                required,
                max_tokens,
                temperature_milli,
                deadline_ms,
            },
            count,
            body: &b[start..],
        })
    }

    /// Mesajele, în ordine.
    pub fn messages(&self) -> impl Iterator<Item = (Role, &'a str)> + 'a {
        let mut r = Reader {
            b: self.body,
            at: 0,
        };
        (0..self.count).map_while(move |_| {
            let role = Role::from_u8(r.u8().ok()?)?;
            let n = r.u16().ok()? as usize;
            Some((role, r.str_n(n).ok()?))
        })
    }
}

/// Rezultatul unei cereri.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Outcome {
    /// Răspuns generat.
    Ok = 0,
    /// Refuzată (ex. „GPU obligatoriu” fără GPU verificat).
    Refused = 1,
    /// Backend-urile au eșuat.
    Failed = 2,
}

/// Răspunsul unei cereri de inferență.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AIResponse<'a> {
    /// Rezultatul.
    pub outcome: Outcome,
    /// Backend-ul care a răspuns (sau cel cerut, la refuz).
    pub backend: BackendKind,
    /// `true` dacă backend-ul preferat lipsea și s-a folosit CPU.
    pub fallback: bool,
    /// Durata (ms).
    pub elapsed_ms: u32,
    /// Furnizorul.
    pub provider: &'a str,
    /// Nodul.
    pub node: &'a str,
    /// Textul generat sau explicația refuzului / erorii.
    pub text: &'a str,
}

impl<'a> AIResponse<'a> {
    /// Codifică în `out`; textul se taie la limita bufferului (la un caracter întreg).
    pub fn encode(&self, out: &mut [u8]) -> AbiResult<usize> {
        let mut at = 0;
        put(
            out,
            &mut at,
            &[
                VERSION,
                self.outcome as u8,
                self.backend as u8,
                u8::from(self.fallback),
            ],
        )?;
        put(out, &mut at, &self.elapsed_ms.to_le_bytes())?;
        put_str8(out, &mut at, self.provider)?;
        put_str8(out, &mut at, self.node)?;
        let room = out.len().saturating_sub(at);
        let mut n = self.text.len().min(room);
        while !self.text.is_char_boundary(n) {
            n -= 1;
        }
        put(out, &mut at, &self.text.as_bytes()[..n])?;
        Ok(at)
    }

    /// Decodifică.
    pub fn decode(b: &'a [u8]) -> AbiResult<Self> {
        let mut r = Reader { b, at: 0 };
        if r.u8()? != VERSION {
            return Err(AbiError::InvalidArgument);
        }
        let outcome = match r.u8()? {
            0 => Outcome::Ok,
            1 => Outcome::Refused,
            2 => Outcome::Failed,
            _ => return Err(AbiError::InvalidArgument),
        };
        let backend = BackendKind::from_u8(r.u8()?).ok_or(AbiError::InvalidArgument)?;
        let fallback = r.u8()? != 0;
        let elapsed_ms = r.u32()?;
        let provider = r.str8()?;
        let node = r.str8()?;
        let text = r.rest()?;
        Ok(Self {
            outcome,
            backend,
            fallback,
            elapsed_ms,
            provider,
            node,
            text,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> Params {
        Params {
            mode: Mode::Text,
            prefer: Some(BackendKind::Gpu),
            required: false,
            max_tokens: 64,
            temperature_milli: 200,
            deadline_ms: 60_000,
        }
    }

    #[test]
    fn cerere_dus_intors_si_validare() {
        let mut b = [0u8; 256];
        let msgs = [
            (Role::System, "Ești util."),
            (Role::User, "Capitala Franței?"),
        ];
        let n = encode_request(&params(), &msgs, &mut b).unwrap();
        let r = AIRequest::decode(&b[..n]).unwrap();
        assert_eq!(r.params, params());
        let got: std::vec::Vec<_> = r.messages().collect();
        assert_eq!(got, msgs);
        // Trunchiere, octeți în plus, versiune, rol, mod invalide.
        assert!(AIRequest::decode(&b[..n - 1]).is_err());
        let mut extra = b;
        assert!(AIRequest::decode(&extra[..n + 1]).is_err());
        for (pos, val) in [(0, 9), (1, 7), (2, 9), (3, 2), (12, 0), (13, 9)] {
            extra = b;
            extra[pos] = val;
            assert!(AIRequest::decode(&extra[..n]).is_err(), "poziția {pos}");
        }
        // „obligatoriu” fără backend preferat nu are sens.
        let p = Params {
            prefer: None,
            required: true,
            ..params()
        };
        let n2 = encode_request(&p, &msgs, &mut b).unwrap();
        assert!(AIRequest::decode(&b[..n2]).is_err());
        assert!(encode_request(&params(), &[], &mut b).is_err());
        assert!(encode_request(&params(), &msgs, &mut [0u8; 20]).is_err());
    }

    #[test]
    fn raspuns_si_backenduri() {
        let mut b = [0u8; 64];
        let r = AIResponse {
            outcome: Outcome::Ok,
            backend: BackendKind::Cpu,
            fallback: true,
            elapsed_ms: 1234,
            provider: "openai-compat-http",
            node: "llm",
            text: "Paris și încă un text lung",
        };
        let n = r.encode(&mut b).unwrap();
        let d = AIResponse::decode(&b[..n]).unwrap();
        assert_eq!(
            (d.outcome, d.backend, d.fallback, d.elapsed_ms),
            (Outcome::Ok, BackendKind::Cpu, true, 1234)
        );
        assert_eq!((d.provider, d.node), ("openai-compat-http", "llm"));
        assert!("Paris și încă un text lung".starts_with(d.text) && !d.text.is_empty());

        let infos = [
            BackendInfo {
                kind: BackendKind::Cpu,
                status: BackendStatus::Available,
                verified: true,
                location: Location::Remote,
                provider: "openai-compat-http",
                node: "llm",
                detail: "",
            },
            BackendInfo {
                kind: BackendKind::Gpu,
                status: BackendStatus::NotImplemented,
                verified: false,
                location: Location::Local,
                provider: "-",
                node: "local",
                detail: "nicio implementare",
            },
        ];
        let mut out = [0u8; 256];
        out[0] = 2;
        let mut at = 1;
        for i in &infos {
            i.encode(&mut out, &mut at).unwrap();
        }
        let mut got = std::vec::Vec::new();
        BackendInfo::decode_list(&out[..at], |i| got.push(i)).unwrap();
        assert_eq!(got, infos);
        assert!(got[0].usable() && !got[1].usable());
        assert!(BackendInfo::decode_list(&out[..at - 1], |_| {}).is_err());
    }
}
