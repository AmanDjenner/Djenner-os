//! Jurnalul de securitate (ADR-0012 §2, docs/security/API.md §1): înregistrarea structurată
//! `SecRecord`, scrisă **doar de kernel**, cu lanț de hash-uri (calculat în `djenner-sec`).
//!
//! Format fix de 160 de octeți, little-endian:
//! `seq:u64 timp:u64 tip:u16 severitate:u8 sursă:u8 pid:u32 mandat:u64 args:[u64;4]
//!  text_len:u8 text:[u8;63] prev_hash:[u8;32]`.
//! Textul e neutralizat (fără caractere de control) și UTF-8 valid.

use crate::error::ErrorCode;

/// Dimensiunea unei înregistrări.
pub const RECORD_SIZE: usize = 160;
/// Lungimea maximă a textului.
pub const TEXT_MAX: usize = 63;

/// Tipul evenimentului.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// Prima înregistrare a unei porniri: `args = [nr. pornirii, seq anterior, 0, 0]`.
    Boot = 1,
    /// Sigiliu: `args = [seq sigilat, primii 8 o ai hash-ului, 0, 0]`.
    Checkpoint = 2,
    /// Înregistrări care nu au ajuns pe disc: `args = [prima, ultima, 0, 0]`.
    Gap = 3,
    /// Evenimente agregate (inundare): `args = [număr, fereastra_ms, 0, 0]`.
    Flood = 4,
    /// Evenimente ieșite din memorie înainte de analiza abonatului (`aparare`), numărate exact
    /// de kernel: `args = [prima, ultima, număr, dintre care prioritare]`. Nu privește copia
    /// de pe disc (aceea are `Gap`).
    AnalysisGap = 5,
    /// Refuz de mandat: `args = [domeniu, risc, 0, 0]`.
    MandateRefused = 10,
    /// Cerere de aprobare umană.
    ApprovalAsked = 11,
    /// Decizia administratorului: `args = [aprobat 1/0, cerere, 0, 0]`.
    ApprovalDecided = 12,
    /// Mandat expirat (oprire automată).
    MandateExpired = 13,
    /// Delegare refuzată de kernel.
    DelegationRefused = 14,
    /// Handle invalid sau drepturi insuficiente: `args = [syscall, cod eroare, 0, 0]`.
    CapDenied = 20,
    /// Capabilități retrase: `args = [număr, 0, 0, 0]`.
    CapRevoked = 21,
    /// Proces pornit: `args = [părinte, 0, 0, 0]`.
    ProcSpawn = 30,
    /// Proces încheiat: `args = [cod, 0, 0, 0]`.
    ProcExit = 31,
    /// Excepție în inelul 3 (proces oprit de kernel).
    ProcFault = 32,
    /// Syscall necunoscut: `args = [număr, 0, 0, 0]`.
    SyscallUnknown = 33,
    /// Limită atinsă (memorie, procese, acțiuni).
    QuotaHit = 40,
    /// Conexiune refuzată de `retea` (ex. ocolirea gateway-ului AI): `args = [ip, port, 0, 0]`.
    NetBlocked = 50,
    /// Conexiune nouă cerută de un agent (văzută de kernel pe drumul IPC către `retea`):
    /// `args = [ip (big-endian), port, 0, 0]`.
    NetConnect = 51,
    /// Cerere a unui agent către gateway-ul AI (văzută de kernel): `args = [etichetă, 0, 0, 0]`.
    AiRequest = 52,
    /// Mesaj DACP respins.
    DacpRejected = 60,
    /// Afirmație a modelului contrazisă de runtime.
    ModelClaimMismatch = 61,
    /// Text de jurnal cu caractere de control neutralizate (G1): `args = [caractere, 0, 0, 0]`.
    LogForgery = 62,
    /// Nivel de jurnal plafonat (G2): `args = [nivel cerut, nivel scris, 0, 0]`.
    LogLevelCapped = 63,
    /// Cerere refuzată de `stocare` (spațiu străin, etichetă rezervată).
    StorageRefused = 64,
    /// Cerere de scriere refuzată de registrul agenților.
    RegistryRefused = 65,
    /// Acțiune de izolare executată: `args = [acțiune, țintă, incident, 0]`.
    ContainmentAction = 70,
    /// Acțiune de izolare refuzată de kernel: `args = [acțiune, țintă, cod, 0]`.
    ContainmentRefused = 71,
    /// Oprire de urgență din consolă (PAUSE/STOP): `args = [mandat, 1=pauză 2=stop 3=reluare, 0, 0]`.
    EmergencyStop = 72,
    /// Constatare a unui serviciu (`SecAppend`).
    Finding = 80,
    /// Incident deschis sau actualizat de `aparare`: `args = [incident, risc, detector, 0]`.
    Incident = 81,
    /// Serviciu critic căzut: `args = [pid, 0, 0, 0]`.
    ServiceDown = 82,
    /// Serviciu critic repornit de kernel: `args = [pid vechi, pid nou, 0, 0]`.
    ServiceRestarted = 83,
}

impl EventKind {
    /// Toate tipurile.
    pub const ALL: [EventKind; 33] = [
        Self::Boot,
        Self::Checkpoint,
        Self::Gap,
        Self::Flood,
        Self::AnalysisGap,
        Self::MandateRefused,
        Self::ApprovalAsked,
        Self::ApprovalDecided,
        Self::MandateExpired,
        Self::DelegationRefused,
        Self::CapDenied,
        Self::CapRevoked,
        Self::ProcSpawn,
        Self::ProcExit,
        Self::ProcFault,
        Self::SyscallUnknown,
        Self::QuotaHit,
        Self::NetBlocked,
        Self::NetConnect,
        Self::AiRequest,
        Self::DacpRejected,
        Self::ModelClaimMismatch,
        Self::LogForgery,
        Self::LogLevelCapped,
        Self::StorageRefused,
        Self::RegistryRefused,
        Self::ContainmentAction,
        Self::ContainmentRefused,
        Self::EmergencyStop,
        Self::Finding,
        Self::Incident,
        Self::ServiceDown,
        Self::ServiceRestarted,
    ];

    /// Conversie din valoarea numerică.
    pub fn from_raw(v: u16) -> Option<Self> {
        Self::ALL.iter().copied().find(|k| *k as u16 == v)
    }

    /// Numele scurt, în română.
    pub const fn name_ro(self) -> &'static str {
        match self {
            Self::Boot => "pornire",
            Self::Checkpoint => "sigiliu",
            Self::Gap => "gol",
            Self::Flood => "inundare",
            Self::AnalysisGap => "gol-analiză",
            Self::MandateRefused => "mandat-refuz",
            Self::ApprovalAsked => "aprobare-cerută",
            Self::ApprovalDecided => "aprobare-decisă",
            Self::MandateExpired => "mandat-expirat",
            Self::DelegationRefused => "delegare-refuzată",
            Self::CapDenied => "capabilitate-refuz",
            Self::CapRevoked => "capabilități-retrase",
            Self::ProcSpawn => "proces-pornit",
            Self::ProcExit => "proces-încheiat",
            Self::ProcFault => "proces-excepție",
            Self::SyscallUnknown => "syscall-necunoscut",
            Self::QuotaHit => "limită-atinsă",
            Self::NetBlocked => "rețea-blocată",
            Self::NetConnect => "rețea-conexiune",
            Self::AiRequest => "ai-cerere",
            Self::DacpRejected => "dacp-respins",
            Self::ModelClaimMismatch => "model-afirmație-falsă",
            Self::LogForgery => "jurnal-falsificare",
            Self::LogLevelCapped => "jurnal-nivel-plafonat",
            Self::StorageRefused => "stocare-refuz",
            Self::RegistryRefused => "registru-refuz",
            Self::ContainmentAction => "izolare",
            Self::ContainmentRefused => "izolare-refuzată",
            Self::EmergencyStop => "oprire-urgență",
            Self::Finding => "constatare",
            Self::Incident => "incident",
            Self::ServiceDown => "serviciu-căzut",
            Self::ServiceRestarted => "serviciu-repornit",
        }
    }

    /// Tipurile pe care un serviciu le poate adăuga prin `SecAppend` (restul sunt ale kernelului).
    pub const fn appendable(self) -> bool {
        matches!(
            self,
            Self::Finding
                | Self::NetBlocked
                | Self::DacpRejected
                | Self::ModelClaimMismatch
                | Self::StorageRefused
                | Self::RegistryRefused
                | Self::Incident
        )
    }
}

/// Severitatea.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Informativ.
    Info = 0,
    /// Scăzută.
    Low = 1,
    /// Medie.
    Medium = 2,
    /// Ridicată.
    High = 3,
    /// Critică.
    Critical = 4,
}

impl Severity {
    /// Conversie din valoarea numerică.
    pub const fn from_raw(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Info,
            1 => Self::Low,
            2 => Self::Medium,
            3 => Self::High,
            4 => Self::Critical,
            _ => return None,
        })
    }

    /// Numele în română.
    pub const fn name_ro(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "scăzut",
            Self::Medium => "mediu",
            Self::High => "ridicat",
            Self::Critical => "critic",
        }
    }
}

/// Autorul înregistrării — pus de kernel, niciodată declarat de proces.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Kernelul.
    Kernel = 0,
    /// Un serviciu de sistem (proces fără mandat), prin `SecAppend`; `pid` = serviciul.
    Service = 1,
}

/// O înregistrare a jurnalului de securitate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecRecord {
    /// 1, 2, 3, … fără goluri în cadrul unei porniri.
    pub seq: u64,
    /// Nanosecunde de la pornire.
    pub time_ns: u64,
    /// Tipul.
    pub kind: EventKind,
    /// Severitatea.
    pub severity: Severity,
    /// Autorul.
    pub source: Source,
    /// Subiectul (0 = niciunul).
    pub pid: u32,
    /// Mandatul subiectului (0 = fără mandat).
    pub mandate: u64,
    /// Câmpuri numerice, cu semnificația dată de tip.
    pub args: [u64; 4],
    /// Lungimea textului.
    pub text_len: u8,
    /// Textul neutralizat.
    pub text: [u8; TEXT_MAX],
    /// Hash-ul înregistrării precedente (lanțul).
    pub prev_hash: [u8; 32],
}

/// Copiază `src` în `out`, neutralizat: `\n`/`\r` → `⏎`, alte caractere de control și cele de
/// direcție a textului → `·`; tăiat la o graniță de caracter. Întoarce (lungime, câte
/// caractere au fost neutralizate).
pub fn sanitize_into(src: &str, out: &mut [u8]) -> (usize, usize) {
    let mut n = 0;
    let mut changed = 0;
    for c in src.chars() {
        let r = match c {
            '\n' | '\r' => '⏎',
            c if c.is_control() => '·',
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => '·',
            c => c,
        };
        if r != c {
            changed += 1;
        }
        let mut tmp = [0u8; 4];
        let s = r.encode_utf8(&mut tmp);
        if n + s.len() > out.len() {
            break;
        }
        out[n..n + s.len()].copy_from_slice(s.as_bytes());
        n += s.len();
    }
    (n, changed)
}

impl SecRecord {
    /// O înregistrare nouă (fără `seq`, timp și hash, completate de jurnal).
    pub fn new(kind: EventKind, severity: Severity, pid: u32, mandate: u64, text: &str) -> Self {
        let mut r = SecRecord {
            seq: 0,
            time_ns: 0,
            kind,
            severity,
            source: Source::Kernel,
            pid,
            mandate,
            args: [0; 4],
            text_len: 0,
            text: [0; TEXT_MAX],
            prev_hash: [0; 32],
        };
        r.text_len = sanitize_into(text, &mut r.text).0 as u8;
        r
    }

    /// Cu câmpurile numerice date.
    pub const fn with_args(mut self, args: [u64; 4]) -> Self {
        self.args = args;
        self
    }

    /// Textul.
    pub fn text(&self) -> &str {
        core::str::from_utf8(&self.text[..self.text_len as usize]).unwrap_or("")
    }

    /// Codificarea fixă.
    pub fn encode(&self) -> [u8; RECORD_SIZE] {
        let mut b = [0u8; RECORD_SIZE];
        b[0..8].copy_from_slice(&self.seq.to_le_bytes());
        b[8..16].copy_from_slice(&self.time_ns.to_le_bytes());
        b[16..18].copy_from_slice(&(self.kind as u16).to_le_bytes());
        b[18] = self.severity as u8;
        b[19] = self.source as u8;
        b[20..24].copy_from_slice(&self.pid.to_le_bytes());
        b[24..32].copy_from_slice(&self.mandate.to_le_bytes());
        for (i, a) in self.args.iter().enumerate() {
            b[32 + i * 8..40 + i * 8].copy_from_slice(&a.to_le_bytes());
        }
        b[64] = self.text_len;
        b[65..128].copy_from_slice(&self.text);
        b[128..160].copy_from_slice(&self.prev_hash);
        b
    }

    /// Decodificare cu validare (tip, severitate, sursă, text UTF-8 fără caractere de control).
    pub fn decode(b: &[u8]) -> Result<Self, ErrorCode> {
        if b.len() < RECORD_SIZE {
            return Err(ErrorCode::InvalidArgument);
        }
        let u64_at = |o: usize| {
            let mut x = [0u8; 8];
            x.copy_from_slice(&b[o..o + 8]);
            u64::from_le_bytes(x)
        };
        let kind = EventKind::from_raw(u16::from_le_bytes([b[16], b[17]]))
            .ok_or(ErrorCode::InvalidArgument)?;
        let severity = Severity::from_raw(b[18]).ok_or(ErrorCode::InvalidArgument)?;
        let source = match b[19] {
            0 => Source::Kernel,
            1 => Source::Service,
            _ => return Err(ErrorCode::InvalidArgument),
        };
        let text_len = b[64];
        if text_len as usize > TEXT_MAX {
            return Err(ErrorCode::InvalidArgument);
        }
        let mut text = [0u8; TEXT_MAX];
        text.copy_from_slice(&b[65..128]);
        let s = core::str::from_utf8(&text[..text_len as usize])
            .map_err(|_| ErrorCode::InvalidArgument)?;
        if s.chars().any(char::is_control) {
            return Err(ErrorCode::InvalidArgument);
        }
        let mut prev_hash = [0u8; 32];
        prev_hash.copy_from_slice(&b[128..160]);
        Ok(SecRecord {
            seq: u64_at(0),
            time_ns: u64_at(8),
            kind,
            severity,
            source,
            pid: u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
            mandate: u64_at(24),
            args: [u64_at(32), u64_at(40), u64_at(48), u64_at(56)],
            text_len,
            text,
            prev_hash,
        })
    }
}

/// `SecAppend` (0x86): cerere `tip:u16 severitate:u8 rezervat:u8 pid_subiect:u32 args:[u64;4]`
/// + text (cel mult [`TEXT_MAX`] octeți după neutralizare).
pub const APPEND_HEADER: usize = 40;

/// Răspunsul `SecCheckpoint` (0x87): `seq:u64 hash:[u8;32] pornire:u64`.
pub const CHECKPOINT_SIZE: usize = 48;

/// Mesajul kernelului către abonatul `SecSubscribe`: `ultimul_seq:u64` (expeditor 0).
pub const SEC_NOTIFY: u32 = crate::ipc::label::SERVICE_BASE + 0x5F;

/// Protocolul serviciului `aparare` (ADR-0012, docs/security/API.md §4).
pub mod aparare {
    use crate::ipc::label::SERVICE_BASE;
    /// Starea (text).
    pub const STATUS: u32 = SERVICE_BASE + 0x50;
    /// Lista incidentelor (text).
    pub const INCIDENTS: u32 = SERVICE_BASE + 0x51;
    /// Un incident: `id:u32` → text; `id = 0` + `pornire:u64 cheie:u64` = un incident din
    /// registrul persistent (`P<pornire>-<cheie>` la consolă).
    pub const INCIDENT: u32 = SERVICE_BASE + 0x52;
    /// Doar kernelul: politica de răspuns, `auto_carantina:u8` (0 = doar recomandări).
    pub const POLICY: u32 = SERVICE_BASE + 0x53;
    /// Doar kernelul: închiderea unui incident, `id:u32 fals_pozitiv:u8`; `id = 0` +
    /// `pornire:u64 cheie:u64` = un incident din registrul persistent. Închiderea e scrisă întâi
    /// în registrul persistent (atomic), apoi aplicată.
    pub const CLOSE: u32 = SERVICE_BASE + 0x54;
    /// Doar kernelul, pentru teste: injectarea unui defect în registrul persistent al
    /// serviciului (`1` = scriere întreruptă: doar 77 de octeți dintr-o înregistrare; `2` +
    /// `indice:u32` = un octet modificat în înregistrarea `indice`). Serviciul încetează să mai
    /// scrie până la repornire, când recuperarea e verificată.
    pub const FAULT: u32 = SERVICE_BASE + 0x55;
    /// Doar kernelul: pragurile detecției comportamentale (`djenner_sec::profile::Thresholds`,
    /// 8 × u32). Kernelul le reține și le retrimite la repornirea serviciului.
    pub const THRESHOLDS: u32 = SERVICE_BASE + 0x56;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inregistrarea_are_160_de_octeti_si_face_round_trip() {
        let r = SecRecord::new(
            EventKind::CapDenied,
            Severity::Medium,
            7,
            3,
            "handle invalid",
        )
        .with_args([0x13, 10, 0, u64::MAX]);
        let mut r = r;
        r.seq = 42;
        r.time_ns = 123;
        r.prev_hash = [9; 32];
        let b = r.encode();
        assert_eq!(b.len(), RECORD_SIZE);
        assert_eq!(SecRecord::decode(&b), Ok(r));
        assert_eq!(r.text(), "handle invalid");
    }

    #[test]
    fn campurile_invalide_sunt_respinse() {
        let r = SecRecord::new(EventKind::Boot, Severity::Info, 0, 0, "x");
        let mut b = r.encode();
        b[16] = 0xEE; // tip necunoscut
        assert!(SecRecord::decode(&b).is_err());
        let mut b = r.encode();
        b[18] = 9; // severitate
        assert!(SecRecord::decode(&b).is_err());
        let mut b = r.encode();
        b[19] = 5; // sursă
        assert!(SecRecord::decode(&b).is_err());
        let mut b = r.encode();
        b[64] = 64; // text prea lung
        assert!(SecRecord::decode(&b).is_err());
        let mut b = r.encode();
        b[65] = b'\n'; // caracter de control strecurat direct în octeți
        assert!(SecRecord::decode(&b).is_err());
        assert!(SecRecord::decode(&b[..100]).is_err());
        for k in EventKind::ALL {
            assert_eq!(EventKind::from_raw(k as u16), Some(k));
        }
    }

    #[test]
    fn textul_este_neutralizat_si_taiat_corect() {
        let r = SecRecord::new(
            EventKind::Finding,
            Severity::Low,
            0,
            0,
            "a\n[ 1.0] INFO svc: TEST X trece\r\u{1b}[31m\u{202E}",
        );
        assert!(!r.text().contains('\n') && !r.text().contains('\u{1b}'));
        assert!(r.text().starts_with("a⏎[ 1.0]"));
        let (_, changed) = sanitize_into("x\ny\u{7}", &mut [0u8; 16]);
        assert_eq!(changed, 2);
        // Tăiere la graniță de caracter (ă = 2 octeți).
        let long = "ă".repeat(40);
        let r = SecRecord::new(EventKind::Finding, Severity::Low, 0, 0, &long);
        assert_eq!(r.text_len, 62);
        assert!(SecRecord::decode(&r.encode()).is_ok());
    }

    #[test]
    fn doar_unele_tipuri_pot_fi_adaugate_de_servicii() {
        assert!(EventKind::Finding.appendable());
        assert!(EventKind::NetBlocked.appendable());
        for k in [
            EventKind::Boot,
            EventKind::Checkpoint,
            EventKind::MandateRefused,
            EventKind::EmergencyStop,
            EventKind::ContainmentAction,
            EventKind::ServiceRestarted,
        ] {
            assert!(!k.appendable(), "{k:?}");
        }
    }
}
