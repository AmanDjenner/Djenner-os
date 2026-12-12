//! Formatul mesajelor IPC dintre task-uri și servicii.
//!
//! Un mesaj = antet fix de [`HEADER_SIZE`] octeți + payload de cel mult
//! [`PAYLOAD_MAX`] octeți + cel mult [`MAX_CAPS`] handle-uri transferate.
//!
//! Layout antet (little-endian):
//!
//! | Offset | Mărime | Câmp          |
//! |--------|--------|---------------|
//! | 0      | 4      | `label`       |
//! | 4      | 2      | `flags`       |
//! | 6      | 1      | `cap_count`   |
//! | 7      | 1      | rezervat (=0) |
//! | 8      | 4      | `payload_len` |
//! | 12     | 4      | `sender`      |
//!
//! `sender` este suprascris de kernel la trimitere cu identificatorul
//! capătului emitent, deci destinatarul se poate baza pe el.

use crate::error::{AbiResult, ErrorCode};

/// Dimensiunea maximă a unui mesaj (antet + payload) = o pagină.
pub const MESSAGE_MAX: usize = 4096;
/// Dimensiunea antetului.
pub const HEADER_SIZE: usize = 16;
/// Payload maxim.
pub const PAYLOAD_MAX: usize = MESSAGE_MAX - HEADER_SIZE;
/// Numărul maxim de capabilități transferate într-un mesaj.
pub const MAX_CAPS: usize = 4;

/// Etichete rezervate, comune tuturor serviciilor.
pub mod label {
    /// Verificare de viață; răspuns cu payload gol.
    pub const PING: u32 = 1;
    /// Starea serviciului (format definit de serviciu).
    pub const STATUS: u32 = 2;
    /// Cerere de oprire controlată (necesită `Rights::MANAGE`).
    pub const SHUTDOWN: u32 = 3;
    /// Primul label disponibil pentru metode specifice serviciului.
    pub const SERVICE_BASE: u32 = 0x1000;
    /// Conversația administratorului cu un agent (`spune <PID> <mesaj>` în consolă):
    /// payload = text UTF-8; răspunsul (text) vine pe capătul de răspuns al apelului.
    pub const CHAT: u32 = 0x0800;
    /// Trimis de kernel (expeditor 0) pe canalul unui serviciu-driver: dispozitivul lui
    /// a generat o întrerupere (ADR-0010). Payload: 4 octeți, numărul de întreruperi.
    pub const IRQ: u32 = 0x0801;
}

/// Indicatorii syscall-ului `ChannelRecv` (al 5-lea argument).
pub mod recv_flags {
    /// Nu așteaptă: dacă nu există niciun mesaj, întoarce `ErrorCode::WouldBlock`.
    pub const NONBLOCK: u64 = 1;
    /// Așteaptă cel mult termenul din al 6-lea argument (ns); apoi `ErrorCode::Timeout`.
    pub const TIMEOUT: u64 = 2;
    /// Toți indicatorii cunoscuți; ceilalți biți sunt refuzați cu `InvalidArgument`.
    pub const KNOWN: u64 = NONBLOCK | TIMEOUT;
}

/// Indicatori ai mesajului.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MessageFlags(u16);

impl MessageFlags {
    /// Mesaj obișnuit (cerere sau eveniment).
    pub const NONE: MessageFlags = MessageFlags(0);
    /// Mesajul este un răspuns la un `ChannelCall`.
    pub const REPLY: MessageFlags = MessageFlags(1 << 0);
    /// Răspunsul raportează o eroare; payload = explicația în română (UTF-8).
    pub const ERROR: MessageFlags = MessageFlags(1 << 1);
    /// Emitentul nu așteaptă răspuns.
    pub const ONEWAY: MessageFlags = MessageFlags(1 << 2);
    /// Mesaj trimis prin `ChannelCall`: ultima capabilitate atașată este capătul
    /// de răspuns, de unică folosință, pus de kernel.
    pub const CALL: MessageFlags = MessageFlags(1 << 3);

    const KNOWN_BITS: u16 = (1 << 4) - 1;

    /// Reuniunea a doi indicatori.
    pub const fn with(self, other: MessageFlags) -> MessageFlags {
        MessageFlags(self.0 | other.0)
    }

    /// Construiește din biți; `None` dacă sunt setați biți nedefiniți.
    pub const fn from_bits(bits: u16) -> Option<Self> {
        if bits & !Self::KNOWN_BITS != 0 {
            None
        } else {
            Some(MessageFlags(bits))
        }
    }

    /// Reprezentarea pe biți.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// `true` dacă toți biții din `other` sunt setați.
    pub const fn contains(self, other: MessageFlags) -> bool {
        self.0 & other.0 == other.0
    }
}

/// Antetul unui mesaj IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageHeader {
    /// Metoda sau tipul evenimentului (vezi [`label`]).
    pub label: u32,
    /// Indicatori.
    pub flags: MessageFlags,
    /// Numărul de capabilități atașate.
    pub cap_count: u8,
    /// Lungimea payload-ului în octeți.
    pub payload_len: u32,
    /// Identitatea emitentului, completată de kernel.
    pub sender: u32,
}

impl MessageHeader {
    /// Verifică limitele antetului.
    pub const fn validate(&self) -> AbiResult<()> {
        if self.cap_count as usize > MAX_CAPS {
            return Err(ErrorCode::InvalidArgument);
        }
        if self.payload_len as usize > PAYLOAD_MAX {
            return Err(ErrorCode::MessageTooLarge);
        }
        Ok(())
    }

    /// Serializează antetul după validare.
    pub fn encode(&self) -> AbiResult<[u8; HEADER_SIZE]> {
        self.validate()?;
        let mut out = [0u8; HEADER_SIZE];
        out[0..4].copy_from_slice(&self.label.to_le_bytes());
        out[4..6].copy_from_slice(&self.flags.bits().to_le_bytes());
        out[6] = self.cap_count;
        out[7] = 0;
        out[8..12].copy_from_slice(&self.payload_len.to_le_bytes());
        out[12..16].copy_from_slice(&self.sender.to_le_bytes());
        Ok(out)
    }

    /// Deserializează și validează un antet. Respinge orice câmp neașteptat:
    /// datele vin de la un task posibil ostil.
    pub fn decode(bytes: &[u8]) -> AbiResult<Self> {
        let Some(b) = bytes.get(..HEADER_SIZE) else {
            return Err(ErrorCode::InvalidArgument);
        };
        if b[7] != 0 {
            return Err(ErrorCode::InvalidArgument);
        }
        let flags = MessageFlags::from_bits(u16::from_le_bytes([b[4], b[5]]))
            .ok_or(ErrorCode::InvalidArgument)?;
        let header = MessageHeader {
            label: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            flags,
            cap_count: b[6],
            payload_len: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            sender: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        };
        header.validate()?;
        if bytes.len() < HEADER_SIZE + header.payload_len as usize {
            return Err(ErrorCode::InvalidArgument);
        }
        Ok(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> MessageHeader {
        MessageHeader {
            label: label::SERVICE_BASE + 5,
            flags: MessageFlags::REPLY,
            cap_count: 2,
            payload_len: 3,
            sender: 0xDEAD_BEEF,
        }
    }

    fn message(h: &MessageHeader) -> std::vec::Vec<u8> {
        let mut v = h.encode().unwrap().to_vec();
        v.resize(HEADER_SIZE + h.payload_len as usize, 0xAA);
        v
    }

    #[test]
    fn round_trip() {
        let h = sample();
        assert_eq!(MessageHeader::decode(&message(&h)), Ok(h));
    }

    #[test]
    fn layout_little_endian_stabil() {
        let bytes = sample().encode().unwrap();
        assert_eq!(&bytes[0..4], &0x1005u32.to_le_bytes());
        assert_eq!(&bytes[4..6], &[1, 0]);
        assert_eq!(bytes[6], 2);
        assert_eq!(bytes[7], 0);
        assert_eq!(&bytes[12..16], &[0xEF, 0xBE, 0xAD, 0xDE]);
    }

    #[test]
    fn antet_trunchiat_respins() {
        let bytes = sample().encode().unwrap();
        assert_eq!(
            MessageHeader::decode(&bytes[..HEADER_SIZE - 1]),
            Err(ErrorCode::InvalidArgument)
        );
    }

    #[test]
    fn payload_lipsa_respins() {
        // Antetul declară 3 octeți de payload, dar bufferul are doar antetul.
        let bytes = sample().encode().unwrap();
        assert_eq!(
            MessageHeader::decode(&bytes),
            Err(ErrorCode::InvalidArgument)
        );
    }

    #[test]
    fn octet_rezervat_nenul_respins() {
        let mut m = message(&sample());
        m[7] = 1;
        assert_eq!(MessageHeader::decode(&m), Err(ErrorCode::InvalidArgument));
    }

    #[test]
    fn flaguri_necunoscute_respinse() {
        let mut m = message(&sample());
        m[4] = 0x80;
        assert_eq!(MessageHeader::decode(&m), Err(ErrorCode::InvalidArgument));
    }

    #[test]
    fn limite_payload_si_capabilitati() {
        let mut h = sample();
        h.payload_len = PAYLOAD_MAX as u32;
        assert!(h.encode().is_ok());
        h.payload_len += 1;
        assert_eq!(h.encode(), Err(ErrorCode::MessageTooLarge));

        let mut h = sample();
        h.cap_count = MAX_CAPS as u8 + 1;
        assert_eq!(h.encode(), Err(ErrorCode::InvalidArgument));
    }

    #[test]
    fn eticheta_conversatiei_nu_se_suprapune() {
        const { assert!(label::CHAT > label::SHUTDOWN && label::CHAT < label::SERVICE_BASE) };
        const { assert!(recv_flags::KNOWN == recv_flags::NONBLOCK | recv_flags::TIMEOUT) };
        const { assert!(label::IRQ != label::CHAT && label::IRQ < label::SERVICE_BASE) };
    }
}
