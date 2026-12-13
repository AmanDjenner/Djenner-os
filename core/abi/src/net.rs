//! Protocolul IPC al serviciului `retea` (ADR-0010).
//!
//! Toate cererile sunt apeluri (`ChannelCall`). Răspunsul are indicatorul `REPLY`,
//! iar la eroare și `ERROR`, cu explicația în română ca payload. Socket-urile
//! aparțin procesului care le-a creat (PID-ul pus de kernel în antet): un proces
//! nu poate folosi socket-ul altuia. Valorile numerice sunt little-endian.

use crate::error::ErrorCode;
use crate::ipc::label::SERVICE_BASE;

/// Starea interfeței: răspuns [`NetStatus`].
pub const STATUS: u32 = SERVICE_BASE + 0x10;
/// `ping`: cerere `ip[4] timeout_ms:u32`; răspuns `rtt_us:u32`.
pub const PING: u32 = SERVICE_BASE + 0x11;
/// `dns`: cerere = numele (text); răspuns `ip[4]`.
pub const DNS: u32 = SERVICE_BASE + 0x12;
/// Conexiune TCP: cerere `ip[4] port:u16 timeout_ms:u32`; răspuns `socket:u32`.
pub const TCP_CONNECT: u32 = SERVICE_BASE + 0x13;
/// Trimitere TCP: cerere `socket:u32` + date; răspuns `acceptați:u32`.
pub const TCP_SEND: u32 = SERVICE_BASE + 0x14;
/// Primire TCP: cerere `socket:u32 max:u16 timeout_ms:u32`; răspuns
/// `stare:u8` ([`TCP_DATA`] / [`TCP_CLOSED`]) + date (pot lipsi la expirare).
pub const TCP_RECV: u32 = SERVICE_BASE + 0x15;
/// Închiderea unui socket TCP: cerere `socket:u32`.
pub const TCP_CLOSE: u32 = SERVICE_BASE + 0x16;
/// Interogare UDP (o datagramă trimisă, primul răspuns întors): cerere
/// `ip[4] port:u16 timeout_ms:u32` + date; răspuns = datele primite.
pub const UDP_QUERY: u32 = SERVICE_BASE + 0x17;
/// Lista conexiunilor deschise (text, câte una pe linie).
pub const CONNECTIONS: u32 = SERVICE_BASE + 0x18;
/// Doar kernelul (ADR-0016 §2): punctele de inferență păzite — `pid_gateway:u32 n:u8` +
/// (`port:u16 n:u8 gazdă`) × n. Doar gateway-ul se poate conecta la ele; încercările
/// celorlalte procese sunt refuzate și raportate.
pub const GUARD: u32 = SERVICE_BASE + 0x19;
/// Doar kernelul (izolarea de rețea, v0.5 P3): `pid:u32` — toate conexiunile procesului sunt
/// închise. Cererile noi ale procesului nu mai ajung la `retea` (le blochează kernelul).
pub const DROP_OWNER: u32 = SERVICE_BASE + 0x1A;

/// Primul octet al răspunsului `TCP_RECV`: date (posibil zero octeți la expirare).
pub const TCP_DATA: u8 = 0;
/// Primul octet al răspunsului `TCP_RECV`: celălalt capăt a închis conexiunea.
pub const TCP_CLOSED: u8 = 1;

/// Starea interfeței de rețea.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetStatus {
    /// Adresa MAC.
    pub mac: [u8; 6],
    /// 1 = legătura e activă.
    pub link_up: u8,
    /// 1 = configurată prin DHCP.
    pub dhcp: u8,
    /// Adresa IPv4 (0 = neconfigurată).
    pub ip: [u8; 4],
    /// Lungimea prefixului rețelei.
    pub prefix: u8,
    /// Ruta implicită.
    pub gateway: [u8; 4],
    /// Serverul DNS.
    pub dns: [u8; 4],
    /// Cadre primite.
    pub rx_frames: u64,
    /// Cadre trimise.
    pub tx_frames: u64,
    /// Cadre pierdute sau invalide.
    pub errors: u64,
    /// Întreruperi primite de la placă.
    pub irqs: u64,
}

impl NetStatus {
    /// Dimensiunea codificată.
    pub const ENCODED_SIZE: usize = 6 + 2 + 4 + 1 + 4 + 4 + 8 * 4;

    /// Codificare cu format fix.
    pub fn encode(&self) -> [u8; Self::ENCODED_SIZE] {
        let mut b = [0u8; Self::ENCODED_SIZE];
        b[0..6].copy_from_slice(&self.mac);
        b[6] = self.link_up;
        b[7] = self.dhcp;
        b[8..12].copy_from_slice(&self.ip);
        b[12] = self.prefix;
        b[13..17].copy_from_slice(&self.gateway);
        b[17..21].copy_from_slice(&self.dns);
        for (i, v) in [self.rx_frames, self.tx_frames, self.errors, self.irqs]
            .iter()
            .enumerate()
        {
            b[21 + 8 * i..29 + 8 * i].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    /// Decodificare; `InvalidArgument` dacă bufferul e prea scurt.
    pub fn decode(b: &[u8]) -> Result<Self, ErrorCode> {
        if b.len() < Self::ENCODED_SIZE {
            return Err(ErrorCode::InvalidArgument);
        }
        let ip = |o: usize| [b[o], b[o + 1], b[o + 2], b[o + 3]];
        let u64_at = |o: usize| {
            let mut x = [0u8; 8];
            x.copy_from_slice(&b[o..o + 8]);
            u64::from_le_bytes(x)
        };
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&b[0..6]);
        Ok(Self {
            mac,
            link_up: b[6],
            dhcp: b[7],
            ip: ip(8),
            prefix: b[12],
            gateway: ip(13),
            dns: ip(17),
            rx_frames: u64_at(21),
            tx_frames: u64_at(29),
            errors: u64_at(37),
            irqs: u64_at(45),
        })
    }
}

/// Citește o adresă IPv4 scrisă ca text („10.0.2.2”).
pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.trim().split('.');
    for o in &mut out {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        *o = p.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_status_round_trip_si_adrese() {
        let s = NetStatus {
            mac: [0x52, 0x54, 0, 0x12, 0x34, 0x56],
            link_up: 1,
            dhcp: 1,
            ip: [10, 0, 2, 15],
            prefix: 24,
            gateway: [10, 0, 2, 2],
            dns: [10, 0, 2, 3],
            rx_frames: 7,
            tx_frames: 9,
            errors: 1,
            irqs: 12,
        };
        assert_eq!(NetStatus::decode(&s.encode()), Ok(s));
        assert!(NetStatus::decode(&[0; 10]).is_err());
        assert_eq!(parse_ipv4("10.0.2.2"), Some([10, 0, 2, 2]));
        for bad in [
            "",
            "10.0.2",
            "10.0.2.2.1",
            "256.0.0.1",
            "a.b.c.d",
            "1..2.3",
            "+1.0.0.0",
        ] {
            assert_eq!(parse_ipv4(bad), None, "{bad}");
        }
        let labels = [
            STATUS,
            PING,
            DNS,
            TCP_CONNECT,
            TCP_SEND,
            TCP_RECV,
            TCP_CLOSE,
            UDP_QUERY,
            CONNECTIONS,
            GUARD,
        ];
        for (i, a) in labels.iter().enumerate() {
            assert!(labels[i + 1..].iter().all(|b| a != b));
        }
    }
}
