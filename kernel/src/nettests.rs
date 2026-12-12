//! Testele de rețea v0.3 (T3, ADR-0010): placa virtio-net, driverul din inelul 3 și
//! stiva smoltcp, prin aceleași cereri IPC pe care le folosesc consola și agenții.
//! Rețeaua laboratorului e izolată (scripts/qemu-net.sh).

use crate::services;
use crate::tests::Test;
use crate::usertests::sleep_ms;
use crate::{klog, pci, process, time};
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::net::{self, NetStatus};

/// Ecoul TCP al laboratorului (QEMU `guestfwd` către `cat`).
const ECHO: [u8; 4] = [10, 0, 2, 101];

fn status() -> Result<NetStatus, &'static str> {
    let b = services::call_bytes("retea", net::STATUS, &[]).map_err(|_| "STATUS a eșuat")?;
    NetStatus::decode(&b).map_err(|_| "STATUS invalid")
}

/// Așteaptă configurarea DHCP (cel mult `ms`).
fn wait_dhcp(ms: u64) -> Result<NetStatus, &'static str> {
    let end = time::uptime_ns() + ms * 1_000_000;
    loop {
        let s = status()?;
        if s.dhcp == 1 {
            return Ok(s);
        }
        if time::uptime_ns() > end {
            return Err("DHCP nu a configurat interfața");
        }
        sleep_ms(50);
    }
}

fn req(ip: [u8; 4], port: u16, timeout_ms: u32, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::from(ip);
    v.extend_from_slice(&port.to_le_bytes());
    v.extend_from_slice(&timeout_ms.to_le_bytes());
    v.extend_from_slice(data);
    v
}

/// Cerere `PING`: `ip[4] timeout_ms:u32`.
fn ping_req(ip: [u8; 4], timeout_ms: u32) -> Vec<u8> {
    let mut v = Vec::from(ip);
    v.extend_from_slice(&timeout_ms.to_le_bytes());
    v
}

fn u32_of(b: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?))
}

/// Conexiune TCP; întoarce identificatorul socket-ului.
pub(crate) fn tcp_connect(ip: [u8; 4], port: u16) -> Result<u32, String> {
    let r = services::call_bytes("retea", net::TCP_CONNECT, &req(ip, port, 3000, &[]))?;
    u32_of(&r).ok_or_else(|| String::from("răspuns invalid"))
}

fn tcp_recv_all(id: u32, want: usize, ms: u32) -> Result<(Vec<u8>, bool), String> {
    let mut got = Vec::new();
    let end = time::uptime_ns() + u64::from(ms) * 1_000_000;
    while got.len() < want && time::uptime_ns() < end {
        let mut p = Vec::from(id.to_le_bytes());
        p.extend_from_slice(&1024u16.to_le_bytes());
        p.extend_from_slice(&500u32.to_le_bytes());
        let r = services::call_bytes("retea", net::TCP_RECV, &p)?;
        match r.first() {
            Some(&net::TCP_DATA) => got.extend_from_slice(&r[1..]),
            Some(&net::TCP_CLOSED) => return Ok((got, true)),
            _ => return Err(String::from("răspuns invalid")),
        }
    }
    Ok((got, false))
}

fn tcp_close(id: u32) {
    let _ = services::call_bytes("retea", net::TCP_CLOSE, &id.to_le_bytes());
}

/// O interogare DNS minimală (tip A) pentru `name`, codificată manual.
fn dns_packet(name: &str) -> Vec<u8> {
    let mut p = alloc::vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.extend_from_slice(&[0, 0, 1, 0, 1]);
    p
}

pub static TESTS: &[Test] = &[
    Test {
        id: "NET-01",
        name: "virtio-net detectată pe PCI, MSI-X programat, serviciul retea în inelul 3",
        run: |_| {
            let nic = pci::virtio_net().ok_or("placa virtio-net nu a fost detectată")?;
            if nic.bars.iter().all(|b| b.base == 0) {
                return Err("placa nu are BAR-uri");
            }
            let pid = services::pid_of("retea").ok_or("serviciul retea nu rulează")?;
            if process::status(pid) != Some(process::Status::Running) {
                return Err("procesul retea nu rulează");
            }
            let s = status()?;
            if s.mac == [0; 6] {
                return Err("adresa MAC lipsește");
            }
            klog!(
                Info,
                Drivers,
                "NET-01: placă {:04x}:{:04x}, vector {}, MAC {:02x?}",
                nic.vendor,
                nic.device,
                nic.irq_vector,
                s.mac
            );
            Ok(())
        },
    },
    Test {
        id: "NET-02",
        name: "Ethernet + DHCP: adresa primită, cadre trimise și primite, întreruperi livrate",
        run: |_| {
            let s = wait_dhcp(5000)?;
            if s.ip == [0; 4] || s.prefix == 0 || s.prefix > 30 {
                return Err("adresa DHCP este invalidă");
            }
            if s.rx_frames == 0 || s.tx_frames == 0 {
                return Err("nu au circulat cadre Ethernet");
            }
            if pci::virtio_net().is_some_and(|n| n.irq_vector != 0) && s.irqs == 0 {
                return Err("întreruperile plăcii nu au ajuns la serviciu");
            }
            klog!(
                Info,
                Drivers,
                "NET-02: {}.{}.{}.{}/{} · cadre {} / {} · întreruperi {} · erori {}",
                s.ip[0],
                s.ip[1],
                s.ip[2],
                s.ip[3],
                s.prefix,
                s.rx_frames,
                s.tx_frames,
                s.irqs,
                s.errors
            );
            Ok(())
        },
    },
    Test {
        id: "NET-03",
        name: "ARP + IPv4 + ICMP: ping către gateway-ul laboratorului primește răspuns",
        run: |_| {
            wait_dhcp(5000)?;
            let r = services::call_bytes("retea", net::PING, &ping_req([10, 0, 2, 2], 2000));
            match r {
                Ok(b) => {
                    let us = u32_of(&b).ok_or("răspuns ping invalid")?;
                    klog!(Info, Drivers, "NET-03: ping 10.0.2.2 — {us} µs");
                    Ok(())
                }
                Err(e) => {
                    klog!(Error, Drivers, "NET-03: {e}");
                    Err("ping-ul către gateway nu a primit răspuns")
                }
            }
        },
    },
    Test {
        id: "NET-04",
        name: "TCP: conexiune, trimitere și ecou de 3000 de octeți, închidere",
        run: |_| {
            wait_dhcp(5000)?;
            let id = tcp_connect(ECHO, 7).map_err(|e| {
                klog!(Error, Drivers, "NET-04: {e}");
                "conexiunea TCP nu s-a stabilit"
            })?;
            let data: Vec<u8> = (0..3000u32).map(|i| (i * 7 % 251) as u8).collect();
            let mut sent = 0;
            while sent < data.len() {
                let mut p = Vec::from(id.to_le_bytes());
                let end = (sent + 1000).min(data.len());
                p.extend_from_slice(&data[sent..end]);
                let r = services::call_bytes("retea", net::TCP_SEND, &p)
                    .map_err(|_| "trimiterea TCP a eșuat")?;
                sent += u32_of(&r).ok_or("răspuns invalid")? as usize;
            }
            let (got, _) = tcp_recv_all(id, data.len(), 5000).map_err(|_| "primirea a eșuat")?;
            tcp_close(id);
            if got != data {
                klog!(
                    Error,
                    Drivers,
                    "NET-04: primit {} din {} octeți",
                    got.len(),
                    data.len()
                );
                return Err("ecoul TCP diferă de datele trimise");
            }
            Ok(())
        },
    },
    Test {
        id: "NET-05",
        name: "izolare: socket-ul altui proces, cereri invalide, port închis, adresă fără răspuns",
        run: |_| {
            wait_dhcp(5000)?;
            // Un socket inexistent / al altcuiva nu poate fi folosit.
            let mut p = Vec::from(9999u32.to_le_bytes());
            p.extend_from_slice(b"x");
            if services::call_bytes("retea", net::TCP_SEND, &p).is_ok() {
                return Err("un socket inexistent a fost acceptat");
            }
            for (lbl, bad) in [
                (net::PING, &[1u8, 2][..]),
                (net::TCP_CONNECT, &[10, 0, 2][..]),
                (net::DNS, &[0xFF, 0xFE][..]),
                (net::DNS, &b"nume invalid!"[..]),
                (0x7777, &[][..]),
            ] {
                if services::call_bytes("retea", lbl, bad).is_ok() {
                    return Err("o cerere invalidă a fost acceptată");
                }
            }
            // Port închis pe ecoul laboratorului: conexiune refuzată sau expirată, nu acceptată.
            if tcp_connect(ECHO, 9).is_ok() {
                return Err("conexiunea la un port închis a reușit");
            }
            // O adresă din afara laboratorului (internet) nu răspunde: restrict=on.
            let r = services::call_bytes("retea", net::PING, &ping_req([1, 1, 1, 1], 800));
            if r.is_ok() {
                return Err("laboratorul nu este izolat: ping către internet a reușit");
            }
            Ok(())
        },
    },
    Test {
        id: "NET-06",
        name: "UDP + DNS: răspunsul UDP corespunde interogării; numele de internet nu se rezolvă",
        run: |_| {
            let s = wait_dhcp(5000)?;
            if s.dns == [0; 4] {
                return Err(
                    "DHCP nu a anunțat un server DNS (rulați în laborator: docker compose run qemu)",
                );
            }
            let q = dns_packet("example.com");
            let r = services::call_bytes("retea", net::UDP_QUERY, &req(s.dns, 53, 2000, &q))
                .map_err(|e| {
                    klog!(Error, Drivers, "NET-06: UDP — {e}");
                    "serverul DNS nu a răspuns la datagrama UDP"
                })?;
            // Același identificator, bitul „răspuns” setat.
            if r.len() < 12 || r[0..2] != q[0..2] || r[2] & 0x80 == 0 {
                return Err("răspunsul UDP nu corespunde interogării");
            }
            for n in ["example.com", "github.com"] {
                if services::call_bytes("retea", net::DNS, n.as_bytes()).is_ok() {
                    return Err("laboratorul nu este izolat: un nume de internet a fost rezolvat");
                }
            }
            Ok(())
        },
    },
    Test {
        id: "NET-07",
        name: "DNS: serverul de model al laboratorului (llm) se rezolvă la o adresă IPv4",
        run: |_| {
            wait_dhcp(5000)?;
            match services::call_bytes("retea", net::DNS, b"llm") {
                Ok(ip) if ip.len() == 4 && ip != [0; 4] => {
                    klog!(
                        Info,
                        Drivers,
                        "NET-07: llm → {}.{}.{}.{}",
                        ip[0],
                        ip[1],
                        ip[2],
                        ip[3]
                    );
                    Ok(())
                }
                Ok(_) => Err("răspuns DNS invalid"),
                Err(e) => {
                    klog!(
                        Error,
                        Drivers,
                        "NET-07: {e} — porniți modelul: docker compose up -d llm"
                    );
                    Err("serviciul llm nu a fost găsit în laborator")
                }
            }
        },
    },
];
