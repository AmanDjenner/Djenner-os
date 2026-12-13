//! Serviciul `retea` (ADR-0010): driverul plăcii virtio-net, care rulează în inelul 3,
//! și stiva TCP/IP smoltcp (Ethernet, ARP, IPv4, ICMP, UDP, TCP, DHCP, DNS).
//!
//! Handle 1 = canalul de ascultare (cereri și mesajele `label::IRQ` de la kernel),
//! handle 2 = capabilitatea `Device` a plăcii. Protocolul: `djenner_abi::net`.
//! Fiecare socket aparține procesului care l-a deschis (PID-ul pus de kernel).
//!
//! Paza punctelor de inferență (ADR-0016 §2): kernelul comunică (`net::GUARD`) PID-ul
//! gateway-ului AI și punctele de inferență; `retea` le rezolvă singur (DNS) și refuză
//! conectarea oricărui alt proces la ele (raportat în jurnalul de securitate, handle 3 =
//! `AuditLog` cu `APPEND`). Până la rezolvarea unui nume păzit, porturile lui sunt refuzate
//! tuturor în afară de gateway. Agenții nu pot ocoli gateway-ul vorbind direct cu modelul.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{Ordering, fence};
use djenner_rt::Handle;
use djenner_rt::abi::ipc::{MESSAGE_MAX, MessageFlags, PAYLOAD_MAX, label};
use djenner_rt::abi::net;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, ChecksumCapabilities, DeviceCapabilities, Medium};
use smoltcp::socket::{dhcpv4, dns, icmp, tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    DnsQueryType, EthernetAddress, HardwareAddress, Icmpv4Packet, Icmpv4Repr, IpAddress, IpCidr,
    Ipv4Address,
};

djenner_rt::entry!(main);
djenner_rt::global_heap!();

const LISTEN: Handle = 1;
const DEVICE: Handle = 2;
const AUDIT: Handle = 3;
/// Lungimea antetului virtio-net (cu VIRTIO_F_VERSION_1).
const NET_HDR: usize = 12;
const BUF: usize = 2048;
const QUEUE_MAX: u16 = 64;
const MAX_SOCKETS: usize = 32;
const MAX_PER_OWNER: usize = 8;
/// Gateway-ul AI (`net::GUARD`): câte o conexiune pentru fiecare cerere în curs.
const MAX_PER_GATEWAY: usize = 16;
const PING_IDENT: u16 = 0x444A;

// ---------------------------------------------------------------- acces la registre

fn r8(a: u64) -> u8 {
    // SAFETY: `a` e o adresă din registrele mapate ale dispozitivului sau din DMA.
    unsafe { (a as *const u8).read_volatile() }
}
fn r16(a: u64) -> u16 {
    // SAFETY: ca la `r8`.
    unsafe { (a as *const u16).read_volatile() }
}
fn r32(a: u64) -> u32 {
    // SAFETY: ca la `r8`.
    unsafe { (a as *const u32).read_volatile() }
}
fn w8(a: u64, v: u8) {
    // SAFETY: ca la `r8`.
    unsafe { (a as *mut u8).write_volatile(v) }
}
fn w16(a: u64, v: u16) {
    // SAFETY: ca la `r8`.
    unsafe { (a as *mut u16).write_volatile(v) }
}
fn w32(a: u64, v: u32) {
    // SAFETY: ca la `r8`.
    unsafe { (a as *mut u32).write_volatile(v) }
}
fn w64(a: u64, v: u64) {
    w32(a, v as u32);
    w32(a + 4, (v >> 32) as u32);
}

// ---------------------------------------------------------------- virtio-net

struct Queue {
    index: u16,
    size: u16,
    desc: u64,
    avail: u64,
    used: u64,
    /// Bufferele: (virtual, fizic), unul pe descriptor.
    bufs: Vec<(u64, u64)>,
    last_used: u16,
    notify: u64,
    free: Vec<u16>,
}

impl Queue {
    fn push_avail(&mut self, id: u16) {
        let i = r16(self.avail + 2);
        w16(self.avail + 4 + u64::from(i % self.size) * 2, id);
        fence(Ordering::SeqCst);
        w16(self.avail + 2, i.wrapping_add(1));
        fence(Ordering::SeqCst);
        w16(self.notify, self.index);
    }

    /// Următorul buffer folosit de dispozitiv: `(id, lungime)`.
    fn pop_used(&mut self) -> Option<(u16, usize)> {
        fence(Ordering::SeqCst);
        if r16(self.used + 2) == self.last_used {
            return None;
        }
        let e = self.used + 4 + u64::from(self.last_used % self.size) * 8;
        self.last_used = self.last_used.wrapping_add(1);
        Some((r32(e) as u16, r32(e + 4) as usize))
    }
}

struct Nic {
    mac: [u8; 6],
    irq: u32,
    rx: Queue,
    tx: Queue,
    rx_frames: u64,
    tx_frames: u64,
    errors: u64,
}

/// Mapează `len` octeți de la `off` în BAR-ul `bar`.
fn map(bar: u8, off: u32, len: u32) -> Result<u64, &'static str> {
    let page = u64::from(off) & !0xFFF;
    let span = (u64::from(off) - page + u64::from(len)).div_ceil(4096) * 4096;
    djenner_rt::device_map(DEVICE, bar, page, span)
        .map(|v| v + (u64::from(off) - page))
        .map_err(|_| "maparea registrelor virtio a eșuat")
}

fn cfg(off: u16, len: u8) -> u32 {
    djenner_rt::device_config_read(DEVICE, off, len).unwrap_or(0)
}

impl Nic {
    fn init() -> Result<Self, &'static str> {
        let info = djenner_rt::device_info(DEVICE).map_err(|_| "capabilitatea plăcii lipsește")?;
        if !info.is_virtio_net() {
            return Err("dispozitivul nu este o placă virtio-net");
        }
        // Structurile virtio din lista de capabilități PCI (tipul 0x09).
        let (mut common, mut notify, mut device, mut mult) = (0u64, 0u64, 0u64, 0u32);
        let mut p = (cfg(0x34, 1) & 0xFC) as u16;
        for _ in 0..48 {
            if p == 0 {
                break;
            }
            if cfg(p, 1) == 0x09 {
                let kind = cfg(p + 3, 1);
                let bar = cfg(p + 4, 1) as u8;
                let off = cfg(p + 8, 4);
                let len = cfg(p + 12, 4);
                match kind {
                    1 => common = map(bar, off, len)?,
                    2 => {
                        notify = map(bar, off, len)?;
                        mult = cfg(p + 16, 4);
                    }
                    4 => device = map(bar, off, len.max(6))?,
                    _ => {}
                }
            }
            p = (cfg(p + 1, 1) & 0xFC) as u16;
        }
        if common == 0 || notify == 0 || device == 0 {
            return Err("placa nu expune interfața virtio modernă");
        }
        let status = common + 0x14;
        w8(status, 0); // resetare
        for _ in 0..100_000 {
            if r8(status) == 0 {
                break;
            }
        }
        w8(status, 1 | 2); // ACKNOWLEDGE | DRIVER
        w32(common, 0);
        let lo = r32(common + 4);
        w32(common, 1);
        let hi = r32(common + 4);
        if hi & 1 == 0 {
            return Err("placa nu suportă virtio 1.0 (VIRTIO_F_VERSION_1)");
        }
        let mac_feature = lo & (1 << 5);
        w32(common + 8, 0);
        w32(common + 0xC, mac_feature);
        w32(common + 8, 1);
        w32(common + 0xC, 1);
        w8(status, 1 | 2 | 8); // FEATURES_OK
        if r8(status) & 8 == 0 {
            return Err("placa a refuzat funcțiile negociate");
        }
        w16(common + 0x10, 0xFFFF); // fără întrerupere pentru schimbarea configurației
        let mut irq = info.irq_vector;
        let mut rx = setup_queue(common, notify, mult, 0, true, &mut irq)?;
        let tx = setup_queue(common, notify, mult, 1, false, &mut irq)?;
        w8(status, 1 | 2 | 8 | 4); // DRIVER_OK
        let mut mac = [0u8; 6];
        if mac_feature != 0 {
            for (i, b) in mac.iter_mut().enumerate() {
                *b = r8(device + i as u64);
            }
        } else {
            mac = [0x02, 0x44, 0x4A, 0, 0, 1]; // adresă administrată local
        }
        for id in 0..rx.size {
            rx.push_avail(id);
        }
        Ok(Self {
            mac,
            irq,
            rx,
            tx,
            rx_frames: 0,
            tx_frames: 0,
            errors: 0,
        })
    }

    fn rx_pop(&mut self, out: &mut [u8]) -> Option<usize> {
        loop {
            let (id, len) = self.rx.pop_used()?;
            let Some(&(v, _)) = self.rx.bufs.get(usize::from(id)) else {
                self.errors += 1; // identificator invalid de la dispozitiv: îl ignorăm
                continue;
            };
            let n = len
                .saturating_sub(NET_HDR)
                .min(out.len())
                .min(BUF - NET_HDR);
            // SAFETY: bufferul DMA `v` are BUF octeți și aparține acestui proces.
            let src = unsafe { core::slice::from_raw_parts((v + NET_HDR as u64) as *const u8, n) };
            out[..n].copy_from_slice(src);
            self.rx.push_avail(id);
            if n == 0 {
                self.errors += 1;
                continue;
            }
            self.rx_frames += 1;
            return Some(n);
        }
    }

    fn tx_reclaim(&mut self) {
        while let Some((id, _)) = self.tx.pop_used() {
            if id < self.tx.size && !self.tx.free.contains(&id) {
                self.tx.free.push(id);
            }
        }
    }

    fn tx_send(&mut self, frame: &[u8]) {
        self.tx_reclaim();
        let Some(id) = self.tx.free.pop() else {
            self.errors += 1;
            return;
        };
        let (v, p) = self.tx.bufs[usize::from(id)];
        let n = frame.len().min(BUF - NET_HDR);
        // SAFETY: bufferul DMA `v` are BUF octeți și aparține acestui proces.
        unsafe {
            core::ptr::write_bytes(v as *mut u8, 0, NET_HDR);
            core::ptr::copy_nonoverlapping(frame.as_ptr(), (v + NET_HDR as u64) as *mut u8, n);
        }
        let d = self.tx.desc + u64::from(id) * 16;
        w64(d, p);
        w32(d + 8, (NET_HDR + n) as u32);
        w16(d + 12, 0);
        self.tx.push_avail(id);
        self.tx_frames += 1;
    }
}

fn setup_queue(
    common: u64,
    notify_base: u64,
    mult: u32,
    index: u16,
    receive: bool,
    irq: &mut u32,
) -> Result<Queue, &'static str> {
    w16(common + 0x16, index);
    let max = r16(common + 0x18);
    if max == 0 {
        return Err("coada virtio lipsește");
    }
    let size = max.min(QUEUE_MAX);
    w16(common + 0x18, size);
    let page = || djenner_rt::dma_alloc(DEVICE).map_err(|_| "memorie DMA insuficientă");
    let (desc, desc_p) = page()?;
    let (avail, avail_p) = page()?;
    let (used, used_p) = page()?;
    let mut bufs = Vec::with_capacity(usize::from(size));
    for _ in 0..size.div_ceil(2) {
        let (v, p) = page()?;
        bufs.push((v, p));
        bufs.push((v + BUF as u64, p + BUF as u64));
    }
    bufs.truncate(usize::from(size));
    for (i, &(_, p)) in bufs.iter().enumerate() {
        let d = desc + i as u64 * 16;
        w64(d, p);
        w32(d + 8, BUF as u32);
        w16(d + 12, if receive { 2 } else { 0 }); // VIRTQ_DESC_F_WRITE
        w16(d + 14, 0);
    }
    w64(common + 0x20, desc_p);
    w64(common + 0x28, avail_p);
    w64(common + 0x30, used_p);
    if *irq != 0 {
        w16(common + 0x1A, 0); // intrarea MSI-X 0 (programată de kernel)
        if r16(common + 0x1A) == 0xFFFF {
            *irq = 0; // dispozitivul a refuzat vectorul: interogăm periodic
        }
    } else {
        w16(common + 0x1A, 0xFFFF);
    }
    let notify = notify_base + u64::from(r16(common + 0x1E)) * u64::from(mult);
    w16(common + 0x1C, 1);
    Ok(Queue {
        index,
        size,
        desc,
        avail,
        used,
        free: if receive {
            Vec::new()
        } else {
            (0..size).rev().collect()
        },
        bufs,
        last_used: 0,
        notify,
    })
}

// ---------------------------------------------------------------- smoltcp

struct Rx {
    buf: Vec<u8>,
}

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.buf)
    }
}

struct Tx<'a> {
    nic: &'a mut Nic,
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0u8; len];
        let r = f(&mut b);
        self.nic.tx_send(&b);
        r
    }
}

impl phy::Device for Nic {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let mut buf = vec![0u8; BUF];
        let n = self.rx_pop(&mut buf)?;
        buf.truncate(n);
        Some((Rx { buf }, Tx { nic: self }))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        self.tx_reclaim();
        if self.tx.free.is_empty() {
            None
        } else {
            Some(Tx { nic: self })
        }
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ethernet;
        c.max_transmission_unit = 1514;
        c.max_burst_size = Some(1);
        c
    }
}

// ---------------------------------------------------------------- serviciul

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tcp,
}

struct Sock {
    handle: SocketHandle,
    owner: u32,
    kind: Kind,
    remote: (Ipv4Address, u16),
}

enum Op {
    Ping {
        reply: Handle,
        seq: u16,
        sent: u64,
        deadline: u64,
    },
    Dns {
        /// `None` = interogarea pazei (fără client).
        reply: Option<Handle>,
        name: String,
        query: dns::QueryHandle,
        deadline: u64,
    },
    Connect {
        reply: Handle,
        id: u32,
        deadline: u64,
    },
    Recv {
        reply: Handle,
        id: u32,
        max: usize,
        deadline: u64,
    },
    Udp {
        reply: Handle,
        handle: SocketHandle,
        deadline: u64,
    },
}

struct Net {
    nic: Nic,
    iface: Interface,
    sockets: SocketSet<'static>,
    dhcp: SocketHandle,
    dns: SocketHandle,
    icmp: SocketHandle,
    configured: bool,
    gateway: Option<Ipv4Address>,
    dns_server: Option<Ipv4Address>,
    socks: BTreeMap<u32, Sock>,
    closing: Vec<SocketHandle>,
    ops: Vec<Op>,
    next_id: u32,
    next_port: u16,
    next_seq: u16,
    irqs: u64,
    guard: Guard,
}

/// Paza punctelor de inferență.
#[derive(Default)]
struct Guard {
    gateway: u32,
    /// Numele și porturile păzite (din kernel).
    hosts: Vec<(String, u16)>,
    /// Adresele rezolvate: (IP, port).
    addrs: Vec<([u8; 4], u16)>,
    last_try: u64,
    refused: u64,
}

impl Guard {
    fn resolved(&self, name: &str) -> bool {
        self.hosts
            .iter()
            .filter(|(h, _)| h.eq_ignore_ascii_case(name))
            .all(|(_, p)| self.addrs.iter().any(|(_, ap)| ap == p))
    }

    fn learn(&mut self, name: &str, ip: [u8; 4]) {
        for (h, port) in &self.hosts {
            if h.eq_ignore_ascii_case(name) && !self.addrs.contains(&(ip, *port)) {
                self.addrs.push((ip, *port));
            }
        }
    }

    /// `Some(motiv)` dacă `sender` nu are voie la `dst:port`.
    fn blocks(&self, sender: u32, dst: [u8; 4], port: u16) -> Option<&'static str> {
        if self.hosts.is_empty() || sender == self.gateway {
            return None;
        }
        if self.addrs.contains(&(dst, port)) {
            return Some(
                "punct de inferență păzit: doar gateway-ul AI (serviciul ai) se conectează la model",
            );
        }
        // Un nume păzit încă nerezolvat: portul lui e refuzat tuturor celorlalți.
        let unresolved = self
            .hosts
            .iter()
            .any(|(h, p)| *p == port && net::parse_ipv4(h).is_none() && !self.resolved(h));
        unresolved.then_some(
            "punct de inferență păzit (adresa încă nerezolvată): doar gateway-ul AI se conectează",
        )
    }
}

fn now_ns() -> u64 {
    djenner_rt::clock_ns()
}

fn instant() -> Instant {
    Instant::from_micros((now_ns() / 1000) as i64)
}

fn answer(to: Handle, lbl: u32, ok: bool, data: &[u8]) {
    let flags = if ok {
        MessageFlags::REPLY
    } else {
        MessageFlags::REPLY.with(MessageFlags::ERROR)
    };
    let n = data.len().min(PAYLOAD_MAX);
    let _ = djenner_rt::send(to, lbl, flags, &data[..n], &[]);
    let _ = djenner_rt::handle_close(to);
}

fn fail(to: Handle, lbl: u32, why: &str) {
    answer(to, lbl, false, why.as_bytes());
}

fn ip4(b: &[u8]) -> Ipv4Address {
    Ipv4Address::new(b[0], b[1], b[2], b[3])
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Termenul unei cereri (ms din cerere, limitat la 30 s).
fn deadline(ms: u32) -> u64 {
    now_ns() + u64::from(ms.clamp(1, 30_000)) * 1_000_000
}

impl Net {
    fn new(mut nic: Nic) -> Self {
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(nic.mac)));
        config.random_seed = now_ns();
        let iface = Interface::new(config, &mut nic, instant());
        let mut sockets = SocketSet::new(Vec::new());
        let dhcp = sockets.add(dhcpv4::Socket::new());
        let dns = sockets.add(dns::Socket::new(&[], Vec::new()));
        let mut ping = icmp::Socket::new(
            icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 4], vec![0; 2048]),
            icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 4], vec![0; 2048]),
        );
        let _ = ping.bind(icmp::Endpoint::Ident(PING_IDENT));
        let icmp = sockets.add(ping);
        Self {
            nic,
            iface,
            sockets,
            dhcp,
            dns,
            icmp,
            configured: false,
            gateway: None,
            dns_server: None,
            socks: BTreeMap::new(),
            closing: Vec::new(),
            ops: Vec::new(),
            next_id: 1,
            next_port: 49152,
            next_seq: 1,
            irqs: 0,
            guard: Guard::default(),
        }
    }

    fn port(&mut self) -> u16 {
        let p = self.next_port;
        self.next_port = if p >= 65000 { 49152 } else { p + 1 };
        p
    }

    fn poll(&mut self) {
        self.iface.poll(instant(), &mut self.nic, &mut self.sockets);
        let event = self.sockets.get_mut::<dhcpv4::Socket>(self.dhcp).poll();
        match event {
            Some(dhcpv4::Event::Configured(c)) => {
                let (addr, router) = (c.address, c.router);
                let dns_server = c.dns_servers.first().copied();
                self.iface.update_ip_addrs(|a| {
                    a.clear();
                    let _ = a.push(IpCidr::Ipv4(addr));
                });
                match router {
                    Some(r) => {
                        let _ = self.iface.routes_mut().add_default_ipv4_route(r);
                    }
                    None => {
                        self.iface.routes_mut().remove_default_ipv4_route();
                    }
                }
                if let Some(d) = dns_server {
                    self.sockets
                        .get_mut::<dns::Socket>(self.dns)
                        .update_servers(&[IpAddress::Ipv4(d)]);
                }
                self.configured = true;
                self.gateway = router;
                self.dns_server = dns_server;
                let mut t = djenner_rt::Text::<200>::new();
                let _ = write!(t, "retea: DHCP — adresa {addr}");
                if let Some(r) = router {
                    let _ = write!(t, ", ruta implicită {r}");
                }
                if let Some(d) = dns_server {
                    let _ = write!(t, ", DNS {d}");
                }
                djenner_rt::log(t.as_str());
            }
            Some(dhcpv4::Event::Deconfigured) => {
                self.iface.update_ip_addrs(|a| a.clear());
                self.iface.routes_mut().remove_default_ipv4_route();
                if self.configured {
                    djenner_rt::log("retea: configurația DHCP a fost pierdută");
                }
                self.configured = false;
            }
            None => {}
        }
        // Socket-urile închise la cerere dispar când conexiunea s-a terminat.
        let sockets = &mut self.sockets;
        self.closing.retain(|h| {
            let s = sockets.get::<tcp::Socket>(*h);
            if matches!(s.state(), tcp::State::Closed | tcp::State::TimeWait) {
                sockets.remove(*h);
                false
            } else {
                true
            }
        });
    }

    fn status(&self) -> net::NetStatus {
        let ip = self.iface.ipv4_addr();
        let prefix = self.iface.ip_addrs().first().map_or(0, IpCidr::prefix_len);
        net::NetStatus {
            mac: self.nic.mac,
            link_up: 1,
            dhcp: u8::from(self.configured),
            ip: ip.map_or([0; 4], |a| a.octets()),
            prefix,
            gateway: self.gateway.map_or([0; 4], |a| a.octets()),
            dns: self.dns_server.map_or([0; 4], |a| a.octets()),
            rx_frames: self.nic.rx_frames,
            tx_frames: self.nic.tx_frames,
            errors: self.nic.errors,
            irqs: self.irqs,
        }
    }

    fn owned(&self, owner: u32) -> usize {
        self.socks.values().filter(|s| s.owner == owner).count()
    }

    /// Socket-ul `id` al procesului `owner` (altfel refuz: izolarea între procese).
    fn sock(&self, id: u32, owner: u32) -> Result<&Sock, &'static str> {
        match self.socks.get(&id) {
            Some(s) if s.owner == owner => Ok(s),
            Some(_) => Err("socket-ul aparține altui proces"),
            None => Err("socket inexistent"),
        }
    }

    fn handle(&mut self, lbl: u32, sender: u32, p: &[u8], reply: Handle) {
        match lbl {
            label::PING => answer(reply, lbl, true, b"pong"),
            label::STATUS => {
                let s = self.status();
                let mut t = djenner_rt::Text::<256>::new();
                let [a, b, c, d] = s.ip;
                let _ = write!(
                    t,
                    "retea: {} · adresa {a}.{b}.{c}.{d}/{} · cadre primite {} / trimise {} · \
                     erori {} · întreruperi {} · socket-uri {}",
                    if s.dhcp == 1 {
                        "configurată (DHCP)"
                    } else {
                        "fără adresă încă"
                    },
                    s.prefix,
                    s.rx_frames,
                    s.tx_frames,
                    s.errors,
                    s.irqs,
                    self.socks.len()
                );
                answer(reply, lbl, true, t.as_str().as_bytes());
            }
            net::STATUS => answer(reply, lbl, true, &self.status().encode()),
            net::PING => {
                if p.len() < 8 {
                    return fail(reply, lbl, "cerere ping invalidă");
                }
                let dst = ip4(p);
                let seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1);
                let repr = Icmpv4Repr::EchoRequest {
                    ident: PING_IDENT,
                    seq_no: seq,
                    data: b"DJENNER-ping",
                };
                let s = self.sockets.get_mut::<icmp::Socket>(self.icmp);
                match s.send(repr.buffer_len(), IpAddress::Ipv4(dst)) {
                    Ok(buf) => {
                        let mut pkt = Icmpv4Packet::new_unchecked(buf);
                        repr.emit(&mut pkt, &ChecksumCapabilities::default());
                        self.ops.push(Op::Ping {
                            reply,
                            seq,
                            sent: now_ns(),
                            deadline: deadline(u32_at(p, 4)),
                        });
                    }
                    Err(_) => fail(reply, lbl, "coada ICMP este plină; încercați din nou"),
                }
            }
            net::DNS => {
                let Ok(name) = core::str::from_utf8(p) else {
                    return fail(reply, lbl, "numele nu este text valid");
                };
                if !self.configured {
                    return fail(reply, lbl, "rețeaua nu este configurată încă (DHCP)");
                }
                let name = name.trim();
                let valid = !name.is_empty()
                    && name.len() <= 253
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-');
                if !valid {
                    return fail(reply, lbl, "nume de domeniu invalid");
                }
                let cx = self.iface.context();
                let s = self.sockets.get_mut::<dns::Socket>(self.dns);
                match s.start_query(cx, name, DnsQueryType::A) {
                    Ok(query) => self.ops.push(Op::Dns {
                        reply: Some(reply),
                        name: name.into(),
                        query,
                        deadline: deadline(5000),
                    }),
                    Err(_) => fail(reply, lbl, "interogarea DNS nu a putut porni"),
                }
            }
            net::TCP_CONNECT => {
                if p.len() < 10 {
                    return fail(reply, lbl, "cerere de conexiune invalidă");
                }
                let limit = if sender == self.guard.gateway && self.guard.gateway != 0 {
                    MAX_PER_GATEWAY
                } else {
                    MAX_PER_OWNER
                };
                if self.socks.len() >= MAX_SOCKETS || self.owned(sender) >= limit {
                    return fail(reply, lbl, "prea multe conexiuni deschise");
                }
                if !self.configured {
                    return fail(reply, lbl, "rețeaua nu este configurată încă (DHCP)");
                }
                let (dst, port) = (ip4(p), u16_at(p, 4));
                if port == 0 {
                    return fail(reply, lbl, "portul 0 nu este valid");
                }
                if let Some(why) = self.guard.blocks(sender, dst.octets(), port) {
                    self.guard.refused += 1;
                    djenner_rt::log_with(
                        djenner_rt::abi::log::LogLevel::Warn,
                        &alloc::format!(
                            "retea: conexiune refuzată — procesul {sender} → {dst}:{port} ({why})"
                        ),
                    );
                    let _ = djenner_rt::sec_append(
                        AUDIT,
                        djenner_rt::abi::secev::EventKind::NetBlocked,
                        djenner_rt::abi::secev::Severity::Medium,
                        sender,
                        [
                            u64::from(u32::from_be_bytes(dst.octets())),
                            u64::from(port),
                            0,
                        ],
                        "ocolirea gateway-ului AI",
                    );
                    return fail(reply, lbl, why);
                }
                let mut s = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0; 16 * 1024]),
                    tcp::SocketBuffer::new(vec![0; 16 * 1024]),
                );
                s.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
                let local = self.port();
                if s.connect(self.iface.context(), (IpAddress::Ipv4(dst), port), local)
                    .is_err()
                {
                    return fail(reply, lbl, "adresa nu poate fi contactată");
                }
                let handle = self.sockets.add(s);
                let id = self.next_id;
                self.next_id += 1;
                self.socks.insert(
                    id,
                    Sock {
                        handle,
                        owner: sender,
                        kind: Kind::Tcp,
                        remote: (dst, port),
                    },
                );
                djenner_rt::logf!("retea: conexiune TCP {id} — procesul {sender} → {dst}:{port}");
                self.ops.push(Op::Connect {
                    reply,
                    id,
                    deadline: deadline(u32_at(p, 6)),
                });
            }
            net::TCP_SEND => {
                if p.len() < 4 {
                    return fail(reply, lbl, "cerere invalidă");
                }
                let handle = match self.sock(u32_at(p, 0), sender) {
                    Ok(s) => s.handle,
                    Err(why) => return fail(reply, lbl, why),
                };
                let s = self.sockets.get_mut::<tcp::Socket>(handle);
                if !s.may_send() {
                    return fail(reply, lbl, "conexiunea nu mai permite trimiterea");
                }
                match s.send_slice(&p[4..]) {
                    Ok(n) => answer(reply, lbl, true, &(n as u32).to_le_bytes()),
                    Err(_) => fail(reply, lbl, "trimiterea a eșuat"),
                }
            }
            net::TCP_RECV => {
                if p.len() < 10 {
                    return fail(reply, lbl, "cerere invalidă");
                }
                let id = u32_at(p, 0);
                if let Err(why) = self.sock(id, sender) {
                    return fail(reply, lbl, why);
                }
                let max = usize::from(u16_at(p, 4)).clamp(1, PAYLOAD_MAX - 1);
                self.ops.push(Op::Recv {
                    reply,
                    id,
                    max,
                    deadline: deadline(u32_at(p, 6)),
                });
            }
            net::TCP_CLOSE => {
                if p.len() < 4 {
                    return fail(reply, lbl, "cerere invalidă");
                }
                let id = u32_at(p, 0);
                if let Err(why) = self.sock(id, sender) {
                    return fail(reply, lbl, why);
                }
                if let Some(s) = self.socks.remove(&id) {
                    self.sockets.get_mut::<tcp::Socket>(s.handle).close();
                    self.closing.push(s.handle);
                }
                answer(reply, lbl, true, &[]);
            }
            net::UDP_QUERY => {
                if p.len() < 11 {
                    return fail(reply, lbl, "cerere UDP invalidă");
                }
                if !self.configured {
                    return fail(reply, lbl, "rețeaua nu este configurată încă (DHCP)");
                }
                let (dst, port) = (ip4(p), u16_at(p, 4));
                let mut s = udp::Socket::new(
                    udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]),
                    udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]),
                );
                let local = self.port();
                if s.bind(local).is_err()
                    || s.send_slice(&p[10..], (IpAddress::Ipv4(dst), port))
                        .is_err()
                {
                    return fail(reply, lbl, "datagrama nu a putut fi trimisă");
                }
                let handle = self.sockets.add(s);
                self.ops.push(Op::Udp {
                    reply,
                    handle,
                    deadline: deadline(u32_at(p, 6)),
                });
            }
            net::CONNECTIONS => {
                let mut t = String::new();
                for (id, s) in &self.socks {
                    let st = self.sockets.get::<tcp::Socket>(s.handle).state();
                    let kind = match s.kind {
                        Kind::Tcp => "TCP",
                    };
                    let _ = writeln!(
                        t,
                        "socket {id} · {kind} · procesul {} → {}:{} · {st}",
                        s.owner, s.remote.0, s.remote.1
                    );
                }
                if t.is_empty() {
                    t.push_str("nicio conexiune deschisă\n");
                }
                answer(reply, lbl, true, t.as_bytes());
            }
            _ => fail(reply, lbl, "cerere necunoscută"),
        }
    }

    /// Termină operațiile care au primit rezultat sau au expirat.
    fn complete(&mut self) {
        let now = now_ns();
        // Răspunsurile la ping din coada socket-ului ICMP.
        let mut replies: Vec<u16> = Vec::new();
        {
            let s = self.sockets.get_mut::<icmp::Socket>(self.icmp);
            while let Ok((data, _)) = s.recv() {
                if let Ok(pkt) = Icmpv4Packet::new_checked(data)
                    && let Ok(Icmpv4Repr::EchoReply { ident, seq_no, .. }) =
                        Icmpv4Repr::parse(&pkt, &ChecksumCapabilities::default())
                    && ident == PING_IDENT
                {
                    replies.push(seq_no);
                }
            }
        }
        let ops = core::mem::take(&mut self.ops);
        for op in ops {
            if let Some(op) = self.step(op, now, &replies) {
                self.ops.push(op);
            }
        }
    }

    /// `net::DROP_OWNER` de la kernel: procesul a fost izolat de rețea; conexiunile lui se închid.
    fn drop_owner(&mut self, owner: u32) {
        let ids: Vec<u32> = self
            .socks
            .iter()
            .filter(|(_, s)| s.owner == owner)
            .map(|(id, _)| *id)
            .collect();
        for id in &ids {
            if let Some(s) = self.socks.remove(id) {
                self.sockets.get_mut::<tcp::Socket>(s.handle).close();
                self.closing.push(s.handle);
            }
        }
        djenner_rt::log(&alloc::format!(
            "retea: procesul {owner} izolat de rețea de kernel — {} conexiuni închise",
            ids.len()
        ));
    }

    /// `net::GUARD` de la kernel: gateway-ul și punctele de inferență păzite.
    fn set_guard(&mut self, p: &[u8]) {
        if p.len() < 5 {
            return;
        }
        let gw = u32_at(p, 0);
        let n = usize::from(p[4]);
        let mut at = 5;
        let mut hosts = Vec::new();
        for _ in 0..n {
            let Some(&hl) = p.get(at + 2) else { break };
            let Some(h) = p.get(at + 3..at + 3 + usize::from(hl)) else {
                break;
            };
            let Ok(h) = core::str::from_utf8(h) else {
                break;
            };
            hosts.push((String::from(h), u16_at(p, at)));
            at += 3 + usize::from(hl);
        }
        self.guard.gateway = gw;
        self.guard.addrs = hosts
            .iter()
            .filter_map(|(h, port)| net::parse_ipv4(h).map(|ip| (ip, *port)))
            .collect();
        self.guard.hosts = hosts;
        self.guard.last_try = 0;
        djenner_rt::logf!(
            "retea: paza punctelor de inferență — doar procesul {gw} (gateway-ul AI) se conectează la {} puncte",
            self.guard.hosts.len()
        );
    }

    /// Rezolvă numele păzite încă nerezolvate (la cel mult 3 s).
    fn guard_tick(&mut self) {
        let now = now_ns();
        if !self.configured || now.saturating_sub(self.guard.last_try) < 3_000_000_000 {
            return;
        }
        let todo: Vec<String> = self
            .guard
            .hosts
            .iter()
            .filter(|(h, _)| net::parse_ipv4(h).is_none() && !self.guard.resolved(h))
            .map(|(h, _)| h.clone())
            .collect();
        if todo.is_empty() {
            return;
        }
        self.guard.last_try = now;
        for name in todo {
            let pending = self
                .ops
                .iter()
                .any(|o| matches!(o, Op::Dns { reply: None, name: n, .. } if *n == name));
            if pending {
                continue;
            }
            let cx = self.iface.context();
            let s = self.sockets.get_mut::<dns::Socket>(self.dns);
            if let Ok(query) = s.start_query(cx, &name, DnsQueryType::A) {
                self.ops.push(Op::Dns {
                    reply: None,
                    name,
                    query,
                    deadline: deadline(5000),
                });
            }
        }
    }

    /// Avansează o operație; `Some` dacă încă așteaptă.
    fn step(&mut self, op: Op, now: u64, pings: &[u16]) -> Option<Op> {
        match op {
            Op::Ping {
                reply,
                seq,
                sent,
                deadline,
            } => {
                if pings.contains(&seq) {
                    let us = ((now - sent) / 1000) as u32;
                    answer(reply, net::PING, true, &us.to_le_bytes());
                    None
                } else if now >= deadline {
                    fail(reply, net::PING, "fără răspuns (timp expirat)");
                    None
                } else {
                    Some(op)
                }
            }
            Op::Dns {
                reply,
                name,
                query,
                deadline,
            } => {
                let s = self.sockets.get_mut::<dns::Socket>(self.dns);
                let r = s.get_query_result(query);
                if matches!(r, Err(dns::GetQueryResultError::Pending)) && now < deadline {
                    return Some(Op::Dns {
                        reply,
                        name,
                        query,
                        deadline,
                    });
                }
                let res = match r {
                    Ok(addrs) => match addrs.first().map(|a| match a {
                        IpAddress::Ipv4(v) => *v,
                    }) {
                        Some(v) => Ok(v),
                        None => Err("domeniul nu are adresă IPv4"),
                    },
                    Err(dns::GetQueryResultError::Pending) => {
                        s.cancel_query(query);
                        Err("serverul DNS nu a răspuns")
                    }
                    Err(_) => Err("domeniul nu a fost găsit"),
                };
                // Orice rezolvare a unui nume păzit îi adaugă adresa la pază.
                if let Ok(v) = res {
                    self.guard.learn(&name, v.octets());
                }
                if let Some(reply) = reply {
                    match res {
                        Ok(v) => answer(reply, net::DNS, true, &v.octets()),
                        Err(why) => fail(reply, net::DNS, why),
                    }
                }
                None
            }
            Op::Connect {
                reply,
                id,
                deadline,
            } => {
                let Some(handle) = self.socks.get(&id).map(|s| s.handle) else {
                    fail(reply, net::TCP_CONNECT, "conexiunea a fost închisă");
                    return None;
                };
                let state = self.sockets.get::<tcp::Socket>(handle).state();
                if state == tcp::State::Established {
                    answer(reply, net::TCP_CONNECT, true, &id.to_le_bytes());
                    None
                } else if state == tcp::State::Closed || now >= deadline {
                    self.socks.remove(&id);
                    self.sockets.remove(handle);
                    fail(
                        reply,
                        net::TCP_CONNECT,
                        if state == tcp::State::Closed {
                            "conexiune refuzată"
                        } else {
                            "conexiunea nu s-a stabilit (timp expirat)"
                        },
                    );
                    None
                } else {
                    Some(op)
                }
            }
            Op::Recv {
                reply,
                id,
                max,
                deadline,
            } => {
                let Some(handle) = self.socks.get(&id).map(|s| s.handle) else {
                    answer(reply, net::TCP_RECV, true, &[net::TCP_CLOSED]);
                    return None;
                };
                let s = self.sockets.get_mut::<tcp::Socket>(handle);
                if s.can_recv() {
                    let mut out = vec![0u8; max + 1];
                    out[0] = net::TCP_DATA;
                    let n = s.recv_slice(&mut out[1..]).unwrap_or(0);
                    answer(reply, net::TCP_RECV, true, &out[..n + 1]);
                    None
                } else if !s.may_recv() {
                    answer(reply, net::TCP_RECV, true, &[net::TCP_CLOSED]);
                    None
                } else if now >= deadline {
                    answer(reply, net::TCP_RECV, true, &[net::TCP_DATA]);
                    None
                } else {
                    Some(op)
                }
            }
            Op::Udp {
                reply,
                handle,
                deadline,
            } => {
                let s = self.sockets.get_mut::<udp::Socket>(handle);
                let mut buf = vec![0u8; PAYLOAD_MAX];
                if let Ok((n, _)) = s.recv_slice(&mut buf) {
                    answer(reply, net::UDP_QUERY, true, &buf[..n]);
                    self.sockets.remove(handle);
                    None
                } else if now >= deadline {
                    fail(reply, net::UDP_QUERY, "fără răspuns UDP (timp expirat)");
                    self.sockets.remove(handle);
                    None
                } else {
                    Some(op)
                }
            }
        }
    }
}

fn main() -> i64 {
    if djenner_rt::heap::init(2 << 20).is_err() {
        djenner_rt::log("retea: memorie insuficientă pentru stivă");
        return 1;
    }
    let nic = match Nic::init() {
        Ok(n) => n,
        Err(why) => {
            djenner_rt::logf!("retea: placa nu a putut fi inițializată — {why}");
            return 2;
        }
    };
    let m = nic.mac;
    djenner_rt::logf!(
        "retea: placă virtio-net pornită — MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, \
         {} + {} buffere, {}",
        m[0],
        m[1],
        m[2],
        m[3],
        m[4],
        m[5],
        nic.rx.size,
        nic.tx.size,
        if nic.irq != 0 {
            "întreruperi MSI-X"
        } else {
            "fără întreruperi (interogare periodică)"
        }
    );
    let polling = nic.irq == 0;
    let mut net = Net::new(nic);
    let mut buf = vec![0u8; MESSAGE_MAX];
    loop {
        net.poll();
        net.complete();
        net.guard_tick();
        let now = instant();
        let mut wait = 50_000_000u64;
        if let Some(d) = net.iface.poll_delay(now, &net.sockets) {
            wait = wait.min(d.total_micros() * 1000);
        }
        if !net.ops.is_empty() {
            wait = wait.min(10_000_000);
        }
        if polling {
            wait = wait.min(5_000_000);
        }
        let b: &mut [u8; MESSAGE_MAX] = (&mut buf[..]).try_into().expect("MESSAGE_MAX");
        let m = match djenner_rt::recv_timeout(LISTEN, b, wait) {
            Ok(Some(m)) => m,
            Ok(None) => continue,
            Err(_) => {
                djenner_rt::log("retea: canalul de ascultare s-a închis; serviciul se oprește");
                return 3;
            }
        };
        let n = m.header.cap_count as usize;
        if m.header.sender == 0 && m.header.label == label::IRQ {
            net.irqs += 1;
            continue;
        }
        if m.header.sender == 0 && m.header.label == net::GUARD {
            let p = m.payload(b).to_vec();
            net.set_guard(&p);
            continue;
        }
        if m.header.sender == 0 && m.header.label == net::DROP_OWNER {
            let p = m.payload(b);
            if p.len() >= 4 {
                net.drop_owner(u32_at(p, 0));
            }
            continue;
        }
        let call = m.header.flags.contains(MessageFlags::CALL) && n > 0;
        for &c in &m.caps[..n.saturating_sub(usize::from(call))] {
            let _ = djenner_rt::handle_close(c);
        }
        if !call {
            continue; // fără capăt de răspuns: cererea nu poate primi rezultat
        }
        let reply = m.caps[n - 1];
        let payload = m.payload(b).to_vec();
        net.handle(m.header.label, m.header.sender, &payload, reply);
    }
}
