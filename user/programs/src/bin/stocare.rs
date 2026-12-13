//! Serviciul `stocare` (ADR-0013): driverul discului virtio-blk, care rulează în inelul 3,
//! sistemul de fișiere DJFS și jurnalul persistent cu lanț de hash-uri SHA-256.
//!
//! Handle 1 = canalul de ascultare, handle 2 = capabilitatea `Device` a discului.
//! Protocolul: `djenner_abi::store`. Spațiul de nume al unui client vine **doar** din
//! legătura `BIND` trimisă de kernel (expeditor 0); kernelul însuși folosește `sistem`.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{Ordering, fence};
use djenner_rt::Handle;
use djenner_rt::abi::ipc::{MESSAGE_MAX, MessageFlags, PAYLOAD_MAX};
use djenner_rt::abi::log::LogLevel;
use djenner_rt::abi::secev::RECORD_SIZE;
use djenner_rt::abi::store as st;
use djenner_sec::chain::{self as secchain, Start};
use djenner_store::chain::{self, Kind};
use djenner_store::fs::{self, BLOCK, BlockDevice, DevError, FLAG_APPEND_ONLY, Fs, FsError, Probe};

djenner_rt::entry!(main);
djenner_rt::global_heap!();

const LISTEN: Handle = 1;
const DEVICE: Handle = 2;
const SECTORS_PER_BLOCK: u64 = (BLOCK / 512) as u64;
const SYSTEM: &str = "sistem";
const JOURNAL: &str = "jurnal";
const JOURNAL_OLD: &str = "jurnal.1";
const BOOTS: &str = "porniri";
/// Copia persistentă a jurnalului de securitate (ADR-0012): înregistrări de 160 o.
const SECURITY: &str = "securitate";
const SECURITY_OLD: &str = "securitate.1";
const SECURITY_BROKEN: &str = "securitate.rupt";
/// Capătul segmentului rotit (32 o): de aici pornește lanțul fișierului curent.
const SECURITY_START: &str = "securitate.inceput";
const SECURITY_ROTATE: u64 = 1536 * 1024;
/// Jurnalul se rotește la această mărime (segmentul vechi rămâne ca `jurnal.1`).
const JOURNAL_ROTATE: u64 = 1536 * 1024;
/// Date în lucru (`PUT` în etape) per proces.
const PENDING_MAX: usize = 512 * 1024;
const PENDING_PROCS: usize = 8;
const BINDS_MAX: usize = 256;
/// Spațiile serviciilor de sistem pe care kernelul le poate lega (`BIND`).
const SERVICE_SPACES: &[&str] = &[djenner_rt::abi::store::APARARE_NS];

// ---------------------------------------------------------------- registre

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

// ---------------------------------------------------------------- virtio-blk

/// Discul virtio: o coadă, o cerere odată (antet, date, stare), interogare fără întreruperi.
struct Blk {
    blocks: u64,
    read_only: bool,
    desc: u64,
    avail: u64,
    used: u64,
    size: u16,
    notify: u64,
    last_used: u16,
    /// Pagina DMA cu antetul cererii (0..16) și octetul de stare (16).
    hdr: (u64, u64),
    /// Pagina DMA de date (un bloc DJFS).
    data: (u64, u64),
    reads: u64,
    writes: u64,
    errors: u64,
}

impl Blk {
    fn init() -> Result<Self, &'static str> {
        let info =
            djenner_rt::device_info(DEVICE).map_err(|_| "capabilitatea discului lipsește")?;
        if !info.is_virtio_blk() {
            return Err("dispozitivul nu este un disc virtio-blk");
        }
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
                    4 => device = map(bar, off, len.max(8))?,
                    _ => {}
                }
            }
            p = (cfg(p + 1, 1) & 0xFC) as u16;
        }
        if common == 0 || notify == 0 || device == 0 {
            return Err("discul nu expune interfața virtio modernă");
        }
        let status = common + 0x14;
        w8(status, 0);
        for _ in 0..100_000 {
            if r8(status) == 0 {
                break;
            }
        }
        w8(status, 1 | 2);
        w32(common, 0);
        let lo = r32(common + 4);
        w32(common, 1);
        let hi = r32(common + 4);
        if hi & 1 == 0 {
            return Err("discul nu suportă virtio 1.0 (VIRTIO_F_VERSION_1)");
        }
        let read_only = lo & (1 << 5) != 0; // VIRTIO_BLK_F_RO
        w32(common + 8, 0);
        w32(common + 0xC, lo & (1 << 5));
        w32(common + 8, 1);
        w32(common + 0xC, 1);
        w8(status, 1 | 2 | 8);
        if r8(status) & 8 == 0 {
            return Err("discul a refuzat funcțiile negociate");
        }
        w16(common + 0x10, 0xFFFF);
        w16(common + 0x16, 0);
        let max = r16(common + 0x18);
        if max < 3 {
            return Err("coada discului lipsește sau e prea mică");
        }
        let size = max.min(8);
        w16(common + 0x18, size);
        let page = || djenner_rt::dma_alloc(DEVICE).map_err(|_| "memorie DMA insuficientă");
        let (desc, desc_p) = page()?;
        let (avail, avail_p) = page()?;
        let (used, used_p) = page()?;
        let hdr = page()?;
        let data = page()?;
        w64(common + 0x20, desc_p);
        w64(common + 0x28, avail_p);
        w64(common + 0x30, used_p);
        w16(common + 0x1A, 0xFFFF); // fără vector: interogăm
        let notify = notify + u64::from(r16(common + 0x1E)) * u64::from(mult);
        w16(common + 0x1C, 1);
        w8(status, 1 | 2 | 8 | 4);
        let sectors = u64::from(r32(device)) | (u64::from(r32(device + 4)) << 32);
        Ok(Self {
            blocks: sectors / SECTORS_PER_BLOCK,
            read_only,
            desc,
            avail,
            used,
            size,
            notify,
            last_used: 0,
            hdr,
            data,
            reads: 0,
            writes: 0,
            errors: 0,
        })
    }

    /// O cerere sincronă: tipul 0 = citire, 1 = scriere, pentru blocul `n`.
    fn request(&mut self, kind: u32, n: u64) -> Result<(), DevError> {
        if n >= self.blocks || (kind == 1 && self.read_only) {
            self.errors += 1;
            return Err(DevError);
        }
        let (hv, hp) = self.hdr;
        w32(hv, kind);
        w32(hv + 4, 0);
        w64(hv + 8, n * SECTORS_PER_BLOCK);
        w8(hv + 16, 0xFF);
        let d = self.desc;
        // 0: antetul (citit de dispozitiv)
        w64(d, hp);
        w32(d + 8, 16);
        w16(d + 12, 1); // NEXT
        w16(d + 14, 1);
        // 1: datele
        w64(d + 16, self.data.1);
        w32(d + 24, BLOCK as u32);
        w16(d + 28, if kind == 0 { 1 | 2 } else { 1 }); // NEXT | WRITE (la citire)
        w16(d + 30, 2);
        // 2: starea (scrisă de dispozitiv)
        w64(d + 32, hp + 16);
        w32(d + 40, 1);
        w16(d + 44, 2);
        w16(d + 46, 0);
        let i = r16(self.avail + 2);
        w16(self.avail + 4 + u64::from(i % self.size) * 2, 0);
        fence(Ordering::SeqCst);
        w16(self.avail + 2, i.wrapping_add(1));
        fence(Ordering::SeqCst);
        w16(self.notify, 0);
        // Interogare: întâi activ (cererile durează de regulă zeci de µs), apoi cu cedarea
        // procesorului; după 5 s cererea e declarată eșuată.
        let start = djenner_rt::clock_ns();
        let mut spins = 0u32;
        loop {
            fence(Ordering::SeqCst);
            if r16(self.used + 2) != self.last_used {
                self.last_used = self.last_used.wrapping_add(1);
                break;
            }
            spins += 1;
            if spins.is_multiple_of(256) {
                let now = djenner_rt::clock_ns();
                if now - start > 5_000_000_000 {
                    self.errors += 1;
                    return Err(DevError);
                }
                if now - start > 2_000_000 {
                    djenner_rt::yield_now();
                }
            }
            core::hint::spin_loop();
        }
        if r8(hv + 16) != 0 {
            self.errors += 1;
            return Err(DevError);
        }
        Ok(())
    }
}

impl BlockDevice for Blk {
    fn blocks(&self) -> u64 {
        self.blocks
    }
    fn read(&mut self, n: u64, buf: &mut [u8; BLOCK]) -> Result<(), DevError> {
        self.request(0, n)?;
        // SAFETY: pagina DMA de date are BLOCK octeți și aparține acestui proces.
        let src = unsafe { core::slice::from_raw_parts(self.data.0 as *const u8, BLOCK) };
        buf.copy_from_slice(src);
        self.reads += 1;
        Ok(())
    }
    fn write(&mut self, n: u64, buf: &[u8; BLOCK]) -> Result<(), DevError> {
        // SAFETY: ca la `read`.
        let dst = unsafe { core::slice::from_raw_parts_mut(self.data.0 as *mut u8, BLOCK) };
        dst.copy_from_slice(buf);
        self.request(1, n)?;
        self.writes += 1;
        Ok(())
    }
}

// ---------------------------------------------------------------- serviciul

struct Pending {
    name: String,
    data: Vec<u8>,
    append: bool,
}

struct Journal {
    head: [u8; 32],
    seq: u64,
    records: u64,
    /// Starea lanțului la montare (text pentru `STATUS`).
    state: String,
}

/// Copia jurnalului de securitate.
struct SecCopy {
    head: [u8; 32],
    seq: u64,
    records: u64,
    /// Explicația rupturii găsite la montare (segmentul e în carantină).
    broken: Option<String>,
    state: String,
    /// Gol din lotul anterior încă nedeclarat de kernel (declarația vine într-un lot următor).
    pending_gap: Option<secchain::PendingGap>,
}

struct Store {
    sec: SecCopy,
    fs: Option<Fs<Blk>>,
    error: String,
    boot: u64,
    binds: BTreeMap<u32, String>,
    /// Spațiile serviciilor de sistem (`serviciu/<nume>`): exact un proces, cel legat ultima
    /// dată de kernel (repornirea serviciului revocă procesul vechi); nu se evacuează.
    services: BTreeMap<String, u32>,
    pending: BTreeMap<u32, Pending>,
    journal: Journal,
    requests: u64,
    denied: u64,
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

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(x)
}

/// `lungime:u8 text` de la `off`; întoarce textul și poziția de după.
fn short_str(p: &[u8], off: usize) -> Result<(&str, usize), String> {
    let n = *p.get(off).ok_or("cerere trunchiată")? as usize;
    let s = p.get(off + 1..off + 1 + n).ok_or("cerere trunchiată")?;
    let s = core::str::from_utf8(s).map_err(|_| "nume care nu este UTF-8")?;
    Ok((s, off + 1 + n))
}

fn hex(h: &[u8; 32]) -> String {
    let mut s = String::new();
    for b in &h[..8] {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn level_name(v: u8) -> &'static str {
    match LogLevel::from_raw(v) {
        Some(LogLevel::Error) => "EROARE",
        Some(LogLevel::Warn) => "AVERT",
        Some(LogLevel::Info) => "INFO",
        Some(LogLevel::Debug) => "DEPAN",
        Some(LogLevel::Trace) => "URMĂR",
        None => "?",
    }
}

impl Store {
    /// Montează discul: DJFS existent, formatare dacă e gol, refuz dacă e străin.
    fn mount(blk: Blk) -> Result<Fs<Blk>, String> {
        let mut blk = blk;
        let probe = Fs::probe(&mut blk).map_err(|e| e.ro())?;
        match probe {
            Probe::Djfs => Fs::mount(blk).map_err(|e| e.ro()),
            Probe::Blank => {
                djenner_rt::log("stocare: disc gol; îl formatez DJFS");
                Fs::format(blk, "djenner-date").map_err(|e| e.ro())
            }
            Probe::Foreign => Err(
                "discul conține alte date (nu DJFS); nu îl formatez fără aprobarea administratorului"
                    .to_string(),
            ),
        }
    }

    /// Verifică lanțul jurnalului (segmentul vechi, apoi cel curent).
    fn verify_journal(fs: &mut Fs<Blk>) -> Result<Journal, String> {
        let mut prev = chain::genesis();
        let mut old_records = 0;
        if fs.stat(SYSTEM, JOURNAL_OLD).is_ok() {
            let old = fs.read(SYSTEM, JOURNAL_OLD).map_err(|e| e.ro())?;
            let start = if old.len() >= chain::HEADER {
                let mut p = [0u8; 32];
                p.copy_from_slice(&old[24..56]);
                p
            } else {
                prev
            };
            let v = chain::verify(&old, start).map_err(|(off, n, why)| {
                format!("jurnal.1: înregistrarea {n} (octetul {off}): {}", why.ro())
            })?;
            prev = v.head;
            old_records = v.records;
        }
        let cur = match fs.read(SYSTEM, JOURNAL) {
            Ok(b) => b,
            Err(FsError::NotFound) => Vec::new(),
            Err(e) => return Err(e.ro()),
        };
        let v = chain::verify(&cur, prev).map_err(|(off, n, why)| {
            format!("jurnal: înregistrarea {n} (octetul {off}): {}", why.ro())
        })?;
        let (seq, records) = (v.last_seq, v.records);
        Ok(Journal {
            head: v.head,
            seq,
            records,
            state: format!(
                "lanț verificat: {} înregistrări (+{old_records} în segmentul vechi), capăt {}",
                records,
                hex(&v.head)
            ),
        })
    }

    fn start(&mut self) {
        let blk = match Blk::init() {
            Ok(b) => b,
            Err(e) => {
                self.error = e.to_string();
                djenner_rt::log_with(LogLevel::Error, &format!("stocare: {e}"));
                return;
            }
        };
        let (blocks, ro) = (blk.blocks, blk.read_only);
        let mut fs = match Self::mount(blk) {
            Ok(f) => f,
            Err(e) => {
                djenner_rt::log_with(LogLevel::Error, &format!("stocare: {e}"));
                self.error = e;
                return;
            }
        };
        // Contorul de porniri: dovada simplă a persistenței.
        let boot = fs
            .read(SYSTEM, BOOTS)
            .ok()
            .and_then(|b| core::str::from_utf8(&b).ok()?.trim().parse::<u64>().ok())
            .unwrap_or(0)
            + 1;
        let _ = fs.write(SYSTEM, BOOTS, boot.to_string().as_bytes(), 0);
        self.boot = boot;
        match Self::verify_journal(&mut fs) {
            Ok(j) => self.journal = j,
            Err(e) => {
                // Lanț rupt: nu continuăm peste el; segmentul se păstrează pentru analiză și
                // începe unul nou, iar ruptura rămâne în jurnal.
                djenner_rt::log_with(
                    LogLevel::Error,
                    &format!("stocare: INTEGRITATEA JURNALULUI COMPROMISĂ: {e}"),
                );
                let _ = fs.delete(SYSTEM, "jurnal.rupt", true);
                let _ = fs.rename(SYSTEM, JOURNAL, "jurnal.rupt");
                let _ = fs.delete(SYSTEM, JOURNAL_OLD, true);
                self.journal = Journal {
                    head: chain::genesis(),
                    seq: 0,
                    records: 0,
                    state: format!("lanț rupt la montare ({e}); segment nou început"),
                };
            }
        }
        self.sec = Self::verify_security(&mut fs);
        if let Some(why) = &self.sec.broken {
            djenner_rt::log_with(
                LogLevel::Error,
                &format!("stocare: JURNALUL DE SECURITATE PERSISTENT A FOST MODIFICAT: {why}"),
            );
            let _ = fs.delete(SYSTEM, SECURITY_BROKEN, true);
            let _ = fs.rename(SYSTEM, SECURITY, SECURITY_BROKEN);
            let _ = fs.delete(SYSTEM, SECURITY_START, true);
        } else if fs.stat(SYSTEM, SECURITY).map(|s| s.size).unwrap_or(0) > SECURITY_ROTATE {
            // Rotația, doar între porniri: segmentul nou se leagă de capătul celui vechi.
            let _ = fs.delete(SYSTEM, SECURITY_OLD, true);
            if fs.rename(SYSTEM, SECURITY, SECURITY_OLD).is_ok() {
                let _ = fs.write(SYSTEM, SECURITY_START, &self.sec.head, 0);
            }
        }
        let (used, total, files) = fs.usage();
        self.fs = Some(fs);
        self.append_record(Kind::Boot, format!("pornirea nr. {boot}").as_bytes());
        djenner_rt::log(&format!(
            "stocare: disc virtio-blk {} MiB{}, DJFS montat ({used}/{total} blocuri, {files} fișiere), pornirea nr. {boot} de pe acest disc",
            (blocks * BLOCK as u64) >> 20,
            if ro { " (doar citire)" } else { "" },
        ));
        djenner_rt::log(&format!(
            "stocare: jurnal persistent — {}",
            self.journal.state
        ));
    }

    /// Verifică copia jurnalului de securitate (lanțul calculat de kernel, ADR-0012).
    fn verify_security(fs: &mut Fs<Blk>) -> SecCopy {
        let start = match fs.read(SYSTEM, SECURITY_START) {
            Ok(b) if b.len() == 32 => {
                let mut h = [0u8; 32];
                h.copy_from_slice(&b);
                h
            }
            _ => [0; 32],
        };
        let data = match fs.read(SYSTEM, SECURITY) {
            Ok(b) => b,
            Err(FsError::NotFound) => Vec::new(),
            Err(e) => {
                return SecCopy {
                    head: [0; 32],
                    seq: 0,
                    records: 0,
                    broken: Some(e.ro()),
                    state: format!("ilizibil: {}", e.ro()),
                    pending_gap: None,
                };
            }
        };
        if data.is_empty() {
            return SecCopy {
                head: start,
                seq: 0,
                records: 0,
                broken: None,
                state: "gol (prima pornire cu jurnal de securitate)".into(),
                pending_gap: None,
            };
        }
        match secchain::verify(&data, Start::File(start)) {
            Ok(v) => SecCopy {
                head: v.head,
                seq: v.last.1,
                records: v.records as u64,
                broken: None,
                state: format!(
                    "lanț verificat: {} înregistrări din {} porniri, goluri declarate {}, capăt {}",
                    v.records,
                    v.boots,
                    v.declared_gaps,
                    hex(&v.head)
                ),
                pending_gap: None,
            },
            Err(b) => {
                let mut why = String::new();
                let _ = b.ro(&mut why);
                SecCopy {
                    head: [0; 32],
                    seq: 0,
                    records: 0,
                    broken: Some(why.clone()),
                    state: format!("LANȚ RUPT la montare ({why}); segment pus în carantină"),
                    pending_gap: None,
                }
            }
        }
    }

    /// `SEC_APPEND`: lot de la kernel, adăugat doar dacă continuă lanțul.
    fn sec_append(&mut self, p: &[u8]) -> Result<Vec<u8>, String> {
        if p.is_empty() || !p.len().is_multiple_of(RECORD_SIZE) {
            return Err("lot invalid".into());
        }
        let (v, pending) = secchain::verify_with(
            p,
            Start::After(self.sec.head, self.sec.seq),
            self.sec.pending_gap,
        )
        .map_err(|b| {
            let mut s = String::from("lotul nu continuă lanțul de pe disc: ");
            let _ = b.ro(&mut s);
            s
        })?;
        let fs = self.fs()?;
        fs.append(SYSTEM, SECURITY, p, FLAG_APPEND_ONLY)
            .map_err(|e| e.ro())?;
        self.sec.head = v.head;
        self.sec.seq = v.last.1;
        self.sec.records += v.records as u64;
        self.sec.pending_gap = pending;
        Ok(Vec::new())
    }

    /// Adaugă o înregistrare în lanțul jurnalului (cu rotație).
    fn append_record(&mut self, kind: Kind, data: &[u8]) {
        self.append_records(&[(kind, data.to_vec())]);
    }

    /// Adaugă înregistrări în lanțul jurnalului, într-o singură scriere pe disc (cu rotație).
    /// La eșecul scrierii, capătul lanțului din memorie nu avansează.
    fn append_records(&mut self, recs: &[(Kind, Vec<u8>)]) {
        let Some(fs) = self.fs.as_mut() else { return };
        if fs.stat(SYSTEM, JOURNAL).map(|s| s.size).unwrap_or(0) > JOURNAL_ROTATE {
            let _ = fs.delete(SYSTEM, JOURNAL_OLD, true);
            if fs.rename(SYSTEM, JOURNAL, JOURNAL_OLD).is_err() {
                return;
            }
        }
        let (mut head, mut seq) = (self.journal.head, self.journal.seq);
        let mut buf = Vec::new();
        for (kind, data) in recs {
            seq += 1;
            let (rec, h) = chain::encode(seq, djenner_rt::clock_ns(), *kind, &head, data);
            buf.extend_from_slice(&rec);
            head = h;
        }
        if fs.append(SYSTEM, JOURNAL, &buf, FLAG_APPEND_ONLY).is_ok() {
            self.journal.head = head;
            self.journal.seq = seq;
            self.journal.records += recs.len() as u64;
        }
    }

    /// Lot de linii de la kernel.
    fn journal_batch(&mut self, p: &[u8]) {
        let mut off = 0;
        let mut out: Vec<(Kind, String)> = Vec::new();
        while off + 19 <= p.len() {
            let kseq = u64_at(p, off);
            let level = p[off + 16];
            let len = u16_at(p, off + 17) as usize;
            let Some(text) = p.get(off + 19..off + 19 + len) else {
                break;
            };
            let text = String::from_utf8_lossy(text);
            off += 19 + len;
            match level {
                st::GAP => out.push((Kind::Gap, format!("p{}: {text}", self.boot))),
                _ => out.push((
                    Kind::Line,
                    format!("p{}#{kseq} {} {text}", self.boot, level_name(level)),
                )),
            }
        }
        let recs: Vec<(Kind, Vec<u8>)> =
            out.into_iter().map(|(k, t)| (k, t.into_bytes())).collect();
        self.append_records(&recs);
    }

    fn fs(&mut self) -> Result<&mut Fs<Blk>, String> {
        let e = &self.error;
        self.fs
            .as_mut()
            .ok_or_else(|| format!("stocarea nu este disponibilă: {e}"))
    }

    /// Spațiul de nume al expeditorului.
    fn ns_of(&self, sender: u32) -> Result<String, String> {
        if sender == 0 {
            return Ok(SYSTEM.to_string());
        }
        if let Some((ns, _)) = self.services.iter().find(|(_, p)| **p == sender) {
            return Ok(ns.clone());
        }
        self.binds.get(&sender).cloned().ok_or_else(|| {
            "procesul nu are spațiu de stocare (doar agenții porniți sub mandat din consolă)"
                .to_string()
        })
    }

    fn handle(&mut self, lbl: u32, sender: u32, p: &[u8]) -> Result<Vec<u8>, String> {
        self.requests += 1;
        let kernel_only = matches!(
            lbl,
            st::BIND
                | st::JOURNAL
                | st::VERIFY
                | st::JOURNAL_TAIL
                | st::LIST_NS
                | st::SEC_HEAD
                | st::SEC_APPEND
        );
        if kernel_only && sender != 0 {
            self.denied += 1;
            djenner_rt::log_with(
                LogLevel::Warn,
                &format!("stocare: cerere rezervată kernelului refuzată (procesul {sender})"),
            );
            return Err("cerere rezervată kernelului".into());
        }
        match lbl {
            st::STATUS => Ok(self.status().into_bytes()),
            st::SEC_HEAD => {
                let mut out = Vec::with_capacity(64);
                out.extend_from_slice(&self.boot.to_le_bytes());
                out.extend_from_slice(&self.sec.seq.to_le_bytes());
                out.extend_from_slice(&self.sec.head);
                out.extend_from_slice(&self.sec.records.to_le_bytes());
                out.push(u8::from(self.sec.broken.is_some()));
                if let Some(w) = &self.sec.broken {
                    out.extend_from_slice(w.as_bytes());
                }
                Ok(out)
            }
            st::SEC_APPEND => self.sec_append(p),
            st::BIND => {
                if p.len() < 5 {
                    return Err("cerere trunchiată".into());
                }
                let pid = u32_at(p, 0);
                let ns = core::str::from_utf8(&p[4..]).map_err(|_| "spațiu invalid")?;
                if SERVICE_SPACES.contains(&ns) {
                    self.services.insert(ns.to_string(), pid);
                    return Ok(Vec::new());
                }
                if !fs::valid_name(ns, fs::NS_MAX) || !ns.starts_with("agent/") {
                    return Err("spațiu de nume invalid".into());
                }
                if self.binds.len() >= BINDS_MAX {
                    let first = *self.binds.keys().next().unwrap_or(&0);
                    self.binds.remove(&first);
                }
                self.binds.insert(pid, ns.to_string());
                Ok(Vec::new())
            }
            st::PUT => self.put(sender, p),
            st::GET => {
                if p.len() < 7 {
                    return Err("cerere trunchiată".into());
                }
                let (off, max) = (u32_at(p, 0) as usize, u16_at(p, 4) as usize);
                let (name, _) = short_str(p, 6)?;
                let ns = self.ns_of(sender)?;
                self.get(&ns, name, off, max)
            }
            st::DELETE => {
                let name = core::str::from_utf8(p).map_err(|_| "nume invalid")?;
                let ns = self.ns_of(sender)?;
                if ns == SYSTEM && name.starts_with(JOURNAL) {
                    return Err(FsError::AppendOnly.ro());
                }
                self.fs()?.delete(&ns, name, false).map_err(|e| e.ro())?;
                Ok(format!("șters {name}").into_bytes())
            }
            st::LIST => {
                let ns = self.ns_of(sender)?;
                Ok(self.list(&ns).into_bytes())
            }
            st::LIST_NS => {
                let ns = core::str::from_utf8(p).map_err(|_| "spațiu invalid")?;
                if ns.is_empty() {
                    return Ok(self.list_all().into_bytes());
                }
                Ok(self.list(ns).into_bytes())
            }
            st::SHARE => {
                if p.len() < 2 {
                    return Err("cerere trunchiată".into());
                }
                let allow = p[0] != 0;
                let (name, rest) = short_str(p, 1)?;
                let target = core::str::from_utf8(&p[rest..]).map_err(|_| "agent invalid")?;
                let ns = self.ns_of(sender)?;
                if ns == SYSTEM {
                    return Err("fișierele sistemului nu se partajează".into());
                }
                let with = format!("agent/{target}");
                self.fs()?
                    .share(&ns, name, &with, allow)
                    .map_err(|e| e.ro())?;
                let what = if allow {
                    "a partajat"
                } else {
                    "a retras partajarea"
                };
                let line = format!("partajare: {ns} {what} „{name}” cu {with} (doar citire)");
                djenner_rt::log(&format!("stocare: {line}"));
                self.append_record(Kind::Note, line.as_bytes());
                Ok(line.into_bytes())
            }
            st::GET_SHARED => {
                if p.len() < 8 {
                    return Err("cerere trunchiată".into());
                }
                let (off, max) = (u32_at(p, 0) as usize, u16_at(p, 4) as usize);
                let (agent, rest) = short_str(p, 6)?;
                let (name, _) = short_str(p, rest)?;
                let reader = self.ns_of(sender)?;
                let owner = format!("agent/{agent}");
                if reader != owner {
                    let allowed = self
                        .fs()?
                        .stat(&owner, name)
                        .map(|s| s.shares.contains(&reader))
                        .unwrap_or(false);
                    if !allowed {
                        self.denied += 1;
                        let line = format!(
                            "acces refuzat: {reader} a cerut „{name}” din {owner} (nepartajat)"
                        );
                        djenner_rt::log_with(LogLevel::Warn, &format!("stocare: {line}"));
                        self.append_record(Kind::Note, line.as_bytes());
                        return Err(FsError::Denied.ro());
                    }
                    if off == 0 {
                        let line =
                            format!("citire partajată: {reader} a citit „{name}” din {owner}");
                        djenner_rt::log(&format!("stocare: {line}"));
                        self.append_record(Kind::Note, line.as_bytes());
                    }
                }
                self.get(&owner, name, off, max)
            }
            st::JOURNAL => {
                self.journal_batch(p);
                Ok(Vec::new())
            }
            st::VERIFY => Ok(self.verify().into_bytes()),
            st::JOURNAL_TAIL => {
                let n = if p.len() >= 2 { u16_at(p, 0) } else { 20 };
                self.tail(n as usize)
            }
            _ => Err("etichetă necunoscută pentru serviciul stocare".into()),
        }
    }

    fn put(&mut self, sender: u32, p: &[u8]) -> Result<Vec<u8>, String> {
        if p.len() < 2 {
            return Err("cerere trunchiată".into());
        }
        let flags = p[0];
        let (name, rest) = short_str(p, 1)?;
        let ns = self.ns_of(sender)?;
        if !fs::valid_name(name, fs::NAME_MAX) {
            return Err(FsError::InvalidName.ro());
        }
        if ns == SYSTEM && name.starts_with(JOURNAL) {
            return Err(FsError::AppendOnly.ro());
        }
        let data = &p[rest..];
        if flags & st::PUT_FIRST != 0 {
            if !self.pending.contains_key(&sender) && self.pending.len() >= PENDING_PROCS {
                return Err("prea multe scrieri în curs".into());
            }
            self.pending.insert(
                sender,
                Pending {
                    name: name.to_string(),
                    data: Vec::new(),
                    append: flags & st::PUT_APPEND != 0,
                },
            );
        }
        let pend = self
            .pending
            .get_mut(&sender)
            .filter(|x| x.name == name)
            .ok_or("scriere neîncepută (lipsește PUT_FIRST) sau alt fișier")?;
        if pend.data.len() + data.len() > PENDING_MAX {
            self.pending.remove(&sender);
            return Err("fișier prea mare pentru o scriere (max. 512 KiB)".into());
        }
        pend.data.extend_from_slice(data);
        if flags & st::PUT_LAST == 0 {
            return Ok(Vec::new());
        }
        let pend = self.pending.remove(&sender).ok_or("scriere pierdută")?;
        let n = pend.data.len();
        let fs = self.fs()?;
        let r = if pend.append {
            fs.append(&ns, name, &pend.data, 0)
        } else {
            fs.write(&ns, name, &pend.data, 0)
        };
        r.map_err(|e| e.ro())?;
        Ok(format!("scris {n} octeți în {name}").into_bytes())
    }

    fn get(&mut self, ns: &str, name: &str, off: usize, max: usize) -> Result<Vec<u8>, String> {
        let fs = self.fs()?;
        let size = fs.stat(ns, name).map_err(|e| e.ro())?.size;
        let max = max.min(PAYLOAD_MAX - 4);
        let data = fs.read_range(ns, name, off, max).map_err(|e| {
            if matches!(e, FsError::Corrupt(_)) {
                djenner_rt::log_with(
                    LogLevel::Error,
                    &format!("stocare: {ns}/{name}: {}", e.ro()),
                );
            }
            e.ro()
        })?;
        let mut out = Vec::with_capacity(4 + data.len());
        out.extend_from_slice(&(size as u32).to_le_bytes());
        out.extend_from_slice(&data);
        Ok(out)
    }

    fn list(&mut self, ns: &str) -> String {
        let Some(fs) = self.fs.as_ref() else {
            return format!("stocarea nu este disponibilă: {}", self.error);
        };
        let mut s = String::new();
        for f in fs.list(ns) {
            let _ = writeln!(
                s,
                "{}\t{}\t{}{}",
                f.name,
                f.size,
                f.shares.join(","),
                if f.append_only {
                    "\tdoar-adăugare"
                } else {
                    ""
                }
            );
        }
        s
    }

    fn list_all(&mut self) -> String {
        let Some(fs) = self.fs.as_ref() else {
            return format!("stocarea nu este disponibilă: {}", self.error);
        };
        let mut spaces: BTreeMap<String, (usize, u64)> = BTreeMap::new();
        for ns in self.binds.values().chain(self.services.keys()) {
            spaces.entry(ns.clone()).or_default();
        }
        spaces.entry(SYSTEM.to_string()).or_default();
        // Spațiile cu fișiere apar chiar dacă agentul lor nu rulează acum.
        let mut s = String::new();
        for ns in fs.spaces() {
            let files = fs.list(&ns);
            let e = spaces.entry(ns).or_default();
            e.0 = files.len();
            e.1 = files.iter().map(|f| f.size).sum();
        }
        for (ns, (n, bytes)) in spaces {
            let _ = writeln!(s, "{ns}\t{n}\t{bytes}");
        }
        s
    }

    fn verify(&mut self) -> String {
        let Some(fs) = self.fs.as_mut() else {
            return format!("stocarea nu este disponibilă: {}", self.error);
        };
        let mut s = String::new();
        match fs.check() {
            Ok(c) if c.corrupt.is_empty() => {
                let _ = writeln!(
                    s,
                    "sume de control: {} fișiere, {} blocuri verificate, nicio corupție",
                    c.files, c.blocks_verified
                );
            }
            Ok(c) => {
                // `jurnal.rupt` e un segment pus deja în carantină la montare.
                let (quarantined, live): (Vec<String>, Vec<String>) =
                    c.corrupt.into_iter().partition(|f| f.ends_with(".rupt"));
                if live.is_empty() {
                    let _ = writeln!(
                        s,
                        "sume de control: {} fișiere verificate, nicio corupție în afara carantinei ({})",
                        c.files,
                        quarantined.join(", ")
                    );
                } else {
                    let _ = writeln!(s, "sume de control: CORUPȚIE în {}", live.join(", "));
                }
            }
            Err(e) => {
                let _ = writeln!(s, "sume de control: {}", e.ro());
            }
        }
        match Self::verify_journal(fs) {
            Ok(j) if j.head == self.journal.head => {
                let _ = writeln!(s, "jurnal: {}", j.state);
            }
            Ok(j) => {
                let _ = writeln!(
                    s,
                    "jurnal: lanț valid, dar capătul {} diferă de cel din memorie {} (fișier înlocuit?)",
                    hex(&j.head),
                    hex(&self.journal.head)
                );
            }
            Err(e) => {
                let _ = writeln!(s, "jurnal: INTEGRITATE COMPROMISĂ: {e}");
            }
        }
        let now = Self::verify_security(fs);
        match (&now.broken, now.head == self.sec.head) {
            (None, true) => {
                let _ = writeln!(s, "jurnal de securitate: {}", now.state);
            }
            (None, false) => {
                let _ = writeln!(
                    s,
                    "jurnal de securitate: lanț valid, dar capătul {} diferă de cel din memorie {} (fișier înlocuit?)",
                    hex(&now.head),
                    hex(&self.sec.head)
                );
            }
            (Some(why), _) => {
                let _ = writeln!(s, "jurnal de securitate: INTEGRITATE COMPROMISĂ: {why}");
            }
        }
        if let Some(why) = &self.sec.broken {
            let _ = writeln!(
                s,
                "jurnal de securitate: la montare s-a găsit o ruptură ({why}); segmentul e în carantină ({SECURITY_BROKEN})"
            );
        }
        s
    }

    fn tail(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let fs = self.fs()?;
        let cur = match fs.read(SYSTEM, JOURNAL) {
            Ok(b) => b,
            Err(FsError::NotFound) => Vec::new(),
            Err(e) => return Err(e.ro()),
        };
        let mut recs = Vec::new();
        let mut off = 0;
        while off < cur.len() {
            let Ok((r, len)) = chain::decode_at(&cur, off) else {
                break;
            };
            recs.push((r.seq, r.kind, String::from_utf8_lossy(r.data).into_owned()));
            off += len;
        }
        let mut s = String::new();
        let start = recs.len().saturating_sub(n);
        for (seq, kind, text) in &recs[start..] {
            let k = match kind {
                Kind::Line => "",
                Kind::Boot => "[PORNIRE] ",
                Kind::Gap => "[GOL] ",
                Kind::Note => "[STOCARE] ",
            };
            let line = format!("{seq:>6} {k}{text}\n");
            if s.len() + line.len() > PAYLOAD_MAX - 64 {
                s.clear();
                let _ = writeln!(s, "(doar ultimele înregistrări încap)");
            }
            s.push_str(&line);
        }
        Ok(s.into_bytes())
    }

    fn status(&self) -> String {
        let mut s = String::new();
        match &self.fs {
            Some(fs) => {
                let (used, total, files) = fs.usage();
                let _ = write!(
                    s,
                    "stocare: DJFS „{}” montat, {used}/{total} blocuri de 4 KiB ({} KiB folosiți), {files} fișiere, pornirea nr. {}; jurnal persistent: {} înregistrări (seq {}), {}; jurnal de securitate pe disc: {} înregistrări, {}; {} cereri, {} refuzuri, {} agenți legați",
                    fs.label(),
                    used * 4,
                    self.boot,
                    self.journal.records,
                    self.journal.seq,
                    self.journal.state,
                    self.sec.records,
                    self.sec.state,
                    self.requests,
                    self.denied,
                    self.binds.len()
                );
            }
            None => {
                let _ = write!(s, "stocare: indisponibilă — {}", self.error);
            }
        }
        s
    }
}

fn main() -> i64 {
    if djenner_rt::heap::init(8 << 20).is_err() {
        djenner_rt::log("stocare: memorie insuficientă");
        return 1;
    }
    djenner_rt::log("serviciul stocare a pornit (proces în inelul 3)");
    let mut s = Store {
        sec: SecCopy {
            head: [0; 32],
            seq: 0,
            records: 0,
            broken: None,
            state: "inactiv".into(),
            pending_gap: None,
        },
        fs: None,
        error: "discul nu a fost inițializat".into(),
        boot: 0,
        binds: BTreeMap::new(),
        services: BTreeMap::new(),
        pending: BTreeMap::new(),
        journal: Journal {
            head: chain::genesis(),
            seq: 0,
            records: 0,
            state: "inactiv".into(),
        },
        requests: 0,
        denied: 0,
    };
    s.start();
    let mut buf = [0u8; MESSAGE_MAX];
    loop {
        let Ok(m) = djenner_rt::recv(LISTEN, &mut buf) else {
            djenner_rt::log("stocare: canalul de ascultare s-a închis; serviciul se oprește");
            return 2;
        };
        let n = m.header.cap_count as usize;
        let call = m.header.flags.contains(MessageFlags::CALL) && n > 0;
        for &c in &m.caps[..n.saturating_sub(usize::from(call))] {
            let _ = djenner_rt::handle_close(c);
        }
        let p = m.payload(&buf).to_vec();
        let r = s.handle(m.header.label, m.header.sender, &p);
        if call {
            match r {
                Ok(data) => answer(m.caps[n - 1], m.header.label, true, &data),
                Err(why) => answer(m.caps[n - 1], m.header.label, false, why.as_bytes()),
            }
        }
    }
}
