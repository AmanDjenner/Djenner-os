//! DJFS — sistemul de fișiere al DJENNER OS (ADR-0013).
//!
//! * blocuri de 4 KiB; blocul 0 = superbloc; blocurile 1..=32 = 256 de inoduri de 512 o;
//! * fișierele sunt identificate prin (spațiu de nume, nume); spațiul e ales de serviciu,
//!   niciodată de client;
//! * CRC-32 pe fiecare bloc de date, pe fiecare inod și pe superbloc;
//! * copiere la scriere: o scriere comută inodul abia după ce datele noi sunt pe disc;
//! * harta blocurilor libere se reconstruiește la montare din inoduri (nu se stochează);
//! * fișiere doar-adăugare (jurnalul) și partajare de citire către cel mult 4 spații.

use crate::crc::crc32;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// Mărimea unui bloc.
pub const BLOCK: usize = 4096;
/// Numărul de inoduri.
pub const INODES: usize = 256;
const INODE_SIZE: usize = 512;
const INODES_PER_BLOCK: usize = BLOCK / INODE_SIZE;
const INODE_START: u64 = 1;
const INODE_BLOCKS: u64 = (INODES / INODES_PER_BLOCK) as u64;
const DATA_START: u64 = INODE_START + INODE_BLOCKS;
const DIRECT: usize = 16;
const INDIRECT: usize = BLOCK / 8;
/// Blocurile maxime ale unui fișier.
pub const MAX_FILE_BLOCKS: usize = DIRECT + INDIRECT;
/// Mărimea maximă a unui fișier.
pub const MAX_FILE: usize = MAX_FILE_BLOCKS * BLOCK;
const MAGIC: &[u8; 8] = b"DJFS\0v01";
/// Partajări maxime ale unui fișier.
pub const MAX_SHARES: usize = 4;
/// Lungimea maximă a unui spațiu de nume.
pub const NS_MAX: usize = 31;
/// Lungimea maximă a unui nume de fișier.
pub const NAME_MAX: usize = 63;

/// Fișier doar-adăugare (nu poate fi rescris sau șters de clienți).
pub const FLAG_APPEND_ONLY: u8 = 1;

/// Eroarea unui dispozitiv de blocuri.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevError;

/// Un dispozitiv de blocuri de 4 KiB.
pub trait BlockDevice {
    /// Numărul de blocuri.
    fn blocks(&self) -> u64;
    /// Citește blocul `n`.
    fn read(&mut self, n: u64, buf: &mut [u8; BLOCK]) -> Result<(), DevError>;
    /// Scrie blocul `n`.
    fn write(&mut self, n: u64, buf: &[u8; BLOCK]) -> Result<(), DevError>;
}

/// Disc în memorie (teste și simulări).
pub struct MemDisk {
    pub blocks: Vec<[u8; BLOCK]>,
    /// Câte scrieri să mai reușească înainte de „căderea curentului” (`None` = nelimitat).
    pub fail_after: Option<usize>,
}

impl MemDisk {
    /// Disc gol de `n` blocuri.
    pub fn new(n: usize) -> Self {
        Self {
            blocks: vec![[0; BLOCK]; n],
            fail_after: None,
        }
    }
}

impl BlockDevice for MemDisk {
    fn blocks(&self) -> u64 {
        self.blocks.len() as u64
    }
    fn read(&mut self, n: u64, buf: &mut [u8; BLOCK]) -> Result<(), DevError> {
        *buf = *self.blocks.get(n as usize).ok_or(DevError)?;
        Ok(())
    }
    fn write(&mut self, n: u64, buf: &[u8; BLOCK]) -> Result<(), DevError> {
        if let Some(left) = self.fail_after.as_mut() {
            if *left == 0 {
                return Err(DevError);
            }
            *left -= 1;
        }
        *self.blocks.get_mut(n as usize).ok_or(DevError)? = *buf;
        Ok(())
    }
}

/// Erorile sistemului de fișiere (cu explicație în română).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsError {
    /// Eroare de citire/scriere a discului.
    Io,
    /// Date corupte (sumă de control greșită); conține ce anume.
    Corrupt(String),
    /// Discul nu e formatat DJFS.
    NotFormatted,
    /// Discul conține altceva (nu e gol și nu e DJFS): nu îl atingem.
    Foreign,
    /// Fișierul nu există.
    NotFound,
    /// Nume sau spațiu de nume invalid.
    InvalidName,
    /// Nu mai e spațiu (blocuri sau inoduri).
    NoSpace,
    /// Fișier prea mare.
    TooLarge,
    /// Fișier doar-adăugare: nu poate fi rescris sau șters.
    AppendOnly,
    /// Acces refuzat (alt spațiu, fără partajare).
    Denied,
    /// Discul e prea mic.
    TooSmall,
}

impl FsError {
    /// Explicația în română.
    pub fn ro(&self) -> String {
        match self {
            Self::Io => "eroare de citire/scriere a discului".into(),
            Self::Corrupt(w) => alloc::format!("date corupte: {w}"),
            Self::NotFormatted => "discul nu este formatat DJFS".into(),
            Self::Foreign => "discul conține alte date (nu DJFS); nu îl modific".into(),
            Self::NotFound => "fișierul nu există".into(),
            Self::InvalidName => "nume invalid".into(),
            Self::NoSpace => "spațiu insuficient pe disc".into(),
            Self::TooLarge => "fișier prea mare (max. 2 MiB)".into(),
            Self::AppendOnly => {
                "fișierul este doar-adăugare (nu poate fi rescris sau șters)".into()
            }
            Self::Denied => "acces refuzat".into(),
            Self::TooSmall => "discul este prea mic pentru DJFS".into(),
        }
    }
}

impl From<DevError> for FsError {
    fn from(_: DevError) -> Self {
        Self::Io
    }
}

/// Ce conține discul.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// DJFS cu superbloc valid.
    Djfs,
    /// Primii 64 KiB sunt zero: disc nou, poate fi formatat.
    Blank,
    /// Altceva: nu se formatează automat.
    Foreign,
}

#[derive(Clone, Default)]
struct Inode {
    used: bool,
    flags: u8,
    size: u64,
    mtime: u64,
    generation: u64,
    nblocks: u32,
    indirect: u32,
    indirect_crc: u32,
    ns: String,
    name: String,
    direct: [u32; DIRECT],
    direct_crc: [u32; DIRECT],
    shares: Vec<String>,
    /// Intrările blocului indirect (încărcate la montare).
    ind: Vec<(u32, u32)>,
}

fn put_str(b: &mut [u8], s: &str) {
    b.fill(0);
    b[..s.len()].copy_from_slice(s.as_bytes());
}

fn get_str(b: &[u8]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..n]).into_owned()
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(x)
}

impl Inode {
    fn encode(&self, b: &mut [u8]) {
        b.fill(0);
        if !self.used {
            let c = crc32(&b[..508]);
            b[508..512].copy_from_slice(&c.to_le_bytes());
            return;
        }
        b[0] = 1;
        b[1] = self.flags;
        b[4..12].copy_from_slice(&self.size.to_le_bytes());
        b[12..20].copy_from_slice(&self.mtime.to_le_bytes());
        b[20..24].copy_from_slice(&self.nblocks.to_le_bytes());
        b[24..28].copy_from_slice(&self.indirect.to_le_bytes());
        b[28..32].copy_from_slice(&self.indirect_crc.to_le_bytes());
        put_str(&mut b[32..64], &self.ns);
        put_str(&mut b[64..128], &self.name);
        for i in 0..DIRECT {
            b[128 + i * 4..132 + i * 4].copy_from_slice(&self.direct[i].to_le_bytes());
            b[192 + i * 4..196 + i * 4].copy_from_slice(&self.direct_crc[i].to_le_bytes());
        }
        for (i, s) in self.shares.iter().take(MAX_SHARES).enumerate() {
            put_str(&mut b[256 + i * 32..288 + i * 32], s);
        }
        b[384..392].copy_from_slice(&self.generation.to_le_bytes());
        let c = crc32(&b[..508]);
        b[508..512].copy_from_slice(&c.to_le_bytes());
    }

    fn decode(b: &[u8]) -> Result<Self, ()> {
        if crc32(&b[..508]) != u32_at(b, 508) {
            return Err(());
        }
        if b[0] == 0 {
            return Ok(Self::default());
        }
        let mut n = Self {
            used: true,
            flags: b[1],
            size: u64_at(b, 4),
            mtime: u64_at(b, 12),
            nblocks: u32_at(b, 20),
            indirect: u32_at(b, 24),
            indirect_crc: u32_at(b, 28),
            ns: get_str(&b[32..64]),
            name: get_str(&b[64..128]),
            generation: u64_at(b, 384),
            ..Self::default()
        };
        for i in 0..DIRECT {
            n.direct[i] = u32_at(b, 128 + i * 4);
            n.direct_crc[i] = u32_at(b, 192 + i * 4);
        }
        for i in 0..MAX_SHARES {
            let s = get_str(&b[256 + i * 32..288 + i * 32]);
            if !s.is_empty() {
                n.shares.push(s);
            }
        }
        Ok(n)
    }

    /// Blocurile fișierului, în ordine: `(bloc, crc)`.
    fn blocks(&self) -> Vec<(u32, u32)> {
        let n = self.nblocks as usize;
        let mut v: Vec<(u32, u32)> = (0..n.min(DIRECT))
            .map(|i| (self.direct[i], self.direct_crc[i]))
            .collect();
        v.extend(self.ind.iter().take(n.saturating_sub(DIRECT)).copied());
        v
    }
}

/// Informații despre un fișier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    pub name: String,
    pub size: u64,
    pub append_only: bool,
    pub shares: Vec<String>,
    pub generation: u64,
}

/// Raportul unei verificări complete.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Check {
    pub files: usize,
    pub blocks_verified: usize,
    /// Fișierele cu blocuri corupte: `spațiu/nume`.
    pub corrupt: Vec<String>,
}

/// `true` dacă `s` e un nume valid: litere mici, cifre, `._-/`, fără `..`, fără `/` la capete.
pub fn valid_name(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-/".contains(&c))
        && !s.starts_with('/')
        && !s.ends_with('/')
        && !s.split('/').any(|p| p.is_empty() || p == "." || p == "..")
}

/// Un sistem de fișiere DJFS montat.
pub struct Fs<D: BlockDevice> {
    dev: D,
    blocks: u64,
    inodes: Vec<Inode>,
    used: Vec<bool>,
    clock: u64,
    label: String,
}

impl<D: BlockDevice> Fs<D> {
    /// Ce conține discul.
    pub fn probe(dev: &mut D) -> Result<Probe, FsError> {
        let mut b = [0u8; BLOCK];
        dev.read(0, &mut b)?;
        if &b[..8] == MAGIC {
            return Ok(Probe::Djfs);
        }
        for n in 0..16.min(dev.blocks()) {
            dev.read(n, &mut b)?;
            if b.iter().any(|&x| x != 0) {
                return Ok(Probe::Foreign);
            }
        }
        Ok(Probe::Blank)
    }

    /// Formatează un disc **gol** (refuză un disc care conține altceva).
    pub fn format(mut dev: D, label: &str) -> Result<Self, FsError> {
        if dev.blocks() < DATA_START + 16 || dev.blocks() > u64::from(u32::MAX) {
            return Err(FsError::TooSmall);
        }
        if Self::probe(&mut dev)? != Probe::Blank {
            return Err(FsError::Foreign);
        }
        let mut b = [0u8; BLOCK];
        for i in 0..INODES_PER_BLOCK {
            Inode::default().encode(&mut b[i * INODE_SIZE..(i + 1) * INODE_SIZE]);
        }
        for n in INODE_START..DATA_START {
            dev.write(n, &b)?;
        }
        let mut sb = [0u8; BLOCK];
        sb[..8].copy_from_slice(MAGIC);
        sb[8..12].copy_from_slice(&1u32.to_le_bytes());
        sb[12..16].copy_from_slice(&(BLOCK as u32).to_le_bytes());
        sb[16..24].copy_from_slice(&dev.blocks().to_le_bytes());
        sb[24..28].copy_from_slice(&(INODES as u32).to_le_bytes());
        put_str(&mut sb[32..64], &label[..label.len().min(31)]);
        let c = crc32(&sb[..BLOCK - 4]);
        sb[BLOCK - 4..].copy_from_slice(&c.to_le_bytes());
        dev.write(0, &sb)?;
        Self::mount(dev)
    }

    /// Montează: verifică superblocul și inodurile, încarcă blocurile indirecte, reconstruiește
    /// harta blocurilor folosite și refuză blocurile alocate de două ori.
    pub fn mount(mut dev: D) -> Result<Self, FsError> {
        let mut sb = [0u8; BLOCK];
        dev.read(0, &mut sb)?;
        if &sb[..8] != MAGIC {
            return Err(FsError::NotFormatted);
        }
        if crc32(&sb[..BLOCK - 4]) != u32_at(&sb, BLOCK - 4) {
            return Err(FsError::Corrupt("superblocul".into()));
        }
        let blocks = u64_at(&sb, 16);
        if blocks != dev.blocks() || u32_at(&sb, 24) as usize != INODES {
            return Err(FsError::Corrupt("geometria din superbloc".into()));
        }
        let label = get_str(&sb[32..64]);
        let mut inodes = Vec::with_capacity(INODES);
        let mut b = [0u8; BLOCK];
        for n in INODE_START..DATA_START {
            dev.read(n, &mut b)?;
            for i in 0..INODES_PER_BLOCK {
                let idx = inodes.len();
                let ino = Inode::decode(&b[i * INODE_SIZE..(i + 1) * INODE_SIZE])
                    .map_err(|()| FsError::Corrupt(alloc::format!("inodul {idx}")))?;
                inodes.push(ino);
            }
        }
        let mut used = vec![false; blocks as usize];
        for u in used.iter_mut().take(DATA_START as usize) {
            *u = true;
        }
        let mut clock = 0;
        for (idx, ino) in inodes.iter_mut().enumerate() {
            if !ino.used {
                continue;
            }
            clock = clock.max(ino.mtime);
            if ino.nblocks as usize > MAX_FILE_BLOCKS {
                return Err(FsError::Corrupt(alloc::format!(
                    "inodul {idx}: prea multe blocuri"
                )));
            }
            if ino.nblocks as usize > DIRECT {
                let ib = ino.indirect;
                if u64::from(ib) < DATA_START || u64::from(ib) >= blocks {
                    return Err(FsError::Corrupt(alloc::format!(
                        "inodul {idx}: bloc indirect invalid"
                    )));
                }
                dev.read(u64::from(ib), &mut b)?;
                if crc32(&b) != ino.indirect_crc {
                    return Err(FsError::Corrupt(alloc::format!(
                        "blocul indirect al fișierului {}/{}",
                        ino.ns,
                        ino.name
                    )));
                }
                ino.ind = (0..INDIRECT)
                    .map(|i| (u32_at(&b, i * 8), u32_at(&b, i * 8 + 4)))
                    .collect();
                if used[ib as usize] {
                    return Err(FsError::Corrupt(alloc::format!(
                        "blocul {ib} folosit de două ori"
                    )));
                }
                used[ib as usize] = true;
            }
            for (blk, _) in ino.blocks() {
                if u64::from(blk) < DATA_START || u64::from(blk) >= blocks || used[blk as usize] {
                    return Err(FsError::Corrupt(alloc::format!(
                        "blocul {blk} al fișierului {}/{}",
                        ino.ns,
                        ino.name
                    )));
                }
                used[blk as usize] = true;
            }
        }
        Ok(Self {
            dev,
            blocks,
            inodes,
            used,
            clock,
            label,
        })
    }

    /// Eticheta discului.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// `(blocuri folosite, blocuri totale, inoduri folosite)`.
    pub fn usage(&self) -> (u64, u64, usize) {
        (
            self.used.iter().filter(|&&u| u).count() as u64,
            self.blocks,
            self.inodes.iter().filter(|i| i.used).count(),
        )
    }

    /// Dispozitivul (pentru teste: simularea corupției / a repornirii).
    pub fn into_device(self) -> D {
        self.dev
    }

    fn find(&self, ns: &str, name: &str) -> Option<usize> {
        self.inodes
            .iter()
            .position(|i| i.used && i.ns == ns && i.name == name)
    }

    fn check_names(ns: &str, name: &str) -> Result<(), FsError> {
        if valid_name(ns, NS_MAX) && valid_name(name, NAME_MAX) {
            Ok(())
        } else {
            Err(FsError::InvalidName)
        }
    }

    fn alloc_block(&mut self) -> Result<u32, FsError> {
        let i = self.used.iter().position(|u| !u).ok_or(FsError::NoSpace)?;
        self.used[i] = true;
        Ok(i as u32)
    }

    fn free_blocks(&mut self, v: &[u32]) {
        for &b in v {
            if let Some(u) = self.used.get_mut(b as usize) {
                *u = false;
            }
        }
    }

    fn write_inode(&mut self, idx: usize) -> Result<(), FsError> {
        let blk = INODE_START + (idx / INODES_PER_BLOCK) as u64;
        let first = idx / INODES_PER_BLOCK * INODES_PER_BLOCK;
        let mut b = [0u8; BLOCK];
        for i in 0..INODES_PER_BLOCK {
            self.inodes[first + i].encode(&mut b[i * INODE_SIZE..(i + 1) * INODE_SIZE]);
        }
        self.dev.write(blk, &b)?;
        Ok(())
    }

    /// Scrie blocurile de date (noi) pentru `data`; întoarce `(bloc, crc)` pentru fiecare.
    fn write_data(&mut self, data: &[u8], out: &mut Vec<(u32, u32)>) -> Result<(), FsError> {
        for chunk in data.chunks(BLOCK) {
            let mut b = [0u8; BLOCK];
            b[..chunk.len()].copy_from_slice(chunk);
            let blk = self.alloc_block()?;
            out.push((blk, crc32(&b)));
            if let Err(e) = self.dev.write(u64::from(blk), &b) {
                return Err(e.into());
            }
        }
        Ok(())
    }

    /// Instalează lista de blocuri `list` în inodul `ino` (scrie blocul indirect nou dacă e
    /// nevoie). Întoarce blocurile vechi ale inodului (de eliberat după comutare).
    fn install(&mut self, ino: &mut Inode, list: &[(u32, u32)]) -> Result<(), FsError> {
        ino.nblocks = list.len() as u32;
        ino.direct = [0; DIRECT];
        ino.direct_crc = [0; DIRECT];
        for (i, &(b, c)) in list.iter().take(DIRECT).enumerate() {
            ino.direct[i] = b;
            ino.direct_crc[i] = c;
        }
        ino.ind.clear();
        ino.indirect = 0;
        ino.indirect_crc = 0;
        if list.len() > DIRECT {
            let mut b = [0u8; BLOCK];
            for (i, &(blk, c)) in list[DIRECT..].iter().enumerate() {
                b[i * 8..i * 8 + 4].copy_from_slice(&blk.to_le_bytes());
                b[i * 8 + 4..i * 8 + 8].copy_from_slice(&c.to_le_bytes());
            }
            let ib = self.alloc_block()?;
            self.dev.write(u64::from(ib), &b)?;
            ino.indirect = ib;
            ino.indirect_crc = crc32(&b);
            ino.ind = (0..INDIRECT)
                .map(|i| (u32_at(&b, i * 8), u32_at(&b, i * 8 + 4)))
                .collect();
        }
        Ok(())
    }

    fn old_blocks(ino: &Inode) -> Vec<u32> {
        let mut v: Vec<u32> = ino.blocks().iter().map(|&(b, _)| b).collect();
        if ino.nblocks as usize > DIRECT {
            v.push(ino.indirect);
        }
        v
    }

    /// Comută inodul `idx` la `new` (copiere la scriere): blocurile noi sunt deja pe disc.
    /// La eșec, blocurile noi se eliberează și inodul vechi rămâne.
    fn commit(&mut self, idx: usize, new: Inode) -> Result<(), FsError> {
        let old = core::mem::replace(&mut self.inodes[idx], new);
        if let Err(e) = self.write_inode(idx) {
            let fresh = core::mem::replace(&mut self.inodes[idx], old);
            self.free_blocks(&Self::old_blocks(&fresh));
            return Err(e);
        }
        if old.used {
            self.free_blocks(&Self::old_blocks(&old));
        }
        Ok(())
    }

    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    /// Scrie (înlocuiește atomic) fișierul `ns/name` cu `data`.
    pub fn write(&mut self, ns: &str, name: &str, data: &[u8], flags: u8) -> Result<(), FsError> {
        Self::check_names(ns, name)?;
        if data.len() > MAX_FILE {
            return Err(FsError::TooLarge);
        }
        let existing = self.find(ns, name);
        if let Some(i) = existing
            && self.inodes[i].flags & FLAG_APPEND_ONLY != 0
        {
            return Err(FsError::AppendOnly);
        }
        let idx = match existing {
            Some(i) => i,
            None => self
                .inodes
                .iter()
                .position(|i| !i.used)
                .ok_or(FsError::NoSpace)?,
        };
        let mut list = Vec::new();
        let r = self.write_data(data, &mut list);
        let mut ino = Inode {
            used: true,
            flags,
            size: data.len() as u64,
            ns: ns.into(),
            name: name.into(),
            shares: existing
                .map(|i| self.inodes[i].shares.clone())
                .unwrap_or_default(),
            generation: existing.map_or(1, |i| self.inodes[i].generation + 1),
            ..Inode::default()
        };
        let r = r.and_then(|()| self.install(&mut ino, &list));
        if let Err(e) = r {
            let mut v: Vec<u32> = list.iter().map(|&(b, _)| b).collect();
            if ino.indirect != 0 {
                v.push(ino.indirect);
            }
            self.free_blocks(&v);
            return Err(e);
        }
        ino.mtime = self.tick();
        self.commit(idx, ino)
    }

    /// Adaugă `data` la sfârșitul fișierului (îl creează, cu `flags`, dacă nu există). Doar
    /// ultimul bloc parțial se copiază; blocurile pline rămân neatinse.
    pub fn append(&mut self, ns: &str, name: &str, data: &[u8], flags: u8) -> Result<(), FsError> {
        Self::check_names(ns, name)?;
        let Some(idx) = self.find(ns, name) else {
            return self.write(ns, name, data, flags);
        };
        let ino = self.inodes[idx].clone();
        let new_size = ino.size as usize + data.len();
        if new_size > MAX_FILE {
            return Err(FsError::TooLarge);
        }
        let mut list = ino.blocks();
        let tail_len = ino.size as usize % BLOCK;
        let mut tail = Vec::new();
        let mut freed = Vec::new();
        if tail_len != 0 {
            let (b, c) = list
                .pop()
                .ok_or_else(|| FsError::Corrupt("fișier fără blocuri".into()))?;
            let mut buf = [0u8; BLOCK];
            self.dev.read(u64::from(b), &mut buf)?;
            if crc32(&buf) != c {
                return Err(FsError::Corrupt(alloc::format!(
                    "ultimul bloc din {ns}/{name}"
                )));
            }
            tail.extend_from_slice(&buf[..tail_len]);
            freed.push(b);
        }
        tail.extend_from_slice(data);
        let keep = list.len();
        let r = self.write_data(&tail, &mut list);
        let mut new = Inode {
            size: new_size as u64,
            generation: ino.generation + 1,
            ..ino.clone()
        };
        let r = r.and_then(|()| self.install(&mut new, &list));
        if let Err(e) = r {
            let mut v: Vec<u32> = list[keep..].iter().map(|&(b, _)| b).collect();
            if new.indirect != 0 && new.indirect != ino.indirect {
                v.push(new.indirect);
            }
            self.free_blocks(&v);
            return Err(e);
        }
        new.mtime = self.tick();
        // Doar blocul parțial vechi și indirectul vechi se eliberează; restul sunt refolosite.
        let old_indirect = (ino.nblocks as usize > DIRECT).then_some(ino.indirect);
        self.inodes[idx] = new;
        if let Err(e) = self.write_inode(idx) {
            let fresh = core::mem::replace(&mut self.inodes[idx], ino);
            let mut v: Vec<u32> = list[keep..].iter().map(|&(b, _)| b).collect();
            if fresh.indirect != 0 {
                v.push(fresh.indirect);
            }
            self.free_blocks(&v);
            return Err(e);
        }
        freed.extend(old_indirect);
        self.free_blocks(&freed);
        Ok(())
    }

    /// Citește tot fișierul, verificând sumele de control.
    pub fn read(&mut self, ns: &str, name: &str) -> Result<Vec<u8>, FsError> {
        let size = self.stat(ns, name)?.size as usize;
        self.read_range(ns, name, 0, size)
    }

    /// Citește `len` octeți de la `off` (verifică sumele de control ale blocurilor atinse).
    pub fn read_range(
        &mut self,
        ns: &str,
        name: &str,
        off: usize,
        len: usize,
    ) -> Result<Vec<u8>, FsError> {
        Self::check_names(ns, name)?;
        let idx = self.find(ns, name).ok_or(FsError::NotFound)?;
        let size = self.inodes[idx].size as usize;
        let end = off.saturating_add(len).min(size);
        if off >= end {
            return Ok(Vec::new());
        }
        let list = self.inodes[idx].blocks();
        let mut out = Vec::with_capacity(end - off);
        let mut buf = [0u8; BLOCK];
        for (bi, &(b, c)) in list
            .iter()
            .enumerate()
            .take(end.div_ceil(BLOCK))
            .skip(off / BLOCK)
        {
            self.dev.read(u64::from(b), &mut buf)?;
            if crc32(&buf) != c {
                return Err(FsError::Corrupt(alloc::format!(
                    "blocul {bi} din {ns}/{name}"
                )));
            }
            let s = if bi == off / BLOCK { off % BLOCK } else { 0 };
            let e = if bi == (end - 1) / BLOCK {
                (end - 1) % BLOCK + 1
            } else {
                BLOCK
            };
            out.extend_from_slice(&buf[s..e]);
        }
        Ok(out)
    }

    /// Informații despre fișier.
    pub fn stat(&self, ns: &str, name: &str) -> Result<Stat, FsError> {
        Self::check_names(ns, name)?;
        let i = &self.inodes[self.find(ns, name).ok_or(FsError::NotFound)?];
        Ok(Stat {
            name: i.name.clone(),
            size: i.size,
            append_only: i.flags & FLAG_APPEND_ONLY != 0,
            shares: i.shares.clone(),
            generation: i.generation,
        })
    }

    /// Spațiile de nume care au cel puțin un fișier (sortate).
    pub fn spaces(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .inodes
            .iter()
            .filter(|i| i.used)
            .map(|i| i.ns.clone())
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// Fișierele din spațiul `ns`.
    pub fn list(&self, ns: &str) -> Vec<Stat> {
        self.inodes
            .iter()
            .filter(|i| i.used && i.ns == ns)
            .map(|i| Stat {
                name: i.name.clone(),
                size: i.size,
                append_only: i.flags & FLAG_APPEND_ONLY != 0,
                shares: i.shares.clone(),
                generation: i.generation,
            })
            .collect()
    }

    /// Șterge un fișier (refuză fișierele doar-adăugare, cu excepția `force`, folosit doar
    /// de serviciu pentru rotația jurnalului).
    pub fn delete(&mut self, ns: &str, name: &str, force: bool) -> Result<(), FsError> {
        Self::check_names(ns, name)?;
        let idx = self.find(ns, name).ok_or(FsError::NotFound)?;
        if !force && self.inodes[idx].flags & FLAG_APPEND_ONLY != 0 {
            return Err(FsError::AppendOnly);
        }
        self.commit(idx, Inode::default())
    }

    /// Redenumește (în același spațiu; folosit pentru rotația jurnalului).
    pub fn rename(&mut self, ns: &str, from: &str, to: &str) -> Result<(), FsError> {
        Self::check_names(ns, from)?;
        Self::check_names(ns, to)?;
        if self.find(ns, to).is_some() {
            return Err(FsError::InvalidName);
        }
        let idx = self.find(ns, from).ok_or(FsError::NotFound)?;
        let mut n = self.inodes[idx].clone();
        n.name = to.into();
        let old = core::mem::replace(&mut self.inodes[idx], n);
        if let Err(e) = self.write_inode(idx) {
            self.inodes[idx] = old;
            return Err(e);
        }
        Ok(())
    }

    /// Partajează fișierul `ns/name` pentru citire cu spațiul `with` (sau retrage partajarea).
    pub fn share(&mut self, ns: &str, name: &str, with: &str, allow: bool) -> Result<(), FsError> {
        Self::check_names(ns, name)?;
        if !valid_name(with, NS_MAX) || with == ns {
            return Err(FsError::InvalidName);
        }
        let idx = self.find(ns, name).ok_or(FsError::NotFound)?;
        let mut n = self.inodes[idx].clone();
        n.shares.retain(|s| s != with);
        if allow {
            if n.shares.len() >= MAX_SHARES {
                return Err(FsError::NoSpace);
            }
            n.shares.push(with.into());
        }
        let old = core::mem::replace(&mut self.inodes[idx], n);
        if let Err(e) = self.write_inode(idx) {
            self.inodes[idx] = old;
            return Err(e);
        }
        Ok(())
    }

    /// Citire de către spațiul `reader` a fișierului `owner/name`: doar dacă e al lui sau
    /// dacă proprietarul i l-a partajat.
    pub fn read_as(&mut self, reader: &str, owner: &str, name: &str) -> Result<Vec<u8>, FsError> {
        if reader != owner {
            let st = self.stat(owner, name).map_err(|e| {
                if e == FsError::NotFound {
                    FsError::Denied
                } else {
                    e
                }
            })?;
            if !st.shares.iter().any(|s| s == reader) {
                return Err(FsError::Denied);
            }
        }
        self.read(owner, name)
    }

    /// Verifică toate blocurile tuturor fișierelor.
    pub fn check(&mut self) -> Result<Check, FsError> {
        let mut r = Check::default();
        let mut buf = [0u8; BLOCK];
        for idx in 0..self.inodes.len() {
            if !self.inodes[idx].used {
                continue;
            }
            r.files += 1;
            for (b, c) in self.inodes[idx].blocks() {
                self.dev.read(u64::from(b), &mut buf)?;
                r.blocks_verified += 1;
                if crc32(&buf) != c {
                    let i = &self.inodes[idx];
                    r.corrupt.push(alloc::format!("{}/{}", i.ns, i.name));
                    break;
                }
            }
        }
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    fn fresh(n: usize) -> Fs<MemDisk> {
        Fs::format(MemDisk::new(n), "test").unwrap()
    }

    fn data(n: usize, seed: u8) -> Vec<u8> {
        (0..n)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    #[test]
    fn formatare_montare_scriere_citire() {
        let mut fs = fresh(256);
        assert_eq!(fs.usage(), (DATA_START, 256, 0));
        for (n, len) in [
            ("a", 0usize),
            ("b", 1),
            ("c", 4096),
            ("d", 4097),
            ("e/f", 70_000),
        ] {
            fs.write("agent/x", n, &data(len, 7), 0).unwrap();
            assert_eq!(fs.read("agent/x", n).unwrap(), data(len, 7), "{n}");
        }
        // Remontare (repornire): totul e la fel.
        let mut fs = Fs::mount(fs.into_device()).unwrap();
        assert_eq!(fs.read("agent/x", "e/f").unwrap(), data(70_000, 7));
        assert_eq!(
            fs.read_range("agent/x", "e/f", 4090, 20).unwrap(),
            data(70_000, 7)[4090..4110]
        );
        assert_eq!(fs.list("agent/x").len(), 5);
        fs.write("sistem", "z", b"", 0).unwrap();
        assert_eq!(fs.spaces(), ["agent/x".to_string(), "sistem".to_string()]);
        assert_eq!(fs.label(), "test");
    }

    #[test]
    fn suprascriere_si_stergere_elibereaza_blocurile() {
        let mut fs = fresh(256);
        let base = fs.usage().0;
        fs.write("ns", "f", &data(100_000, 1), 0).unwrap();
        fs.write("ns", "f", &data(10, 2), 0).unwrap();
        assert_eq!(fs.usage().0, base + 1);
        assert_eq!(fs.stat("ns", "f").unwrap().generation, 2);
        fs.delete("ns", "f", false).unwrap();
        assert_eq!(fs.usage().0, base);
        assert_eq!(fs.read("ns", "f"), Err(FsError::NotFound));
        // Montarea reconstruiește aceeași hartă.
        let fs = Fs::mount(fs.into_device()).unwrap();
        assert_eq!(fs.usage().0, base);
    }

    #[test]
    fn adaugare_si_doar_adaugare() {
        let mut fs = fresh(512);
        let mut all = Vec::new();
        for i in 0..300u32 {
            let line = alloc::format!("înregistrarea {i}\n");
            fs.append("sistem", "jurnal", line.as_bytes(), FLAG_APPEND_ONLY)
                .unwrap();
            all.extend_from_slice(line.as_bytes());
        }
        assert_eq!(fs.read("sistem", "jurnal").unwrap(), all);
        assert_eq!(
            fs.write("sistem", "jurnal", b"x", 0),
            Err(FsError::AppendOnly)
        );
        assert_eq!(
            fs.delete("sistem", "jurnal", false),
            Err(FsError::AppendOnly)
        );
        let used = fs.usage().0;
        let mut fs = Fs::mount(fs.into_device()).unwrap();
        assert_eq!(fs.usage().0, used);
        assert_eq!(fs.read("sistem", "jurnal").unwrap(), all);
        fs.rename("sistem", "jurnal", "jurnal.1").unwrap();
        fs.delete("sistem", "jurnal.1", true).unwrap();
    }

    #[test]
    fn nume_invalide_si_separarea_spatiilor() {
        let mut fs = fresh(128);
        for bad in [
            "",
            "/a",
            "a/",
            "a//b",
            "../x",
            "a/../b",
            "A",
            "a b",
            "ș",
            &"x".repeat(64),
        ] {
            assert_eq!(
                fs.write("agent/a", bad, b"x", 0),
                Err(FsError::InvalidName),
                "{bad:?}"
            );
        }
        assert_eq!(
            fs.write("../sistem", "f", b"x", 0),
            Err(FsError::InvalidName)
        );
        fs.write("agent/a", "secret", b"al lui a", 0).unwrap();
        // Alt spațiu nu vede fișierul.
        assert_eq!(fs.read("agent/b", "secret"), Err(FsError::NotFound));
        assert_eq!(
            fs.read_as("agent/b", "agent/a", "secret"),
            Err(FsError::Denied)
        );
        assert_eq!(
            fs.read_as("agent/b", "agent/a", "inexistent"),
            Err(FsError::Denied)
        );
        // Partajarea explicită, apoi retragerea.
        fs.share("agent/a", "secret", "agent/b", true).unwrap();
        assert_eq!(
            fs.read_as("agent/b", "agent/a", "secret").unwrap(),
            b"al lui a"
        );
        assert_eq!(
            fs.read_as("agent/c", "agent/a", "secret"),
            Err(FsError::Denied)
        );
        let mut fs = Fs::mount(fs.into_device()).unwrap();
        assert_eq!(
            fs.stat("agent/a", "secret").unwrap().shares,
            ["agent/b".to_string()]
        );
        fs.share("agent/a", "secret", "agent/b", false).unwrap();
        assert_eq!(
            fs.read_as("agent/b", "agent/a", "secret"),
            Err(FsError::Denied)
        );
    }

    #[test]
    fn coruptia_e_detectata_nu_returnata() {
        let mut fs = fresh(128);
        fs.write("ns", "f", &data(9000, 3), 0).unwrap();
        let mut dev = fs.into_device();
        // Un bit schimbat într-un bloc de date.
        let blk = dev.blocks[DATA_START as usize..]
            .iter()
            .position(|b| b.iter().any(|&x| x != 0))
            .unwrap()
            + DATA_START as usize;
        dev.blocks[blk][100] ^= 0x10;
        let mut fs = Fs::mount(dev).unwrap();
        assert!(matches!(fs.read("ns", "f"), Err(FsError::Corrupt(_))));
        assert_eq!(fs.check().unwrap().corrupt, ["ns/f".to_string()]);
        // Inod corupt: montarea refuză.
        let mut dev = fs.into_device();
        dev.blocks[INODE_START as usize][5] ^= 1;
        assert!(matches!(Fs::mount(dev), Err(FsError::Corrupt(_))));
        // Superbloc corupt.
        let mut dev = fresh(64).into_device();
        dev.blocks[0][40] ^= 1;
        assert!(matches!(Fs::mount(dev), Err(FsError::Corrupt(_))));
    }

    #[test]
    fn disc_strain_nu_e_formatat() {
        let mut d = MemDisk::new(64);
        d.blocks[3][7] = 1;
        assert_eq!(Fs::probe(&mut d), Ok(Probe::Foreign));
        assert!(matches!(Fs::format(d, "x"), Err(FsError::Foreign)));
        let mut d = MemDisk::new(64);
        assert_eq!(Fs::probe(&mut d), Ok(Probe::Blank));
        assert!(matches!(
            Fs::mount(MemDisk::new(64)),
            Err(FsError::NotFormatted)
        ));
        assert!(matches!(
            Fs::format(MemDisk::new(8), "x"),
            Err(FsError::TooSmall)
        ));
    }

    #[test]
    fn spatiu_epuizat_si_limite() {
        let mut fs = fresh(DATA_START as usize + 20);
        assert_eq!(
            fs.write("ns", "mare", &data(30 * BLOCK, 0), 0),
            Err(FsError::NoSpace)
        );
        // Eșecul nu lasă blocuri ocupate.
        assert_eq!(fs.usage().0, DATA_START);
        fs.write("ns", "mic", b"ok", 0).unwrap();
        assert_eq!(
            fs.write("ns", "x", &vec![0; MAX_FILE + 1], 0),
            Err(FsError::TooLarge)
        );
        let mut fs = fresh(64);
        for i in 0..INODES {
            fs.write("ns", &alloc::format!("f{i}"), b"", 0).unwrap();
        }
        assert_eq!(
            fs.write("ns", "unul-in-plus", b"", 0),
            Err(FsError::NoSpace)
        );
    }

    #[test]
    fn caderea_curentului_lasa_versiunea_veche_sau_noua() {
        // Pentru fiecare punct de întrerupere posibil al unei rescrieri, după remontare
        // fișierul are fie conținutul vechi, fie pe cel nou, niciodată un amestec.
        let old = data(20_000, 1);
        let new = data(30_000, 2);
        for k in 0..20 {
            let mut fs = fresh(256);
            fs.write("ns", "f", &old, 0).unwrap();
            let mut dev = fs.into_device();
            dev.fail_after = Some(k);
            let mut fs = Fs::mount(dev).unwrap();
            let _ = fs.write("ns", "f", &new, 0);
            let mut dev = fs.into_device();
            dev.fail_after = None;
            let mut fs = Fs::mount(dev).unwrap();
            let got = fs.read("ns", "f").unwrap();
            assert!(
                got == old || got == new,
                "întrerupere după {k} scrieri: amestec"
            );
            assert!(fs.check().unwrap().corrupt.is_empty());
        }
    }

    #[test]
    fn fisier_mare_cu_bloc_indirect() {
        let mut fs = fresh(1024);
        let big = data(MAX_FILE, 9);
        fs.write("ns", "mare", &big, 0).unwrap();
        let mut fs = Fs::mount(fs.into_device()).unwrap();
        assert_eq!(fs.read("ns", "mare").unwrap(), big);
        // Adăugare care trece de pragul blocurilor directe.
        let mut fs2 = fresh(256);
        let mut all = Vec::new();
        for i in 0..20u8 {
            let chunk = data(5000, i);
            fs2.append("ns", "a", &chunk, 0).unwrap();
            all.extend_from_slice(&chunk);
        }
        let mut fs2 = Fs::mount(fs2.into_device()).unwrap();
        assert_eq!(fs2.read("ns", "a").unwrap(), all);
    }
}
