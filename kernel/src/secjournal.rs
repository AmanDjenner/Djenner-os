//! Jurnalul de securitate al kernelului (`secjournal`, ADR-0012 §2): magistrala de evenimente
//! de securitate.
//!
//! * Înregistrări structurate (`SecRecord`, 160 o) scrise **doar de kernel**; serviciile pot
//!   adăuga constatări prin `SecAppend`, cu autorul pus de kernel.
//! * Lanț SHA-256 calculat aici (`djenner_sec::chain`); pornirile se leagă între ele prin
//!   capătul copiei de pe disc.
//! * Sigilii (`SIGILIU pornire=… seq=… hash=…`) pe serial — martorul extern — la fiecare 256 de
//!   înregistrări și la 60 s.
//! * Copia persistentă: firul `jurnal-disc` predă înregistrările serviciului `stocare`; ce nu a
//!   ajuns pe disc e declarat printr-o înregistrare `Gap`.
//! * Emiterea nu blochează: limită de 50 de evenimente/s per proces; surplusul devine un singur
//!   eveniment `Flood`. Un abonat (`aparare`) e anunțat de firul `sec-paznic`, nu de emitent.
//!
//! Lacătul jurnalului nu e ținut niciodată în timpul altor operații (IPC, procese).

use crate::cap::Cap;
use crate::scheduler::TaskId;
use crate::sync::SpinLock;
use crate::{klog, process, time};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::secev::{EventKind, RECORD_SIZE, SecRecord, Severity, Source};
use djenner_sec::chain::Chain;

const RING: usize = 4096;
const EARLY_MAX: usize = 512;
const RATE_PER_SEC: u32 = 50;
const SEAL_EVERY: u32 = 256;
const SEAL_PERIOD_NS: u64 = 60_000_000_000;
/// Evenimente prioritare păstrate după ce au ieșit din inel, până le citește abonatul.
pub const RETAIN: usize = 1024;
/// Intervale de pierdere reținute pentru consolă.
const LOSS_HISTORY: usize = 64;

/// Evenimentele care nu se pierd fără urmă: risc ridicat/critic și deciziile de securitate.
fn priority(kind: u16, severity: u8) -> bool {
    severity >= Severity::High as u8
        || [
            EventKind::ContainmentAction,
            EventKind::ContainmentRefused,
            EventKind::EmergencyStop,
            EventKind::ServiceDown,
            EventKind::ServiceRestarted,
            EventKind::Incident,
            EventKind::Flood,
            EventKind::Gap,
            EventKind::AnalysisGap,
            EventKind::ProcFault,
            EventKind::DacpRejected,
        ]
        .iter()
        .any(|k| *k as u16 == kind)
}

fn seq_of(b: &[u8; RECORD_SIZE]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8]))
}

/// Contabilitatea pierderilor pentru analiză (P4).
#[derive(Clone, Copy, Default)]
pub struct Analysis {
    /// Ultima înregistrare citită de abonat (`aparare`).
    pub cursor: u64,
    /// Evenimente ieșite din memorie necitite (fără cele păstrate prioritar).
    pub lost: u64,
    /// Evenimente prioritare pierdute (coada prioritară plină) — raportate ca eroare.
    pub lost_critical: u64,
    /// Evenimente prioritare păstrate acum / în total.
    pub retained_now: usize,
    pub retained_total: u64,
    /// Intervale de pierdere raportate.
    pub intervals: usize,
}

struct Journal {
    chain: Option<Chain>,
    /// Capătul copiei de pe disc la pornire (geneza lanțului acestei porniri).
    prev_head: [u8; 32],
    /// Evenimente dinaintea inițializării (discul nu e încă montat).
    early: Vec<SecRecord>,
    ring: VecDeque<[u8; RECORD_SIZE]>,
    /// Ultimul `seq` acceptat de `stocare`.
    persisted: u64,
    /// Pe disc: activ dacă `stocare` a răspuns la `SEC_HEAD`.
    disk: bool,
    /// Primul `seq` care lipsește de pe disc și a cărui declarație (`Gap`) nu a ajuns încă pe
    /// disc, și `seq`-ul ultimei declarații: declarațiile sunt cumulative, ca o declarație
    /// pierdută să fie acoperită de următoarea.
    disk_gap: Option<(u64, u64)>,
    /// Lotul în curs conține declarația: la acceptarea lui, golul e închis.
    batch_decl: bool,
    rate: BTreeMap<u32, (u64, u32, u32)>,
    since_seal: u32,
    last_seal_ns: u64,
    subscriber: Option<(TaskId, Cap)>,
    notified: u64,
    /// Evenimente emise în total (inclusiv cele agregate).
    emitted: u64,
    suppressed: u64,
    analysis: Analysis,
    retained: VecDeque<[u8; RECORD_SIZE]>,
    /// Pierderea încă neraportată: (de la, până la, număr, critice).
    pending: Option<(u64, u64, u64, u64)>,
    losses: Vec<(u64, u64, u64, u64)>,
    /// Când a început pierderea încă neraportată.
    pending_since_ns: u64,
    /// Avertismentul „abonatul nu citește” a fost dat pentru pierderea curentă.
    warned: bool,
}

static J: SpinLock<Journal> = SpinLock::new(Journal {
    chain: None,
    prev_head: [0; 32],
    early: Vec::new(),
    ring: VecDeque::new(),
    persisted: 0,
    disk: false,
    disk_gap: None,
    batch_decl: false,
    rate: BTreeMap::new(),
    since_seal: 0,
    last_seal_ns: 0,
    subscriber: None,
    notified: 0,
    emitted: 0,
    suppressed: 0,
    analysis: Analysis {
        cursor: 0,
        lost: 0,
        lost_critical: 0,
        retained_now: 0,
        retained_total: 0,
        intervals: 0,
    },
    retained: VecDeque::new(),
    pending: None,
    losses: Vec::new(),
    pending_since_ns: 0,
    warned: false,
});

fn hex8(h: &[u8; 32]) -> String {
    let mut s = String::new();
    for b in &h[..8] {
        let _ = core::fmt::write(&mut s, format_args!("{b:02x}"));
    }
    s
}

fn hex(h: &[u8; 32]) -> String {
    let mut s = String::new();
    for b in h {
        let _ = core::fmt::write(&mut s, format_args!("{b:02x}"));
    }
    s
}

/// Adaugă în lanț (lacătul e ținut de apelant). Întoarce `true` dacă trebuie un sigiliu.
fn push(j: &mut Journal, mut rec: SecRecord) -> bool {
    j.emitted += 1;
    let Some(chain) = j.chain.as_mut() else {
        if j.early.len() < EARLY_MAX {
            j.early.push(rec);
        } else {
            j.suppressed += 1;
        }
        return false;
    };
    let b = chain.append(&mut rec);
    if j.ring.len() == RING
        && let Some(old) = j.ring.pop_front()
    {
        evict(j, old);
    }
    j.ring.push_back(b);
    j.since_seal += 1;
    j.since_seal >= SEAL_EVERY
}

fn note_loss(j: &mut Journal, seq: u64, critical: bool) {
    if j.pending.is_none() {
        j.pending_since_ns = time::uptime_ns();
    }
    let p = j.pending.get_or_insert((seq, seq, 0, 0));
    p.0 = p.0.min(seq);
    p.1 = p.1.max(seq);
    p.2 += 1;
    if critical {
        p.3 += 1;
        j.analysis.lost_critical += 1;
    } else {
        j.analysis.lost += 1;
    }
}

/// O înregistrare iese din inel: dacă abonatul nu a citit-o, e păstrată (prioritară) sau
/// numărată exact ca pierdută. Nu blochează niciodată.
fn evict(j: &mut Journal, old: [u8; RECORD_SIZE]) {
    let seq = seq_of(&old);
    if seq <= j.analysis.cursor {
        return;
    }
    if priority(u16::from_le_bytes([old[16], old[17]]), old[18]) {
        if j.retained.len() == RETAIN
            && let Some(x) = j.retained.pop_front()
        {
            note_loss(j, seq_of(&x), true);
        }
        j.retained.push_back(old);
        j.analysis.retained_total += 1;
    } else {
        note_loss(j, seq, false);
    }
}

/// Sigiliu: capătul curent pe serial (martorul extern) și o înregistrare `Checkpoint`.
fn seal_locked(j: &mut Journal, why: &str) {
    let Some(c) = j.chain else { return };
    klog!(
        Info,
        Security,
        "SIGILIU pornire={} seq={} hash={} ({why})",
        c.boot,
        c.seq,
        hex(&c.head)
    );
    let mut h8 = [0u8; 8];
    h8.copy_from_slice(&c.head[..8]);
    let rec = SecRecord::new(EventKind::Checkpoint, Severity::Info, 0, 0, why).with_args([
        c.seq,
        u64::from_le_bytes(h8),
        0,
        0,
    ]);
    j.since_seal = 0;
    j.last_seal_ns = time::uptime_ns();
    let _ = push(j, stamp(rec));
}

fn stamp(mut r: SecRecord) -> SecRecord {
    r.time_ns = time::uptime_ns();
    r
}

/// Emite un eveniment al kernelului. Evenimentele în rafală ale unui proces sunt limitate la
/// 50 pe secundă; surplusul e numărat și raportat ca `Flood`.
pub fn emit(rec: SecRecord) {
    let rec = stamp(rec);
    let mut j = J.lock();
    // Se limitează doar evenimentele pe care un proces le poate produce în rafală prin
    // propriile apeluri; ciclul de viață, deciziile de mandat și izolarea nu se pierd.
    let bursty = matches!(
        rec.kind,
        EventKind::CapDenied
            | EventKind::SyscallUnknown
            | EventKind::LogForgery
            | EventKind::LogLevelCapped
            | EventKind::QuotaHit
            | EventKind::NetBlocked
            | EventKind::StorageRefused
            | EventKind::RegistryRefused
            | EventKind::MandateRefused
            | EventKind::DelegationRefused
            | EventKind::ContainmentRefused
    );
    if rec.pid != 0 && bursty {
        let sec = rec.time_ns / 1_000_000_000;
        let e = j.rate.entry(rec.pid).or_insert((sec, 0, 0));
        if e.0 != sec {
            *e = (sec, 0, e.2);
        }
        e.1 += 1;
        if e.1 > RATE_PER_SEC {
            e.2 += 1;
            j.suppressed += 1;
            return;
        }
    }
    if push(&mut j, rec) {
        seal_locked(&mut j, "la 256 de înregistrări");
    }
}

/// Emite un eveniment despre procesul `pid` (mandatul îl află kernelul). Apelantul nu
/// trebuie să țină lacătul proceselor.
pub fn event(kind: EventKind, sev: Severity, pid: TaskId, args: [u64; 4], text: &str) {
    let mandate = if pid == 0 {
        0
    } else {
        process::mandate_of(pid).unwrap_or(0)
    };
    emit(SecRecord::new(kind, sev, pid as u32, mandate, text).with_args(args));
}

/// Ca [`event`], cu mandatul dat (pentru apelanții care îl cunosc deja).
pub fn event_m(
    kind: EventKind,
    sev: Severity,
    pid: TaskId,
    mandate: u64,
    args: [u64; 4],
    text: &str,
) {
    emit(SecRecord::new(kind, sev, pid as u32, mandate, text).with_args(args));
}

/// Pornește lanțul pornirii `boot`, legat de capătul copiei de pe disc. `broken` = ruptura
/// găsită de `stocare` la montare (segmentul vechi e deja în carantină).
pub fn init(boot: u64, prev_head: [u8; 32], prev_seq: u64, disk: bool, broken: Option<&str>) {
    let mut j = J.lock();
    if j.chain.is_some() {
        return;
    }
    j.chain = Some(Chain::new(boot, &prev_head));
    j.prev_head = prev_head;
    j.disk = disk;
    j.persisted = 0;
    let boot_rec = SecRecord::new(
        EventKind::Boot,
        Severity::Info,
        0,
        0,
        if disk {
            "pornire; legat de copia de pe disc"
        } else {
            "pornire fără disc (doar în memorie)"
        },
    )
    .with_args([boot, prev_seq, 0, 0]);
    let _ = push(&mut j, stamp(boot_rec));
    let early = core::mem::take(&mut j.early);
    for r in early {
        let _ = push(&mut j, r);
    }
    if let Some(why) = broken {
        let r = SecRecord::new(
            EventKind::Finding,
            Severity::High,
            0,
            0,
            "copia de pe disc a jurnalului de securitate a fost găsită modificată",
        );
        let _ = push(&mut j, stamp(r));
        drop(j);
        klog!(
            Error,
            Security,
            "JURNALUL DE SECURITATE DE PE DISC A FOST MODIFICAT: {why}; segmentul e în carantină"
        );
        j = J.lock();
    }
    seal_locked(&mut j, "pornire");
}

/// Înregistrările cu `seq > after` (cel mult `max`) din memorie.
/// Înregistrările prioritare păstrate (mai vechi decât inelul) vin primele, în ordinea `seq`.
pub fn read(after: u64, max: usize) -> Vec<[u8; RECORD_SIZE]> {
    let j = J.lock();
    let mut out: Vec<[u8; RECORD_SIZE]> = j
        .retained
        .iter()
        .filter(|b| seq_of(b) > after)
        .take(max)
        .copied()
        .collect();
    let first = j.ring.front().map_or(0, seq_of);
    let skip = after.saturating_add(1).saturating_sub(first.max(1)) as usize;
    let room = max - out.len();
    out.extend(j.ring.iter().skip(skip).take(room).copied());
    out
}

/// Abonatul a citit până la `upto` (`SecRead`): cursorul analizei avansează, iar înregistrările
/// prioritare livrate nu mai sunt păstrate.
pub fn mark_read(pid: TaskId, upto: u64) {
    let mut j = J.lock();
    if j.subscriber.map(|(p, _)| p) != Some(pid) || upto <= j.analysis.cursor {
        return;
    }
    j.analysis.cursor = upto;
    j.retained.retain(|b| seq_of(b) > upto);
}

/// Copia pe disc e activă (nu a fost oprită de un lot refuzat).
pub fn disk_active() -> bool {
    J.lock().disk
}

/// Contabilitatea pierderilor și ultimele intervale (de la, până la, număr, critice).
pub fn analysis() -> (Analysis, Vec<(u64, u64, u64, u64)>) {
    let j = J.lock();
    let mut a = j.analysis;
    a.retained_now = j.retained.len();
    a.intervals = j.losses.len();
    (a, j.losses.clone())
}

/// **Doar pentru teste**: un eveniment al kernelului fără limitarea pe proces (inundarea
/// jurnalului în testele P4).
pub fn test_emit(sev: Severity, text: &str, n: u64) {
    emit(SecRecord::new(EventKind::Finding, sev, 0, 0, text).with_args([n, 0, 0, 0]));
}

/// Capătul anterior de care e legată pornirea curentă.
pub fn genesis_prev() -> [u8; 32] {
    J.lock().prev_head
}

/// Sigiliul curent: (pornire, seq, capăt).
pub fn checkpoint() -> (u64, u64, [u8; 32]) {
    J.lock()
        .chain
        .map_or((0, 0, [0; 32]), |c| (c.boot, c.seq, c.head))
}

/// Sigiliu la cerere (consola, testele).
/// Întoarce sigiliul scris pe serial (capătul *dinaintea* înregistrării „sigiliu”).
pub fn seal(why: &str) -> (u64, u64, [u8; 32]) {
    let mut j = J.lock();
    let sealed = j.chain.map_or((0, 0, [0; 32]), |c| (c.boot, c.seq, c.head));
    seal_locked(&mut j, why);
    sealed
}

/// Statistici: (emise, suprimate prin limitare, în memorie, pe disc).
pub fn stats() -> (u64, u64, usize, u64) {
    let j = J.lock();
    (j.emitted, j.suppressed, j.ring.len(), j.persisted)
}

/// Verifică lanțul din memorie (ce a rămas în inel): continuitatea și hash-urile.
pub fn verify_memory() -> Result<(usize, u64), String> {
    let j = J.lock();
    let mut prev: Option<([u8; 32], u64)> = None;
    for b in j.ring.iter() {
        let r =
            SecRecord::decode(b).map_err(|_| String::from("înregistrare invalidă în memorie"))?;
        if let Some((h, s)) = prev
            && (r.prev_hash != h || r.seq != s + 1)
        {
            return Err(alloc::format!("lanț rupt în memorie la seq {}", r.seq));
        }
        prev = Some((djenner_sec::chain::record_hash(b), r.seq));
    }
    match (prev, j.chain) {
        (Some((h, s)), Some(c)) if h != c.head || s != c.seq => Err(String::from(
            "capătul din memorie nu corespunde ultimei înregistrări",
        )),
        _ => Ok((j.ring.len(), j.chain.map_or(0, |c| c.seq))),
    }
}

/// `SecSubscribe`: abonatul unic (serviciul `aparare`).
pub fn subscribe(pid: TaskId, c: Cap) {
    let old = J.lock().subscriber.replace((pid, c));
    if let Some((_, o)) = old {
        crate::ipc::release(&o);
    }
}

/// Lucrul periodic (firul `sec-paznic`): `Flood` pentru procesele limitate, sigiliul de 60 s,
/// anunțarea abonatului.
pub fn tick() {
    let now = time::uptime_ns();
    let sec = now / 1_000_000_000;
    let mut floods = Vec::new();
    // Starea abonatului se află fără lacătul jurnalului (ordinea lacătelor: niciodată
    // procesele sub jurnal).
    let sub = J.lock().subscriber.map(|(p, _)| p);
    let reading = sub.is_some_and(|p| process::status(p) == Some(process::Status::Running));
    let notify = {
        let mut j = J.lock();
        for (pid, e) in j.rate.iter_mut() {
            if e.0 != sec && e.2 > 0 {
                floods.push((*pid, e.2));
                e.2 = 0;
            }
        }
        j.rate.retain(|_, e| e.0 + 2 >= sec || e.2 > 0);
        if j.chain.is_some() && now.saturating_sub(j.last_seal_ns) >= SEAL_PERIOD_NS {
            seal_locked(&mut j, "periodic");
        }
        // Fără abonat, fiecare `Gap` ar scoate din inel o altă înregistrare necitită: pierderea
        // se acumulează (exact) și se raportează când abonatul revine sau la cel mult 60 s.
        let due = reading || now.saturating_sub(j.pending_since_ns) >= SEAL_PERIOD_NS;
        let first_warning = j.pending.is_some() && !reading && !j.warned;
        if first_warning {
            j.warned = true;
        }
        let loss = if due { j.pending.take() } else { None };
        if loss.is_some() {
            j.warned = false;
        }
        if let Some(l) = loss {
            if j.losses.len() == LOSS_HISTORY {
                j.losses.remove(0);
            }
            j.losses.push(l);
        }
        let last = j.chain.map_or(0, |c| c.seq);
        let notify = match j.subscriber {
            Some((pid, c)) if last > j.notified => {
                j.notified = last;
                Some((pid, c, last))
            }
            _ => None,
        };
        (notify, loss, first_warning)
    };
    let (notify, loss, first_warning) = notify;
    if first_warning {
        klog!(
            Warn,
            Security,
            "jurnalul de securitate: aparare nu citește, iar evenimentele încep să iasă din memorie \
             înainte de analiză; sunt numărate exact, cele prioritare sunt păstrate (cel mult {RETAIN})"
        );
    }
    if let Some((from, to, n, crit)) = loss {
        let mut t = String::new();
        let _ = core::fmt::write(
            &mut t,
            format_args!("analiză: {n} pierdute, seq {from}-{to}, {crit} critice"),
        );
        if crit > 0 {
            klog!(
                Error,
                Security,
                "jurnalul de securitate: {crit} evenimente PRIORITARE au fost pierdute înainte de \
                 analiză (coada prioritară de {RETAIN} plină); în total {n} evenimente, seq \
                 {from}–{to}"
            );
        } else {
            klog!(
                Warn,
                Security,
                "jurnalul de securitate: {n} evenimente au ieșit din memorie înainte de analiza \
                 aparare (seq {from}–{to}); evenimentele prioritare sunt păstrate"
            );
        }
        emit(
            SecRecord::new(
                EventKind::AnalysisGap,
                if crit > 0 {
                    Severity::High
                } else {
                    Severity::Medium
                },
                0,
                0,
                &t,
            )
            .with_args([from, to, n, crit]),
        );
    }
    for (pid, n) in floods {
        let mut t = String::new();
        let _ = core::fmt::write(
            &mut t,
            format_args!("{n} evenimente suprimate (peste {RATE_PER_SEC}/s)"),
        );
        let mandate = process::mandate_of(u64::from(pid)).unwrap_or(0);
        emit(
            SecRecord::new(EventKind::Flood, Severity::High, pid, mandate, &t).with_args([
                u64::from(n),
                1000,
                0,
                0,
            ]),
        );
    }
    if let Some((pid, c, last)) = notify {
        if process::status(pid) != Some(process::Status::Running) {
            J.lock().subscriber = None;
        } else {
            let _ = crate::ipc::post(c, djenner_abi::secev::SEC_NOTIFY, &last.to_le_bytes());
        }
    }
}

/// Pentru `jurnal-disc`: următorul lot nepredat (cel mult `max` înregistrări). Dacă unele au
/// ieșit din memorie înainte de predare, emite întâi un `Gap` declarat.
pub fn disk_batch(max: usize) -> Option<(Vec<u8>, u64)> {
    let mut j = J.lock();
    if !j.disk || j.chain.is_none() {
        return None;
    }
    let first = j.ring.front().map_or(0, seq_of);
    let jump = first > j.persisted + 1;
    // Declarația anterioară a ieșit din memorie înainte de a fi trimisă: nu va mai ajunge pe
    // disc, deci golul trebuie redeclarat.
    let lost_decl = j.disk_gap.is_some_and(|(_, d)| d < first);
    if jump || lost_decl {
        // Declarația e cumulativă (de la primul gol nedeclarat încă pe disc) și se scrie sub
        // același lacăt: dacă inelul e plin, chiar ea scoate din memorie înregistrarea `first`,
        // care e inclusă în interval.
        let from = j.disk_gap.map_or(j.persisted + 1, |g| g.0);
        let edge = if j.ring.len() == RING {
            first
        } else {
            first - 1
        };
        let to = edge.max(j.persisted);
        let mut t = String::new();
        let _ = core::fmt::write(
            &mut t,
            format_args!("înregistrările {from}–{to} nu au ajuns pe disc"),
        );
        let rec = stamp(
            SecRecord::new(EventKind::Gap, Severity::Medium, 0, 0, &t).with_args([from, to, 0, 0]),
        );
        // Sigiliul datorat (dacă e cazul) îl face următorul `emit`.
        let _ = push(&mut j, rec);
        let decl = j.chain.map_or(0, |c| c.seq);
        j.disk_gap = Some((from, decl));
    }
    let first = j.ring.front().map_or(0, seq_of);
    let skip = (j.persisted + 1).saturating_sub(first) as usize;
    // Golul se închide doar când chiar înregistrarea declarației ajunge pe disc.
    let decl = j.disk_gap.map(|g| g.1);
    let mut out = Vec::new();
    let mut last = 0;
    let mut has = false;
    for b in j.ring.iter().skip(skip).take(max) {
        out.extend_from_slice(b);
        last = seq_of(b);
        has |= decl == Some(last);
    }
    j.batch_decl = has;
    (!out.is_empty()).then_some((out, last))
}

/// `stocare` a acceptat lotul până la `seq`.
pub fn persisted(seq: u64) {
    let mut j = J.lock();
    j.persisted = j.persisted.max(seq);
    if j.batch_decl {
        j.disk_gap = None;
        j.batch_decl = false;
    }
}

/// Resincronizare după un răspuns pierdut (timeout): capătul raportat de `stocare` pentru
/// pornirea curentă. Dacă e hash-ul unei înregistrări din memorie, ea și cele dinainte sunt pe
/// disc. Întoarce `true` dacă s-a găsit.
pub fn resync(boot: u64, seq: u64, head: &[u8; 32]) -> bool {
    let mut j = J.lock();
    if j.chain.map(|c| c.boot) != Some(boot) {
        return false;
    }
    let found = j.ring.iter().any(|b| {
        u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8])) == seq
            && &djenner_sec::chain::record_hash(b) == head
    });
    if found {
        j.persisted = j.persisted.max(seq);
    }
    found
}

/// `stocare` a refuzat lotul: dezactivăm copia (altfel am repeta la nesfârșit) și raportăm.
pub fn disk_failed(why: &str) {
    J.lock().disk = false;
    klog!(
        Error,
        Security,
        "jurnalul de securitate nu mai poate fi scris pe disc: {why}"
    );
    emit(SecRecord::new(
        EventKind::Finding,
        Severity::High,
        0,
        0,
        "copia pe disc a jurnalului de securitate a fost oprită",
    ));
}

/// `SecAppend`: o constatare a serviciului `author`. Kernelul pune sursa și autorul
/// (`args[3]`); severitatea e plafonată la „ridicat” (critic doar din regulile `aparare`
/// prin `Incident`).
pub fn append_finding(author: TaskId, p: &[u8]) -> Result<u64, djenner_abi::error::ErrorCode> {
    use djenner_abi::error::ErrorCode;
    use djenner_abi::secev::APPEND_HEADER;
    if p.len() < APPEND_HEADER {
        return Err(ErrorCode::InvalidArgument);
    }
    let kind = EventKind::from_raw(u16::from_le_bytes([p[0], p[1]]))
        .filter(|k| k.appendable())
        .ok_or(ErrorCode::PermissionDenied)?;
    let mut sev = Severity::from_raw(p[2]).ok_or(ErrorCode::InvalidArgument)?;
    if sev == Severity::Critical && kind != EventKind::Incident {
        sev = Severity::High;
    }
    let subject = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
    let mut args = [0u64; 4];
    for (i, a) in args.iter_mut().enumerate().take(3) {
        *a = u64::from_le_bytes(p[8 + i * 8..16 + i * 8].try_into().unwrap_or([0; 8]));
    }
    args[3] = author;
    let text = core::str::from_utf8(&p[APPEND_HEADER..]).map_err(|_| ErrorCode::InvalidArgument)?;
    let mandate = if subject == 0 {
        0
    } else {
        process::mandate_of(TaskId::from(subject)).unwrap_or(0)
    };
    let mut r = SecRecord::new(kind, sev, subject, mandate, text).with_args(args);
    r.source = Source::Service;
    emit(r);
    Ok(checkpoint().1)
}

/// Primele 8 octeți ai hash-ului, în hex (pentru afișare).
pub fn short(h: &[u8; 32]) -> String {
    hex8(h)
}

/// Hash-ul complet în hex.
pub fn full(h: &[u8; 32]) -> String {
    hex(h)
}
