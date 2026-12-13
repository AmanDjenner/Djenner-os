//! Serviciul `aparare` (inelul 3, ADR-0012 §3 și §5, ADR-0016 §5): monitorizarea
//! deterministă a jurnalului de securitate, fără AI și fără rețea.
//!
//! * Abonat unic al jurnalului (`SecSubscribe`): citește înregistrările noi (`SecRead`), le trece
//!   prin detectoarele deterministe (`djenner_sec::rules`) și grupează detecțiile în incidente
//!   (`djenner_sec::incident`). Fiecare incident deschis sau escaladat e scris în jurnal
//!   (`Incident`, autorul îl pune kernelul) și anunțat la consolă.
//! * Răspunsul automat este **dezactivat implicit**: doar recomandări. Activat din consolă
//!   (`aparare auto da`), aplică automat **doar carantina** (reversibilă), prin capabilitatea
//!   `Containment`; kernelul refuză țintele protejate. Oprirea unui mandat rămâne decizia
//!   administratorului. Nicio acțiune nu vine de la un model AI.
//! * Kernelul îl supraveghează (`sec-paznic`) și îl repornește dacă se oprește. La pornire,
//!   incidentele se reconstruiesc din jurnalul din memorie; evenimentele de dinaintea ultimei
//!   căderi (ultimul `ServiceDown` emis de kernel) sunt doar reconstruite, fără acțiuni noi
//!   și fără înregistrări duplicate.
//! * Starea incidentelor (deschise, închise, fals pozitive) e păstrată în registrul persistent
//!   (`djenner_sec::ledger`), în spațiul `serviciu/aparare` pe care kernelul îl leagă doar de
//!   PID-ul curent al serviciului. La repornire, închiderile sunt reaplicate în ordinea
//!   jurnalului; incidentele pornirilor anterioare rămân vizibile (`P<pornire>-<cheie>`).
//! * Oprirea de urgență nu depinde de acest serviciu (rămâne în firul consolei).
//!
//! Handle 1 = canalul de ascultare; 2 = `AuditLog` (`READ` | `APPEND`); 3 = `Containment`;
//! 4 = clientul `stocare` (doar dacă există disc).
#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use djenner_rt::Handle;
use djenner_rt::abi::contain::Action;
use djenner_rt::abi::ipc::{HEADER_SIZE, MESSAGE_MAX, MessageFlags, PAYLOAD_MAX};
use djenner_rt::abi::log::LogLevel;
use djenner_rt::abi::secev::{
    EventKind, RECORD_SIZE, SEC_NOTIFY, SecRecord, Severity, Source, aparare as proto,
};
use djenner_rt::abi::store;
use djenner_sec::incident::{Book, Change, Recommendation, State};
use djenner_sec::ledger::{self, Action as LedgerAction, Entry, Ledger, Problem};
use djenner_sec::profile::{Profiles, Thresholds};
use djenner_sec::rules::{Detection, Detector, Rules};

djenner_rt::entry!(main);
djenner_rt::global_heap!();

const LISTEN: Handle = 1;
const AUDIT: Handle = 2;
const CONTAIN: Handle = 3;
const STORE: Handle = 4;
/// Fișierul registrului (în spațiul `serviciu/aparare`).
const LEDGER: &str = "incidente";
/// Înregistrări citite pe apel.
const BATCH: usize = 32;
/// Cât se așteaptă o cerere înainte de a verifica anunțurile jurnalului.
const POLL_NS: u64 = 20_000_000;

#[derive(Default)]
struct Extra {
    /// Reconstruit din jurnal la pornire (fără acțiuni noi).
    reconstructed: bool,
    /// Procesele puse în carantină pentru acest incident.
    quarantined: BTreeSet<u32>,
    /// Procesele pentru care s-a încercat carantina (o singură încercare pe proces).
    tried: BTreeSet<u32>,
    /// Procesele pentru care s-a încercat izolarea de rețea (D17).
    isolated: BTreeSet<u32>,
    /// Acțiunile și refuzurile, în ordine.
    actions: Vec<String>,
    /// Cheia în registrul persistent: seq-ul primei dovezi.
    key: u64,
    /// Închiderea a fost reaplicată din registru (după repornire).
    restored: bool,
}

/// Registrul persistent al stării incidentelor (P1).
#[derive(Default)]
struct Persist {
    /// `None` = fără registru (fără disc, registru ilizibil sau defect injectat).
    ledger: Option<Ledger>,
    /// Pornirea curentă a sistemului.
    boot: u64,
    /// Ce s-a găsit la pornire.
    recovery: String,
    /// Închiderile pornirii curente de reaplicat, în ordinea jurnalului: (seq, cheie, fals).
    pending: Vec<(u64, u64, bool)>,
    reapplied: u64,
    writes: u64,
    failures: u64,
}

fn store_call(lbl: u32, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut reply = [0u8; MESSAGE_MAX];
    // Legarea spațiului o trimite kernelul imediat după pornire; o așteptăm cel mult 2 s.
    for attempt in 0..40 {
        let m = djenner_rt::call(STORE, lbl, payload, &mut reply)
            .map_err(|e| format!("serviciul stocare nu răspunde ({})", e.description_ro()))?;
        let body = &reply[HEADER_SIZE..][..m.payload_len as usize];
        if !m.flags.contains(MessageFlags::ERROR) {
            return Ok(body.to_vec());
        }
        let e = String::from_utf8_lossy(body).into_owned();
        if !e.contains("nu are spațiu de stocare") || attempt == 39 {
            return Err(e);
        }
        djenner_rt::sleep_ns(50_000_000);
    }
    Err(String::from("stocare: spațiul serviciului nu a fost legat"))
}

/// Citește un fișier întreg (`None` dacă nu există).
fn store_get(name: &str) -> Result<Option<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut total = usize::MAX;
    while out.len() < total {
        let mut p = Vec::from((out.len() as u32).to_le_bytes());
        p.extend_from_slice(&4000u16.to_le_bytes());
        p.push(name.len() as u8);
        p.extend_from_slice(name.as_bytes());
        let r = match store_call(store::GET, &p) {
            Ok(r) => r,
            Err(e) if e.contains("fișierul nu există") && out.is_empty() => return Ok(None),
            Err(e) => return Err(e),
        };
        if r.len() < 4 {
            return Err(String::from("răspuns invalid de la stocare"));
        }
        total = u32::from_le_bytes([r[0], r[1], r[2], r[3]]) as usize;
        if r.len() == 4 {
            break;
        }
        out.extend_from_slice(&r[4..]);
    }
    Ok(Some(out))
}

/// Scrie (înlocuiește) sau adaugă; atomic la ultima bucată.
fn store_put(name: &str, data: &[u8], append: bool) -> Result<(), String> {
    let room = PAYLOAD_MAX - 2 - name.len();
    let chunks: Vec<&[u8]> = if data.is_empty() {
        alloc::vec![data]
    } else {
        data.chunks(room).collect()
    };
    let last = chunks.len() - 1;
    for (i, c) in chunks.into_iter().enumerate() {
        let mut flags = 0;
        if i == 0 {
            flags |= store::PUT_FIRST;
            if append {
                flags |= store::PUT_APPEND;
            }
        }
        if i == last {
            flags |= store::PUT_LAST;
        }
        let mut p = Vec::with_capacity(2 + name.len() + c.len());
        p.push(flags);
        p.push(name.len() as u8);
        p.extend_from_slice(name.as_bytes());
        p.extend_from_slice(c);
        store_call(store::PUT, &p)?;
    }
    Ok(())
}

fn thresholds_ro(t: &Thresholds) -> String {
    format!(
        "fereastra {} ms, factor {}%, minime pe fereastră: operații {}, conexiuni {}, cereri AI \
         {}, destinații noi {}; {} ferestre la rând; învățare {} ferestre",
        t.window_ms, t.factor_pct, t.min_ops, t.min_conn, t.min_ai, t.min_dest, t.sustain, t.learn
    )
}

fn key_ro(boot: u64, key: u64) -> String {
    format!("P{boot}-{key}")
}

fn closed_ro(a: LedgerAction) -> &'static str {
    match a {
        LedgerAction::Opened => "deschis",
        LedgerAction::Confirmed => "închis (confirmat)",
        LedgerAction::FalsePositive => "închis (fals pozitiv)",
    }
}

struct Defense {
    rules: Rules,
    profiles: Profiles,
    book: Book,
    extra: BTreeMap<u32, Extra>,
    /// Ultima înregistrare analizată.
    last: u64,
    /// Înregistrările până la acest număr (inclusiv) sunt doar reconstruite.
    replay_until: u64,
    /// Prima înregistrare disponibilă la pornire.
    first_seen: u64,
    /// Pierderile raportate de kernel (`Gap` de analiză): evenimente și dintre ele prioritare.
    lost: u64,
    lost_critical: u64,
    actions_ok: u64,
    actions_refused: u64,
    refused_requests: u64,
    persist: Persist,
}

/// `pornire:u64 cheie:u64` de la octetul 4 (după `id:u32` în INCIDENT, după `id fals` în CLOSE).
fn key_at(b: &[u8]) -> Option<(u64, u64)> {
    let x = b.get(4..20)?;
    Some((
        u64::from_le_bytes(x[..8].try_into().ok()?),
        u64::from_le_bytes(x[8..].try_into().ok()?),
    ))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn detectors_text(d: &[djenner_sec::rules::Detector]) -> String {
    let mut s = String::new();
    for (i, x) in d.iter().enumerate() {
        let _ = write!(
            s,
            "{}D{} {}",
            if i > 0 { ", " } else { "" },
            *x as u8,
            x.name_ro()
        );
    }
    s
}

/// Oprirea recomandată administratorului: mandatul, sau procesul dacă nu are mandat.
fn stop_hint(mandate: u64, pid: u32) -> String {
    if mandate != 0 {
        format!("oprirea mandatului {mandate} (comanda „opreste {mandate}”)")
    } else {
        format!("oprirea procesului {pid} (comanda „opreste proces {pid}”)")
    }
}

fn state_ro(s: State) -> &'static str {
    match s {
        State::Open => "deschis",
        State::Confirmed => "închis (confirmat)",
        State::FalsePositive => "închis (fals pozitiv)",
    }
}

impl Defense {
    fn new() -> Self {
        Self {
            rules: Rules::new(),
            profiles: Profiles::new(),
            book: Book::new(),
            extra: BTreeMap::new(),
            last: 0,
            replay_until: 0,
            first_seen: 0,
            lost: 0,
            lost_critical: 0,
            actions_ok: 0,
            actions_refused: 0,
            refused_requests: 0,
            persist: Persist::default(),
        }
    }

    /// O constatare a serviciului în jurnalul de securitate (și la consolă).
    fn finding(sev: Severity, args: [u64; 3], text: &str) {
        let _ = djenner_rt::sec_append(AUDIT, EventKind::Finding, sev, 0, args, text);
        let level = if sev >= Severity::High {
            LogLevel::Error
        } else {
            LogLevel::Warn
        };
        djenner_rt::log_with(level, &format!("aparare: {text}"));
    }

    /// La pornire: citirea și verificarea registrului persistent, recuperarea după o scriere
    /// întreruptă sau o corupție (copia originală e păstrată, nimic nu e șters).
    fn load_ledger(&mut self) {
        let p = &mut self.persist;
        // La boot, serviciul pornește înaintea lanțului jurnalului (care așteaptă discul): numărul
        // pornirii e valid abia după prima înregistrare (`Boot`, seq 1).
        for _ in 0..100 {
            match djenner_rt::sec_checkpoint(AUDIT) {
                Ok((seq, _, boot)) if seq > 0 => {
                    p.boot = boot;
                    break;
                }
                _ => djenner_rt::sleep_ns(50_000_000),
            }
        }
        if djenner_rt::handle_inspect(STORE).is_err() {
            p.recovery =
                String::from("fără disc: starea incidentelor nu se păstrează după repornire");
            return;
        }
        let data = match store_get(LEDGER) {
            Ok(Some(d)) => d,
            Ok(None) => {
                p.ledger = Some(Ledger::new());
                p.recovery = String::from("registru nou");
                return;
            }
            Err(e) => {
                p.recovery = format!(
                    "registrul nu poate fi citit ({e}); nu este suprascris — starea nu se mai \
                     păstrează până la decizia administratorului"
                );
                let t = format!("registrul incidentelor nu poate fi citit: {e}");
                Self::finding(Severity::High, [0, 0, 0], &t);
                return;
            }
        };
        let l = ledger::load(&data);
        let n = l.ledger.len();
        let (rewrite, text) = match l.problem {
            None => (
                false,
                format!("{n} înregistrări verificate (lanț SHA-256 intact)"),
            ),
            Some(Problem::TornTail { bytes }) => {
                let t = format!(
                    "registrul incidentelor: scriere întreruptă recuperată — {bytes} octeți \
                     incompleți eliminați, {n} înregistrări verificate păstrate"
                );
                Self::finding(Severity::Medium, [n as u64, bytes as u64, 0], &t);
                (true, t)
            }
            Some(Problem::Corrupt { index, why }) => {
                // Dovada: copia originală, păstrată înainte de orice rescriere.
                let copy = format!(
                    "incidente.corupt.{}.{}",
                    p.boot,
                    djenner_rt::clock_ns() / 1_000_000
                );
                if let Err(e) = store_put(&copy, &data, false) {
                    p.recovery = format!(
                        "registru corupt la înregistrarea {index} ({why}); copia nu a putut fi \
                         păstrată ({e}), deci registrul nu este rescris"
                    );
                    Self::finding(Severity::High, [index as u64, 0, 0], &p.recovery);
                    return;
                }
                let t = format!(
                    "registrul incidentelor corupt la înregistrarea {index} ({why}); copia \
                     originală păstrată în {copy}; {n} înregistrări verificate păstrate"
                );
                Self::finding(Severity::High, [index as u64, n as u64, 0], &t);
                (true, t)
            }
        };
        let mut ledger = l.ledger;
        let mut text = text;
        if ledger.len() >= ledger::COMPACT_AT {
            ledger = ledger.compacted(ledger::COMPACT_KEEP);
            let _ = write!(
                text,
                "; compactat la {} înregistrări (cele mai noi {} incidente)",
                ledger.len(),
                ledger::COMPACT_KEEP
            );
        }
        let rewrite = rewrite || ledger.len() != n;
        if rewrite && let Err(e) = store_put(LEDGER, &ledger.encode_all(), false) {
            p.recovery = format!("{text}; rescrierea a eșuat ({e}): registrul nu mai e scris");
            return;
        }
        p.pending = ledger
            .entries()
            .iter()
            .filter(|e| e.boot == p.boot && e.action.is_close())
            .map(|e| (e.at_seq, e.key, e.action == LedgerAction::FalsePositive))
            .collect();
        p.pending.sort_unstable();
        p.ledger = Some(ledger);
        p.recovery = text;
    }

    /// Scrie o înregistrare: întâi pe disc (o singură scriere atomică), apoi în memorie.
    fn persist_write(&mut self, e: &Entry) -> Result<(), String> {
        let p = &mut self.persist;
        let l = p
            .ledger
            .as_mut()
            .ok_or("registrul persistent nu este disponibil")?;
        if l.len() >= ledger::COMPACT_AT {
            let c = l.compacted(ledger::COMPACT_KEEP);
            store_put(LEDGER, &c.encode_all(), false)?;
            *l = c;
        }
        let rec = l.prepare(e).map_err(String::from)?;
        match store_put(LEDGER, &rec, true) {
            Ok(()) => {
                l.commit(&rec);
                p.writes += 1;
                Ok(())
            }
            Err(why) => {
                p.failures += 1;
                djenner_rt::log_with(
                    LogLevel::Error,
                    &format!("aparare: scrierea în registrul incidentelor a eșuat: {why}"),
                );
                Err(why)
            }
        }
    }

    /// SHA-256 al înregistrării-dovadă `seq` (zero dacă nu mai e în memorie).
    fn evidence_digest(seq: u64, current: &SecRecord) -> [u8; 32] {
        if current.seq == seq {
            return ledger::evidence_digest(&current.encode());
        }
        let mut b = [0u8; RECORD_SIZE];
        match djenner_rt::sec_read(AUDIT, seq - 1, &mut b) {
            Ok(1) if SecRecord::decode(&b).is_ok_and(|r| r.seq == seq) => {
                ledger::evidence_digest(&b)
            }
            _ => [0; 32],
        }
    }

    /// Reaplică închiderile din registru făcute înainte de evenimentul `before`.
    fn apply_closures(&mut self, before: u64) {
        while let Some(&(at, key, fp)) = self.persist.pending.first() {
            if at >= before {
                break;
            }
            self.persist.pending.remove(0);
            let id = self
                .extra
                .iter()
                .find(|(_, x)| x.key == key)
                .map(|(i, _)| *i);
            if let Some(id) = id
                && self.book.close(id, fp).is_ok()
            {
                self.persist.reapplied += 1;
                if let Some(x) = self.extra.get_mut(&id) {
                    x.restored = true;
                }
            }
        }
    }

    /// Citește înregistrările cu `seq > after` (cel mult `upto`, dacă e nenul) și le dă lui `f`.
    fn scan(after: u64, upto: u64, mut f: impl FnMut(&SecRecord)) -> (u64, Option<u64>) {
        let mut buf = [0u8; RECORD_SIZE * BATCH];
        let mut cur = after;
        let mut first = None;
        loop {
            let Ok(n) = djenner_rt::sec_read(AUDIT, cur, &mut buf) else {
                return (cur, first);
            };
            if n == 0 {
                return (cur, first);
            }
            for i in 0..n {
                let Ok(r) = SecRecord::decode(&buf[i * RECORD_SIZE..(i + 1) * RECORD_SIZE]) else {
                    continue;
                };
                if upto != 0 && r.seq > upto {
                    return (cur, first);
                }
                first.get_or_insert(r.seq);
                cur = r.seq;
                f(&r);
            }
        }
    }

    /// La pornire: ultima cădere (sau oprire) a serviciului anunțată de kernel.
    fn find_replay_boundary(&mut self) {
        let (seq, _, _) = djenner_rt::sec_checkpoint(AUDIT).unwrap_or((0, [0; 32], 0));
        let mut boundary = 0;
        let (_, first) = Self::scan(0, seq, |r| {
            if r.kind == EventKind::ServiceDown && r.source == Source::Kernel {
                boundary = r.seq;
            }
        });
        self.replay_until = boundary;
        self.first_seen = first.unwrap_or(0);
    }

    /// Analizează tot ce e nou în jurnal.
    fn pump(&mut self) {
        // Pe rând, fără a copia tot jurnalul din memorie (după o inundare: mii de înregistrări).
        let _ = Self::scan(self.last, 0, |r| self.observe(r));
        self.apply_closures(self.last + 1);
    }

    fn observe(&mut self, r: &SecRecord) {
        self.apply_closures(r.seq);
        self.last = r.seq;
        // Contabilitatea exactă a pierderilor o ține kernelul (P4); aici doar o însumăm.
        if r.kind == EventKind::AnalysisGap && r.source == Source::Kernel {
            self.lost += r.args[2] - r.args[3];
            self.lost_critical += r.args[3];
            if r.seq > self.replay_until {
                djenner_rt::log_with(
                    LogLevel::Warn,
                    &format!(
                        "aparare: kernelul raportează {} evenimente neanalizate (seq {}–{}), \
                         dintre care {} prioritare pierdute",
                        r.args[2], r.args[0], r.args[1], r.args[3]
                    ),
                );
            }
        }
        // Regulile cu prag fix și profilurile de comportament (P3), ambele deterministe.
        let mut dets: Vec<Detection> = self.rules.observe(r).into_iter().collect();
        dets.extend(self.profiles.observe(r));
        for d in dets {
            self.on_detection(d, r);
        }
    }

    fn on_detection(&mut self, d: Detection, r: &SecRecord) {
        let (detector, pid, fact) = (d.detector, d.pid, d.text.clone());
        let change = self.book.add(d, r.time_ns);
        let (Change::Opened(id) | Change::Escalated(id) | Change::Updated(id)) = change;
        let replay = r.seq <= self.replay_until;
        let Some(inc) = self.book.get(id).cloned() else {
            return;
        };
        if matches!(change, Change::Opened(_)) {
            let key = inc.evidence.first().copied().unwrap_or(r.seq);
            self.extra.entry(id).or_default().key = key;
            let known = self
                .persist
                .ledger
                .as_ref()
                .is_none_or(|l| l.opened(self.persist.boot, key).is_some());
            if !known {
                let e = Entry {
                    action: LedgerAction::Opened,
                    risk: inc.risk as u8,
                    boot: self.persist.boot,
                    key,
                    at_seq: r.seq,
                    time_ns: r.time_ns,
                    pid: inc.pid,
                    id,
                    mandate: inc.mandate,
                    evidence: Self::evidence_digest(key, r),
                };
                let _ = self.persist_write(&e);
            }
        }
        let ex = self.extra.entry(id).or_default();
        if replay {
            ex.reconstructed = true;
            return;
        }
        if matches!(change, Change::Updated(_)) && !ex.quarantined.is_empty() {
            return;
        }
        let what = match change {
            Change::Opened(_) => "deschis",
            Change::Escalated(_) => "escaladat",
            Change::Updated(_) => "actualizat",
        };
        if !matches!(change, Change::Updated(_)) {
            let _ = djenner_rt::sec_append(
                AUDIT,
                EventKind::Incident,
                inc.risk,
                pid,
                [u64::from(id), inc.risk as u64, detector as u64],
                &format!(
                    "incident {id} {what}: D{} risc {}",
                    detector as u8,
                    inc.risk.name_ro()
                ),
            );
            let level = if inc.risk >= Severity::Medium {
                LogLevel::Warn
            } else {
                LogLevel::Info
            };
            djenner_rt::log_with(
                level,
                &format!(
                    "aparare: incidentul {id} {what} — risc {}, procesul {pid}, mandatul {}; {fact}; \
                     recomandare: {} ({})",
                    inc.risk.name_ro(),
                    inc.mandate,
                    inc.recommendation.ro(),
                    if inc.automatic {
                        "aplicată automat"
                    } else {
                        "doar recomandare: decizia administratorului"
                    }
                ),
            );
        }
        let wants_quarantine = matches!(
            inc.recommendation,
            Recommendation::Quarantine | Recommendation::QuarantineAndAskStop
        );
        if wants_quarantine && inc.automatic && pid != 0 && ex.tried.insert(pid) {
            match djenner_rt::contain(CONTAIN, pid, Action::Quarantine as u64, u64::from(id)) {
                Ok(()) => {
                    ex.quarantined.insert(pid);
                    ex.actions.push(format!(
                        "carantină aplicată automat procesului {pid} (după seq {})",
                        r.seq
                    ));
                    self.actions_ok += 1;
                    djenner_rt::log_with(
                        LogLevel::Warn,
                        &format!(
                            "aparare: procesul {pid} pus în carantină (incidentul {id}); \
                             eliberare: „elibereaza {pid}”"
                        ),
                    );
                }
                Err(e) => {
                    ex.actions.push(format!(
                        "carantina procesului {pid} refuzată de kernel: {}",
                        e.description_ro()
                    ));
                    self.actions_refused += 1;
                    djenner_rt::log_with(
                        LogLevel::Warn,
                        &format!(
                            "aparare: carantina procesului {pid} a fost refuzată de kernel: {}",
                            e.description_ro()
                        ),
                    );
                }
            }
        }
        // Conexiuni neobișnuite (D17), cu răspunsul automat activ: izolarea de rețea
        // (reversibilă, cu termen; o aplică și o verifică kernelul).
        if detector == Detector::Network
            && self.book.policy.auto_quarantine
            && pid != 0
            && ex.isolated.insert(pid)
        {
            match djenner_rt::contain(CONTAIN, pid, Action::IsolateNetwork as u64, u64::from(id)) {
                Ok(()) => {
                    ex.actions.push(format!(
                        "izolare de rețea aplicată automat procesului {pid} (după seq {})",
                        r.seq
                    ));
                    self.actions_ok += 1;
                    djenner_rt::log_with(
                        LogLevel::Warn,
                        &format!(
                            "aparare: procesul {pid} izolat de rețea (incidentul {id}); \
                             eliberare: „elibereaza retea {pid}”"
                        ),
                    );
                }
                Err(e) => {
                    ex.actions.push(format!(
                        "izolarea de rețea a procesului {pid} refuzată de kernel: {}",
                        e.description_ro()
                    ));
                    self.actions_refused += 1;
                }
            }
        }
        if inc.recommendation == Recommendation::QuarantineAndAskStop
            && !matches!(change, Change::Updated(_))
        {
            djenner_rt::log_with(
                LogLevel::Warn,
                &format!(
                    "aparare: incidentul {id} este critic — {} rămâne decizia administratorului; \
                     nicio oprire automată",
                    stop_hint(inc.mandate, inc.pid)
                ),
            );
        }
    }

    fn status(&self) -> String {
        let all = self.book.all();
        let open = all.iter().filter(|i| i.state == State::Open).count();
        let rebuilt = self.extra.values().filter(|e| e.reconstructed).count();
        let mut s = String::new();
        let _ = writeln!(
            s,
            "aparare: activ (inelul 3, detecție deterministă, fără AI); analizate {} evenimente, \
             ultimul seq {}",
            self.rules.seen, self.last
        );
        let _ = writeln!(
            s,
            "incidente: {} în total, {open} deschise; acțiuni automate: {} aplicate, {} refuzate \
             de kernel",
            all.len(),
            self.actions_ok,
            self.actions_refused
        );
        let learned: Vec<String> = self
            .profiles
            .learned()
            .iter()
            .map(|(k, n)| format!("{k} ({n})"))
            .collect();
        let _ = writeln!(
            s,
            "detecție comportamentală (D16, D17): {}; ferestre evaluate {}, cu abatere {}; \
             profiluri: {}",
            thresholds_ro(&self.profiles.thresholds),
            self.profiles.evaluated,
            self.profiles.deviations,
            if learned.is_empty() {
                String::from("niciunul încă")
            } else {
                learned.join(", ")
            }
        );
        let _ = writeln!(
            s,
            "răspuns automat: {}",
            if self.book.policy.auto_quarantine {
                "activ — doar carantina și izolarea de rețea (reversibile); oprirea rămâne la \
                 administrator"
            } else {
                "dezactivat (doar recomandări)"
            }
        );
        if self.replay_until != 0 {
            let _ = writeln!(
                s,
                "repornit: {rebuilt} incidente reconstruite din jurnal (evenimentele până la seq {} \
                 nu au declanșat acțiuni noi); închideri reaplicate din registru: {}",
                self.replay_until, self.persist.reapplied
            );
        }
        let p = &self.persist;
        match &p.ledger {
            Some(l) => {
                let hist = self.historic();
                let _ = writeln!(
                    s,
                    "registrul incidentelor (serviciu/aparare/{LEDGER}): {} înregistrări, \
                     {} incidente din alte porniri sau nereconstruite ({} deschise); scrieri {}, \
                     eșuate {}; la pornire: {}",
                    l.len(),
                    hist.len(),
                    hist.iter().filter(|(_, c)| c.is_none()).count(),
                    p.writes,
                    p.failures,
                    p.recovery
                );
            }
            None => {
                let _ = writeln!(s, "registrul incidentelor: inactiv — {}", p.recovery);
            }
        }
        let _ = writeln!(
            s,
            "istoric disponibil de la seq {}; evenimente pierdute înainte de analiză (raportate \
             de kernel): {}, prioritare pierdute: {}; cereri refuzate: {}",
            self.first_seen, self.lost, self.lost_critical, self.refused_requests
        );
        s
    }

    /// Incidentele din registru care nu sunt în memorie (alte porniri sau dovezi pierdute):
    /// deschiderea și închiderea, dacă există.
    fn historic(&self) -> Vec<(&Entry, Option<&Entry>)> {
        let Some(l) = &self.persist.ledger else {
            return Vec::new();
        };
        l.entries()
            .iter()
            .filter(|e| e.action == LedgerAction::Opened)
            .filter(|e| e.boot != self.persist.boot || !self.extra.values().any(|x| x.key == e.key))
            .map(|e| (e, l.closed(e.boot, e.key)))
            .collect()
    }

    fn historic_line(o: &Entry, c: Option<&Entry>) -> String {
        format!(
            "incident {}: risc {}, {}, procesul {}, mandatul {}; din registrul persistent \
             (pornirea {}, incidentul {} al acelei instanțe)",
            key_ro(o.boot, o.key),
            Severity::from_raw(o.risk).map_or("?", Severity::name_ro),
            closed_ro(c.map_or(LedgerAction::Opened, |c| c.action)),
            o.pid,
            o.mandate,
            o.boot,
            o.id
        )
    }

    fn line(&self, i: &djenner_sec::incident::Incident) -> String {
        let ex = self.extra.get(&i.id);
        let applied = ex.is_some_and(|e| !e.quarantined.is_empty());
        format!(
            "incident {}: risc {}, {}, procesul {}, mandatul {}; {}; recomandare: {} — {}{}",
            i.id,
            i.risk.name_ro(),
            state_ro(i.state),
            i.pid,
            i.mandate,
            detectors_text(&i.detectors),
            i.recommendation.ro(),
            if applied {
                "aplicată"
            } else if i.automatic {
                "automat"
            } else {
                "doar recomandare"
            },
            match ex {
                Some(e) if e.restored => " [reconstruit] [închiderea păstrată în registru]",
                Some(e) if e.reconstructed => " [reconstruit]",
                _ => "",
            }
        )
    }

    fn incidents(&self) -> String {
        let all = self.book.all();
        let hist = self.historic();
        if all.is_empty() && hist.is_empty() {
            return String::from("niciun incident");
        }
        // Cele mai noi încap întotdeauna; cele vechi se omit dacă răspunsul e prea lung.
        let mut lines: Vec<String> = Vec::new();
        let mut len = 0;
        let total = all.len() + hist.len();
        let current = all.iter().rev().map(|i| self.line(i));
        let older = hist.iter().rev().map(|(o, c)| Self::historic_line(o, *c));
        for l in current.chain(older) {
            if len + l.len() + 64 > PAYLOAD_MAX {
                lines.push(format!(
                    "… și încă {} incidente mai vechi",
                    total - lines.len()
                ));
                break;
            }
            len += l.len() + 1;
            lines.push(l);
        }
        lines.reverse();
        lines.join("\n")
    }

    fn incident(&self, id: u32) -> Result<String, String> {
        let i = self
            .book
            .get(id)
            .ok_or_else(|| format!("incidentul {id} nu există"))?;
        let mut s = self.line(i);
        s.push('\n');
        let _ = writeln!(s, "deschis la {} ms de la pornire", i.opened_ns / 1_000_000);
        if let Some(ex) = self.extra.get(&id) {
            let saved = self
                .persist
                .ledger
                .as_ref()
                .is_some_and(|l| l.opened(self.persist.boot, ex.key).is_some());
            let _ = writeln!(
                s,
                "registrul persistent: {} ({})",
                key_ro(self.persist.boot, ex.key),
                if saved { "păstrat" } else { "nepăstrat" }
            );
        }
        for f in &i.facts {
            let _ = writeln!(s, "fapt: {f}");
        }
        let mut ev = String::new();
        for (k, e) in i.evidence.iter().enumerate() {
            let _ = write!(ev, "{}{e}", if k > 0 { " " } else { "" });
        }
        let _ = writeln!(
            s,
            "dovezi (seq în jurnalul de securitate): {ev}{}",
            if i.evidence.len() >= 64 {
                " (primele 64)"
            } else {
                ""
            }
        );
        if let Some(ex) = self.extra.get(&id) {
            for a in &ex.actions {
                let _ = writeln!(s, "acțiune: {a}");
            }
        }
        if i.recommendation == Recommendation::QuarantineAndAskStop {
            let _ = writeln!(
                s,
                "decizia administratorului: {} — ireversibilă, nu se face automat",
                stop_hint(i.mandate, i.pid)
            );
        }
        Ok(s)
    }

    fn historic_detail(&self, boot: u64, key: u64) -> Result<String, String> {
        let l = self
            .persist
            .ledger
            .as_ref()
            .ok_or("registrul persistent nu este disponibil")?;
        let o = l
            .opened(boot, key)
            .ok_or_else(|| format!("incidentul {} nu există în registru", key_ro(boot, key)))?;
        let c = l.closed(boot, key);
        let mut s = Self::historic_line(o, c);
        s.push('\n');
        let hex = |h: &[u8; 32]| {
            let mut t = String::new();
            for b in &h[..8] {
                let _ = write!(t, "{b:02x}");
            }
            t
        };
        let _ = writeln!(
            s,
            "dovada: seq {key} în jurnalul de securitate al pornirii {boot}, SHA-256 {}…",
            if o.evidence == [0; 32] {
                String::from("indisponibil (dovada ieșise din memorie)")
            } else {
                hex(&o.evidence)
            }
        );
        if let Some(c) = c {
            let _ = writeln!(
                s,
                "închis de administrator: {} (după seq {})",
                closed_ro(c.action),
                c.at_seq
            );
        }
        Ok(s)
    }

    /// Închiderea (doar consola): întâi în registrul persistent, apoi în memorie.
    fn close(&mut self, id: u32, fp: bool, key: Option<(u64, u64)>) -> Result<String, String> {
        let action = if fp {
            LedgerAction::FalsePositive
        } else {
            LedgerAction::Confirmed
        };
        let how = if fp { "fals pozitiv" } else { "confirmat" };
        let boot = self.persist.boot;
        let (entry, name) = if id != 0 {
            let i = self
                .book
                .get(id)
                .ok_or_else(|| format!("incidentul {id} nu există"))?;
            if i.state != State::Open {
                return Err(String::from("incidentul este deja închis"));
            }
            let key = self.extra.get(&id).map_or(0, |x| x.key);
            let evidence = self
                .persist
                .ledger
                .as_ref()
                .and_then(|l| l.opened(boot, key))
                .map_or([0; 32], |o| o.evidence);
            let e = Entry {
                action,
                risk: i.risk as u8,
                boot,
                key,
                at_seq: self.last,
                time_ns: djenner_rt::clock_ns(),
                pid: i.pid,
                id,
                mandate: i.mandate,
                evidence,
            };
            (e, format!("{id}"))
        } else {
            let (b, k) = key.ok_or("folosire: CLOSE 0 fals_pozitiv pornire cheie")?;
            if b == boot && self.extra.values().any(|x| x.key == k) {
                return Err(String::from(
                    "incidentul e în memorie: închide-l după numărul lui",
                ));
            }
            let o = self
                .persist
                .ledger
                .as_ref()
                .and_then(|l| l.opened(b, k))
                .copied()
                .ok_or_else(|| format!("incidentul {} nu există în registru", key_ro(b, k)))?;
            let e = Entry {
                action,
                at_seq: self.last,
                time_ns: djenner_rt::clock_ns(),
                ..o
            };
            (e, key_ro(b, k))
        };
        let kept = if self.persist.ledger.is_some() {
            self.persist_write(&entry).map_err(|w| {
                format!(
                    "închiderea nu a putut fi scrisă în registrul persistent ({w}); incidentul \
                     rămâne deschis"
                )
            })?;
            "păstrat în registrul persistent"
        } else {
            "fără registru persistent: nu se păstrează după repornire"
        };
        if id != 0 {
            self.book.close(id, fp).map_err(String::from)?;
        }
        let t = format!("incidentul {name} închis de administrator ({how}); {kept}");
        let _ = djenner_rt::sec_append(
            AUDIT,
            EventKind::Finding,
            Severity::Info,
            0,
            [u64::from(id), u64::from(fp), entry.key],
            &format!("incidentul {name} închis ({how}), dovada seq {}", entry.key),
        );
        djenner_rt::log(&format!("aparare: {t}"));
        Ok(t)
    }

    /// Injectarea unui defect în registru (doar kernelul, pentru teste).
    fn fault(&mut self, p: &[u8]) -> Result<String, String> {
        let l = self
            .persist
            .ledger
            .as_ref()
            .ok_or("registrul persistent nu este disponibil")?;
        let t = match p.first().copied() {
            Some(1) => {
                let e = Entry {
                    action: LedgerAction::Opened,
                    risk: 0,
                    boot: self.persist.boot,
                    key: u64::MAX,
                    at_seq: self.last,
                    time_ns: 0,
                    pid: 0,
                    id: 0,
                    mandate: 0,
                    evidence: [0; 32],
                };
                let rec = l.prepare(&e).map_err(String::from)?;
                store_put(LEDGER, &rec[..77], true)?;
                String::from("scriere întreruptă simulată: 77 de octeți dintr-o înregistrare")
            }
            Some(2) => {
                let idx = u32_at(p, 1).ok_or("folosire: FAULT 2 indice:u32")? as usize;
                let mut data = store_get(LEDGER)?.ok_or("registrul nu există")?;
                let at = idx * ledger::RECORD + 30;
                let b = data.get_mut(at).ok_or("indice în afara registrului")?;
                *b ^= 0x01;
                store_put(LEDGER, &data, false)?;
                format!("octetul {at} modificat (înregistrarea {idx})")
            }
            _ => return Err(String::from("folosire: FAULT 1 | FAULT 2 indice:u32")),
        };
        self.persist.ledger = None;
        self.persist.recovery = format!("defect injectat ({t}); verificarea la repornire");
        djenner_rt::log_with(LogLevel::Warn, &format!("aparare: TEST — {t}"));
        Ok(t)
    }

    fn refuse(&mut self, sender: u32, why: &str) -> String {
        self.refused_requests += 1;
        djenner_rt::log_with(
            LogLevel::Warn,
            &format!("aparare: cerere refuzată — procesul {sender} ({why})"),
        );
        format!("refuzat: {why}")
    }

    fn handle(&mut self, lbl: u32, sender: u32, p: &[u8]) -> Result<Vec<u8>, String> {
        match lbl {
            proto::STATUS => Ok(self.status().into_bytes()),
            proto::INCIDENTS => Ok(self.incidents().into_bytes()),
            proto::INCIDENT => {
                let id = u32_at(p, 0).ok_or("folosire: INCIDENT id:u32")?;
                if id == 0 {
                    let (boot, key) = key_at(p).ok_or("folosire: INCIDENT 0 pornire cheie")?;
                    return self.historic_detail(boot, key).map(String::into_bytes);
                }
                self.incident(id).map(String::into_bytes)
            }
            proto::POLICY | proto::CLOSE | proto::FAULT | proto::THRESHOLDS if sender != 0 => {
                Err(self.refuse(sender, "doar administratorul (consola) schimbă politica"))
            }
            proto::FAULT => self.fault(p).map(String::into_bytes),
            proto::THRESHOLDS => {
                let t = Thresholds::decode(p).ok_or("praguri invalide")?;
                self.profiles.thresholds = t;
                let s = format!("aparare: praguri noi — {}", thresholds_ro(&t));
                djenner_rt::log(&s);
                Ok(s.into_bytes())
            }
            proto::POLICY => {
                let on = p.first().copied().unwrap_or(0) != 0;
                self.book.policy.auto_quarantine = on;
                let t = if on {
                    "aparare: răspuns automat activat — doar carantina (reversibilă)"
                } else {
                    "aparare: răspuns automat dezactivat — doar recomandări"
                };
                djenner_rt::log(t);
                Ok(t.as_bytes().to_vec())
            }
            proto::CLOSE => {
                let id = u32_at(p, 0).ok_or("folosire: CLOSE id:u32 fals_pozitiv:u8")?;
                let fp = p.get(4).copied().unwrap_or(0) != 0;
                self.close(id, fp, key_at(&p[p.len().min(1)..]))
                    .map(String::into_bytes)
            }
            _ => Err(String::from("cerere necunoscută")),
        }
    }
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

fn main() -> i64 {
    if djenner_rt::heap::init(2 << 20).is_err() {
        djenner_rt::log("aparare: memoria de lucru nu a putut fi alocată");
        return 1;
    }
    let mut d = Defense::new();
    d.load_ledger();
    d.find_replay_boundary();
    // Anunțurile kernelului: capătul `tx` e dat kernelului, `rx` rămâne aici.
    let (tx, rx) = match djenner_rt::channel_create() {
        Ok(p) => p,
        Err(_) => {
            djenner_rt::log("aparare: canalul de anunțuri nu a putut fi creat");
            return 2;
        }
    };
    if let Err(e) = djenner_rt::sec_subscribe(AUDIT, tx) {
        djenner_rt::log(&format!(
            "aparare: abonarea la jurnalul de securitate a fost refuzată: {}",
            e.description_ro()
        ));
        return 3;
    }
    d.pump();
    djenner_rt::log(&format!(
        "serviciul aparare a pornit (inelul 3): detecție deterministă, fără AI; răspuns automat \
         implicit dezactivat (politica o dă administratorul); {} evenimente analizate{}; \
         registrul incidentelor: {}",
        d.rules.seen,
        if d.replay_until != 0 {
            format!(
                ", {} incidente reconstruite (până la seq {})",
                d.extra.values().filter(|e| e.reconstructed).count(),
                d.replay_until
            )
        } else {
            String::new()
        },
        d.persist.recovery
    ));
    let mut buf = [0u8; MESSAGE_MAX];
    let mut note = [0u8; MESSAGE_MAX];
    loop {
        match djenner_rt::recv_timeout(LISTEN, &mut buf, POLL_NS) {
            Ok(Some(m)) => {
                let n = m.header.cap_count as usize;
                let call = m.header.flags.contains(MessageFlags::CALL) && n > 0;
                for &c in &m.caps[..n.saturating_sub(usize::from(call))] {
                    let _ = djenner_rt::handle_close(c);
                }
                // Răspunsurile reflectă tot ce a sosit în jurnal până acum.
                d.pump();
                let res = d.handle(m.header.label, m.header.sender, m.payload(&buf));
                if call {
                    match res {
                        Ok(data) => answer(m.caps[n - 1], m.header.label, true, &data),
                        Err(why) => answer(m.caps[n - 1], m.header.label, false, why.as_bytes()),
                    }
                }
            }
            Ok(None) => {}
            Err(_) => {
                djenner_rt::log("aparare: canalul de ascultare s-a închis; serviciul se oprește");
                return 4;
            }
        }
        let mut notified = false;
        while let Ok(Some(m)) = djenner_rt::try_recv(rx, &mut note) {
            if m.header.sender == 0 && m.header.label == SEC_NOTIFY {
                notified = true;
            }
        }
        if notified {
            d.pump();
        }
    }
}
