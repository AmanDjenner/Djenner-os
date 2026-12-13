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
//! * Oprirea de urgență nu depinde de acest serviciu (rămâne în firul consolei).
//!
//! Handle 1 = canalul de ascultare; 2 = `AuditLog` (`READ` | `APPEND`); 3 = `Containment`.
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
use djenner_rt::abi::ipc::{MESSAGE_MAX, MessageFlags, PAYLOAD_MAX};
use djenner_rt::abi::log::LogLevel;
use djenner_rt::abi::secev::{
    EventKind, RECORD_SIZE, SEC_NOTIFY, SecRecord, Severity, Source, aparare as proto,
};
use djenner_sec::incident::{Book, Change, Recommendation, State};
use djenner_sec::rules::Rules;

djenner_rt::entry!(main);
djenner_rt::global_heap!();

const LISTEN: Handle = 1;
const AUDIT: Handle = 2;
const CONTAIN: Handle = 3;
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
    /// Acțiunile și refuzurile, în ordine.
    actions: Vec<String>,
}

struct Defense {
    rules: Rules,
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
        let mut recs = Vec::new();
        let _ = Self::scan(self.last, 0, |r| recs.push(*r));
        for r in &recs {
            self.observe(r);
        }
    }

    fn observe(&mut self, r: &SecRecord) {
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
        let Some(d) = self.rules.observe(r) else {
            return;
        };
        let (detector, pid, fact) = (d.detector, d.pid, d.text.clone());
        let change = self.book.add(d, r.time_ns);
        let (Change::Opened(id) | Change::Escalated(id) | Change::Updated(id)) = change;
        let replay = r.seq <= self.replay_until;
        let Some(inc) = self.book.get(id).cloned() else {
            return;
        };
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
        let _ = writeln!(
            s,
            "răspuns automat: {}",
            if self.book.policy.auto_quarantine {
                "activ — doar carantina (reversibilă); oprirea rămâne la administrator"
            } else {
                "dezactivat (doar recomandări)"
            }
        );
        if self.replay_until != 0 {
            let _ = writeln!(
                s,
                "repornit: {rebuilt} incidente reconstruite din jurnal (evenimentele până la seq {} \
                 nu au declanșat acțiuni noi); închiderile anterioare nu se păstrează",
                self.replay_until
            );
        }
        let _ = writeln!(
            s,
            "istoric disponibil de la seq {}; evenimente pierdute înainte de analiză (raportate \
             de kernel): {}, prioritare pierdute: {}; cereri refuzate: {}",
            self.first_seen, self.lost, self.lost_critical, self.refused_requests
        );
        s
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
            if ex.is_some_and(|e| e.reconstructed) {
                " [reconstruit]"
            } else {
                ""
            }
        )
    }

    fn incidents(&self) -> String {
        let all = self.book.all();
        if all.is_empty() {
            return String::from("niciun incident");
        }
        // Cele mai noi încap întotdeauna; cele vechi se omit dacă răspunsul e prea lung.
        let mut lines: Vec<String> = Vec::new();
        let mut len = 0;
        for i in all.iter().rev() {
            let l = self.line(i);
            if len + l.len() + 64 > PAYLOAD_MAX {
                lines.push(format!(
                    "… și încă {} incidente mai vechi",
                    all.len() - lines.len()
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
                self.incident(id).map(String::into_bytes)
            }
            proto::POLICY | proto::CLOSE if sender != 0 => {
                Err(self.refuse(sender, "doar administratorul (consola) schimbă politica"))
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
                self.book.close(id, fp).map_err(String::from)?;
                let t = format!(
                    "incidentul {id} închis de administrator ({})",
                    if fp { "fals pozitiv" } else { "confirmat" }
                );
                let _ = djenner_rt::sec_append(
                    AUDIT,
                    EventKind::Finding,
                    Severity::Info,
                    0,
                    [u64::from(id), u64::from(fp), 0],
                    &t,
                );
                djenner_rt::log(&format!("aparare: {t}"));
                Ok(t.into_bytes())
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
         implicit dezactivat (politica o dă administratorul); {} evenimente analizate{}",
        d.rules.seen,
        if d.replay_until != 0 {
            format!(
                ", {} incidente reconstruite (până la seq {})",
                d.extra.values().filter(|e| e.reconstructed).count(),
                d.replay_until
            )
        } else {
            String::new()
        }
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
