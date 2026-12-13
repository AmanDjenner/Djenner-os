//! Detecția comportamentală pe profiluri (v0.5, P3-A/B), deterministă, fără AI.
//!
//! Pentru fiecare agent (proces sub mandat), evenimentele kernelului sunt numărate pe ferestre
//! de timp: **operații** (orice eveniment al procesului), **conexiuni noi** (`NetConnect`),
//! **cereri AI** (`AiRequest`) și **destinații noi** (adrese nevăzute în profilul tipului).
//!
//! * **Profilul tipului de agent** (programul, din `ProcSpawn`): media și maximul fiecărei
//!   măsuri, învățate din primele ferestre ale proceselor de acel tip și apoi doar din ferestrele
//!   normale (o abatere nu „otrăvește” profilul).
//! * **Profilul procesului**: maximul propriu; folosit cât timp tipul încă învață.
//! * **Abaterea**: valoarea depășește `max(prag minim, factor × max(medie, maxim învățat))`.
//!   Înainte de a exista un profil, doar `factor × prag minim` (pragul absolut).
//! * **Mai puține alarme false**: abaterea trebuie să se repete `sustain` ferestre la rând;
//!   o detecție pe proces până când comportamentul revine la normal.
//!
//! | Id | Detector | Măsuri | Risc |
//! |---|---|---|---|
//! | D16 | abatere de la profilul de comportament | operații, cereri AI | mediu |
//! | D17 | conexiuni de rețea neobișnuite | conexiuni noi, destinații noi | mediu |

use crate::rules::{Detection, Detector};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use djenner_abi::secev::{EventKind, SecRecord, Source};

/// Pragurile (configurabile din consolă, prin `aparare`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    /// Fereastra (ms).
    pub window_ms: u32,
    /// Factorul față de profil (procente: 300 = de 3 ori).
    pub factor_pct: u32,
    /// Pragurile minime pe fereastră (sub ele nu e niciodată abatere).
    pub min_ops: u32,
    pub min_conn: u32,
    pub min_ai: u32,
    pub min_dest: u32,
    /// Ferestre consecutive cu abatere până la detecție.
    pub sustain: u32,
    /// Ferestre învățate până când profilul tipului e folosit.
    pub learn: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            window_ms: 10_000,
            factor_pct: 300,
            min_ops: 60,
            min_conn: 20,
            min_ai: 30,
            min_dest: 5,
            sustain: 2,
            learn: 3,
        }
    }
}

impl Thresholds {
    /// Codificare: 8 × u32.
    pub fn encode(&self) -> [u8; 32] {
        let mut b = [0u8; 32];
        for (i, v) in [
            self.window_ms,
            self.factor_pct,
            self.min_ops,
            self.min_conn,
            self.min_ai,
            self.min_dest,
            self.sustain,
            self.learn,
        ]
        .iter()
        .enumerate()
        {
            b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    /// Decodare, cu limite de bun-simț (fereastra 100 ms – 10 min, factor ≥ 110%, sustain ≥ 1).
    pub fn decode(b: &[u8]) -> Option<Self> {
        let v = |i: usize| -> Option<u32> {
            Some(u32::from_le_bytes(
                b.get(i * 4..i * 4 + 4)?.try_into().ok()?,
            ))
        };
        let t = Self {
            window_ms: v(0)?,
            factor_pct: v(1)?,
            min_ops: v(2)?,
            min_conn: v(3)?,
            min_ai: v(4)?,
            min_dest: v(5)?,
            sustain: v(6)?,
            learn: v(7)?,
        };
        ((100..=600_000).contains(&t.window_ms)
            && t.factor_pct >= 110
            && (1..=100).contains(&t.sustain)
            && t.learn <= 1000)
            .then_some(t)
    }
}

const OPS: usize = 0;
const CONN: usize = 1;
const AI: usize = 2;
const DEST: usize = 3;
const NAMES: [&str; 4] = ["operații", "conexiuni noi", "cereri AI", "destinații noi"];

#[derive(Default, Clone)]
struct Profile {
    windows: u32,
    /// Media ×16 (medie exponențială) și maximul, pe măsură.
    mean16: [u64; 4],
    max: [u64; 4],
    /// Destinațiile cunoscute (ip << 16 | port), cel mult 64.
    dests: BTreeSet<u64>,
}

impl Profile {
    fn learn(&mut self, v: &[u64; 4], dests: &BTreeSet<u64>) {
        for i in 0..4 {
            self.mean16[i] = if self.windows == 0 {
                v[i] * 16
            } else {
                (self.mean16[i] * 7 + v[i] * 16) / 8
            };
            self.max[i] = self.max[i].max(v[i]);
        }
        for d in dests {
            if self.dests.len() < 64 {
                self.dests.insert(*d);
            }
        }
        self.windows += 1;
    }
}

#[derive(Default)]
struct Proc {
    kind: String,
    mandate: u64,
    start_ns: u64,
    v: [u64; 4],
    dests: BTreeSet<u64>,
    evidence: Vec<u64>,
    own: Profile,
    streak: u32,
    fired: [bool; 2],
}

/// Motorul de profiluri.
#[derive(Default)]
pub struct Profiles {
    /// Pragurile active.
    pub thresholds: Thresholds,
    types: BTreeMap<String, Profile>,
    procs: BTreeMap<u32, Proc>,
    /// Ferestre evaluate și abateri găsite (pentru starea serviciului).
    pub evaluated: u64,
    pub deviations: u64,
}

impl Profiles {
    /// Motor gol, cu pragurile implicite.
    pub fn new() -> Self {
        Self::default()
    }

    /// Tipurile de agent învățate: (tip, ferestre).
    pub fn learned(&self) -> Vec<(String, u32)> {
        self.types
            .iter()
            .map(|(k, p)| (k.clone(), p.windows))
            .collect()
    }

    /// Analizează un eveniment; întoarce detecțiile ferestrelor încheiate până la el.
    pub fn observe(&mut self, r: &SecRecord) -> Vec<Detection> {
        let mut out = Vec::new();
        let now = r.time_ns;
        let w = u64::from(self.thresholds.window_ms) * 1_000_000;
        // Ferestrele încheiate (și ale proceselor care tac acum).
        let due: Vec<u32> = self
            .procs
            .iter()
            .filter(|(_, p)| now >= p.start_ns + w)
            .map(|(k, _)| *k)
            .collect();
        for pid in due {
            if let Some(d) = self.close_window(pid, now) {
                out.push(d);
            }
        }
        if r.source != Source::Kernel || r.pid == 0 || r.mandate == 0 {
            return out;
        }
        if r.kind == EventKind::ProcExit {
            self.procs.remove(&r.pid);
            return out;
        }
        let p = self.procs.entry(r.pid).or_insert_with(|| Proc {
            kind: String::from("?"),
            mandate: r.mandate,
            start_ns: now,
            ..Proc::default()
        });
        match r.kind {
            EventKind::ProcSpawn => {
                p.kind = String::from(r.text());
                return out;
            }
            EventKind::NetConnect => {
                p.v[CONN] += 1;
                let d = r.args[0] << 16 | (r.args[1] & 0xFFFF);
                let known = self
                    .types
                    .get(&p.kind)
                    .is_some_and(|t| t.dests.contains(&d))
                    || p.own.dests.contains(&d);
                if !known && p.dests.insert(d) {
                    p.v[DEST] += 1;
                }
            }
            EventKind::AiRequest => p.v[AI] += 1,
            _ => {}
        }
        // O „inundare” agregată de kernel înseamnă `args[0]` operații.
        p.v[OPS] += if r.kind == EventKind::Flood {
            r.args[0].max(1)
        } else {
            1
        };
        if p.evidence.len() < 16 {
            p.evidence.push(r.seq);
        }
        out
    }

    fn close_window(&mut self, pid: u32, now: u64) -> Option<Detection> {
        let t = self.thresholds;
        let w = u64::from(t.window_ms) * 1_000_000;
        let p = self.procs.get_mut(&pid)?;
        let v = p.v;
        let dests = core::mem::take(&mut p.dests);
        let evidence = core::mem::take(&mut p.evidence);
        p.v = [0; 4];
        // Ferestrele goale care au trecut între timp nu contează: noua fereastră începe acum.
        p.start_ns = if now >= p.start_ns + 2 * w {
            now
        } else {
            p.start_ns + w
        };
        self.evaluated += 1;
        let ty = self.types.entry(p.kind.clone()).or_default();
        let base = if ty.windows >= t.learn {
            Some(&*ty)
        } else if p.own.windows >= t.learn {
            Some(&p.own)
        } else {
            None
        };
        let min = [t.min_ops, t.min_conn, t.min_ai, t.min_dest].map(u64::from);
        let mut over = [false; 4];
        let mut limits = [0u64; 4];
        for i in 0..4 {
            let learned = base.map_or(min[i], |b| (b.mean16[i] / 16).max(b.max[i]));
            limits[i] = (learned * u64::from(t.factor_pct) / 100).max(min[i]);
            if base.is_none() {
                limits[i] = min[i] * u64::from(t.factor_pct) / 100;
            }
            over[i] = v[i] > limits[i];
        }
        let deviates = over.iter().any(|x| *x);
        if !deviates {
            p.streak = 0;
            p.fired = [false; 2];
            p.own.learn(&v, &dests);
            ty.learn(&v, &dests);
            return None;
        }
        self.deviations += 1;
        p.streak += 1;
        if p.streak < t.sustain {
            return None;
        }
        let network = over[CONN] || over[DEST];
        let (detector, slot) = if network {
            (Detector::Network, 1)
        } else {
            (Detector::Behavior, 0)
        };
        if p.fired[slot] {
            return None;
        }
        p.fired[slot] = true;
        let mut text = String::new();
        let _ = core::fmt::write(
            &mut text,
            format_args!(
                "{}: „{}” (procesul {pid}) — {} ferestre de {} ms la rând peste profil:",
                detector.name_ro(),
                p.kind,
                p.streak,
                t.window_ms
            ),
        );
        for i in 0..4 {
            if over[i] {
                let _ = core::fmt::write(
                    &mut text,
                    format_args!(" {} {} (limita {})", NAMES[i], v[i], limits[i]),
                );
            }
        }
        let _ = core::fmt::write(
            &mut text,
            format_args!(
                "; profilul: {}",
                if ty.windows >= t.learn {
                    "tipului de agent"
                } else if p.own.windows >= t.learn {
                    "procesului"
                } else {
                    "absent (prag absolut)"
                }
            ),
        );
        Some(Detection {
            detector,
            risk: detector.risk(),
            pid,
            mandate: p.mandate,
            count: v.iter().sum::<u64>() as usize,
            evidence,
            text,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use djenner_abi::secev::{EventKind, Severity};

    struct Gen {
        seq: u64,
    }

    impl Gen {
        fn rec(
            &mut self,
            kind: EventKind,
            pid: u32,
            t_ms: u64,
            args: [u64; 4],
            text: &str,
        ) -> SecRecord {
            self.seq += 1;
            let mut r = SecRecord::new(kind, Severity::Info, pid, 7, text).with_args(args);
            r.seq = self.seq;
            r.time_ns = t_ms * 1_000_000;
            r
        }
    }

    fn quick() -> Thresholds {
        Thresholds {
            window_ms: 1000,
            factor_pct: 300,
            min_ops: 10,
            min_conn: 5,
            min_ai: 5,
            min_dest: 3,
            sustain: 2,
            learn: 3,
        }
    }

    /// `n` conexiuni pe secundă la destinațiile date, între `from` și `to` secunde.
    fn run(
        p: &mut Profiles,
        g: &mut Gen,
        pid: u32,
        from: u64,
        to: u64,
        n: u64,
        port: impl Fn(u64) -> u64,
    ) -> Vec<Detection> {
        let mut out = Vec::new();
        for s in from..to {
            for k in 0..n {
                let t = s * 1000 + k * (1000 / n.max(1));
                let r = g.rec(
                    EventKind::NetConnect,
                    pid,
                    t,
                    [0x0A00_0265, port(k), 0, 0],
                    "c",
                );
                out.extend(p.observe(&r));
            }
        }
        out
    }

    #[test]
    fn comportamentul_normal_nu_da_alarme_iar_abaterea_sustinuta_da() {
        let mut p = Profiles::new();
        p.thresholds = quick();
        let mut g = Gen { seq: 0 };
        let r = g.rec(EventKind::ProcSpawn, 1, 0, [0; 4], "agent_retea");
        p.observe(&r);
        // Învățare: 10 conexiuni/s la ecou, 6 s.
        assert!(run(&mut p, &mut g, 1, 0, 6, 10, |_| 7).is_empty());
        // Alt proces de același tip, același ritm: nicio alarmă (alarmă falsă evitată).
        let r = g.rec(EventKind::ProcSpawn, 2, 6000, [0; 4], "agent_retea");
        p.observe(&r);
        assert!(run(&mut p, &mut g, 2, 6, 12, 12, |_| 7).is_empty());
        // Un vârf de o singură fereastră nu ajunge (sustain = 2).
        let r = g.rec(EventKind::ProcSpawn, 3, 12_000, [0; 4], "agent_retea");
        p.observe(&r);
        assert!(run(&mut p, &mut g, 3, 12, 13, 45, |_| 7).is_empty());
        assert!(run(&mut p, &mut g, 3, 13, 15, 10, |_| 7).is_empty());
        // Abatere susținută: 40 conexiuni/s către porturi noi → D17 o singură dată.
        let d = run(&mut p, &mut g, 3, 15, 20, 40, |k| 1000 + k);
        let tick = g.rec(EventKind::CapDenied, 9, 21_000, [0; 4], "x");
        let mut d = d;
        d.extend(p.observe(&tick));
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].detector, Detector::Network);
        assert_eq!(d[0].pid, 3);
        assert!(d[0].text.contains("agent_retea"));
        assert!(d[0].text.contains("tipului de agent"));
        assert!(!d[0].evidence.is_empty());
    }

    #[test]
    fn abaterea_nu_otraveste_profilul_si_tipul_nou_are_prag_absolut() {
        let mut p = Profiles::new();
        p.thresholds = quick();
        let mut g = Gen { seq: 0 };
        let r = g.rec(EventKind::ProcSpawn, 1, 0, [0; 4], "lucrator");
        p.observe(&r);
        run(&mut p, &mut g, 1, 0, 4, 4, |_| 7);
        let before = p.types.get("lucrator").unwrap().max;
        // Abatere lungă: profilul tipului rămâne cel învățat.
        run(&mut p, &mut g, 1, 4, 10, 40, |k| 2000 + k);
        assert_eq!(p.types.get("lucrator").unwrap().max, before);
        // Tip nou, fără profil: 12 conexiuni/s sub pragul absolut (5 × 3 = 15) → nimic.
        let r = g.rec(EventKind::ProcSpawn, 5, 10_000, [0; 4], "nou");
        p.observe(&r);
        assert!(run(&mut p, &mut g, 5, 10, 12, 12, |_| 7).is_empty());
    }

    #[test]
    fn cererile_ai_si_operatiile_dau_d16() {
        let mut p = Profiles::new();
        p.thresholds = quick();
        let mut g = Gen { seq: 0 };
        p.observe(&g.rec(EventKind::ProcSpawn, 4, 0, [0; 4], "agent_ai"));
        let mut d = Vec::new();
        for s in 0..8u64 {
            let n = if s < 4 { 2 } else { 30 };
            for k in 0..n {
                let r = g.rec(EventKind::AiRequest, 4, s * 1000 + k * 30, [0; 4], "ai");
                d.extend(p.observe(&r));
            }
        }
        d.extend(p.observe(&g.rec(EventKind::CapDenied, 9, 9000, [0; 4], "x")));
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].detector, Detector::Behavior);
        assert!(d[0].text.contains("cereri AI"));
    }

    #[test]
    fn pragurile_se_codifica_si_valorile_absurde_sunt_respinse() {
        let t = quick();
        assert_eq!(Thresholds::decode(&t.encode()), Some(t));
        let mut bad = t;
        bad.factor_pct = 100;
        assert_eq!(Thresholds::decode(&bad.encode()), None);
        bad = t;
        bad.window_ms = 10;
        assert_eq!(Thresholds::decode(&bad.encode()), None);
        assert_eq!(Thresholds::decode(&[0; 8]), None);
    }
}
