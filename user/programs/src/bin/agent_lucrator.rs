//! Sub-agent DACP (ADR-0011, docs/AGENT_COMMUNICATION.md). Nu este AI: execută sarcini
//! dintr-un vocabular mic, primite de la agentul părinte prin protocolul DACP.
//!
//! Handle 1 = capătul canalului DACP primit de la părinte (mutat de kernel la
//! `ProcessCreate`). Rulează sub un sub-mandat delegat, pe care kernelul îl verifică la
//! fiecare acțiune; nu are fabrică de procese, deci nu poate delega mai departe.
#![no_std]
#![no_main]

use core::fmt::Write;
use djenner_rt::abi::dacp::{self, Kind};
use djenner_rt::abi::error::ErrorCode;
use djenner_rt::abi::ipc::{MESSAGE_MAX, MessageFlags};
use djenner_rt::abi::mandate::Mode;
use djenner_rt::{Handle, Text};

djenner_rt::entry!(main);

const CHANNEL: Handle = 1;
const ACTIONS: &str = "mandat,memorie,stare";

fn reply(to: Handle, task: u32, status: Result<(), ErrorCode>, text: &str) {
    let code = match status {
        Ok(()) => 0,
        Err(e) => e.as_raw() as u8,
    };
    let mut out = [0u8; dacp::Header::SIZE + dacp::MAX_CONTENT];
    let n = dacp::encode(Kind::Result, task, code, text, &mut out);
    let _ = djenner_rt::send(to, dacp::LABEL, MessageFlags::REPLY, &out[..n], &[]);
    let _ = djenner_rt::handle_close(to);
}

/// `true` dacă `hay` conține `needle` (ASCII, fără diferență între majuscule și minuscule).
fn contains_ci(hay: &str, needle: &str) -> bool {
    hay.as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

/// O sarcină: `actiune [argument]`. Rezultatul vine de la kernel.
fn task(content: &str, t: &mut Text<255>) -> Result<(), ErrorCode> {
    let (mut action, mut arg) = content
        .trim()
        .split_once(' ')
        .unwrap_or((content.trim(), ""));
    // Formulări libere („256 KiB de memorie”): cuvântul cheie și primul număr.
    if !matches!(action, "mandat" | "memorie" | "stare")
        && contains_ci(content, "memori")
        && let Some(n) = content
            .split(|c: char| !c.is_ascii_digit())
            .find(|w| !w.is_empty())
    {
        action = "memorie";
        arg = n;
    }
    match action {
        "mandat" => {
            let q = djenner_rt::mandate_query()?;
            let _ = write!(
                t,
                "sub-mandat: {} acțiuni din {}, {} MiB din {}, {} s din {}",
                q.usage.actions,
                q.mandate.limits.max_actions,
                q.usage.memory_mib,
                q.mandate.limits.max_memory_mib,
                q.usage.elapsed_s,
                q.mandate.limits.max_duration_s
            );
            Ok(())
        }
        "memorie" => {
            let kib: u64 = arg
                .trim()
                .trim_end_matches(|c: char| !c.is_ascii_digit())
                .parse()
                .map_err(|_| ErrorCode::InvalidArgument)?;
            if kib == 0 || kib > 1 << 20 {
                return Err(ErrorCode::InvalidArgument);
            }
            let len = kib * 1024;
            let a = djenner_rt::memory_map(0, len, true)?;
            // Memoria e folosită efectiv (scriere + citire), apoi eliberată.
            let p = a as *mut u8;
            // SAFETY: zona [a, a+len) tocmai a fost mapată, inscriptibilă, în spațiul nostru.
            let ok = unsafe {
                p.write_volatile(0xA5);
                p.add(len as usize - 1).write_volatile(0x5A);
                p.read_volatile() == 0xA5 && p.add(len as usize - 1).read_volatile() == 0x5A
            };
            djenner_rt::memory_unmap(a, len)?;
            if !ok {
                return Err(ErrorCode::InvalidArgument);
            }
            let _ = write!(t, "{kib} KiB alocați, scriși, verificați și eliberați");
            Ok(())
        }
        "stare" => {
            let _ = write!(
                t,
                "lucrez de la pornirea sistemului de {} s; aștept sarcini",
                djenner_rt::clock_ns() / 1_000_000_000
            );
            Ok(())
        }
        _ => {
            let _ = write!(
                t,
                "acțiune necunoscută pentru acest sub-agent (știu: {ACTIONS})"
            );
            Err(ErrorCode::NotFound)
        }
    }
}

fn main() -> i64 {
    let Ok(info) = djenner_rt::mandate_query() else {
        djenner_rt::log("agent_lucrator: pornesc doar sub un mandat");
        return 1;
    };
    djenner_rt::logf!(
        "agent_lucrator: sub-agent DACP pornit sub mandat delegat (domenii 0x{:x}, {} MiB, {} s)",
        info.mandate.scope.bits(),
        info.mandate.limits.max_memory_mib,
        info.mandate.limits.max_duration_s
    );
    let mut peer: Option<u32> = None;
    let mut buf = [0u8; MESSAGE_MAX];
    loop {
        let Ok(m) = djenner_rt::recv(CHANNEL, &mut buf) else {
            djenner_rt::log("agent_lucrator: canalul DACP s-a închis; mă opresc");
            return 0;
        };
        let n = m.header.cap_count as usize;
        let call = m.header.flags.contains(MessageFlags::CALL) && n > 0;
        for &c in &m.caps[..n.saturating_sub(usize::from(call))] {
            let _ = djenner_rt::handle_close(c);
        }
        if !call {
            continue;
        }
        let to = m.caps[n - 1];
        // Identitatea: expeditorul e pus de kernel; primul expeditor devine partenerul,
        // oricine altcineva e refuzat.
        let sender = m.header.sender;
        if *peer.get_or_insert(sender) != sender {
            djenner_rt::logf!(
                "agent_lucrator: mesaj DACP de la procesul {sender}, străin — refuzat"
            );
            reply(
                to,
                0,
                Err(ErrorCode::PermissionDenied),
                "nu ești agentul meu părinte",
            );
            continue;
        }
        if m.header.label != dacp::LABEL {
            reply(
                to,
                0,
                Err(ErrorCode::Unsupported),
                "aștept doar mesaje DACP",
            );
            continue;
        }
        let Ok((h, content)) = dacp::decode(m.payload(&buf)) else {
            reply(
                to,
                0,
                Err(ErrorCode::InvalidArgument),
                "mesaj DACP invalid (versiune, tip sau lungime)",
            );
            continue;
        };
        let mut t = Text::<255>::new();
        let status = match h.kind {
            Kind::Discover => {
                // Mandatul raportat e cel văzut de kernel, nu unul declarat.
                let q = djenner_rt::mandate_query();
                match q {
                    Ok(q) => {
                        let mm = q.mandate;
                        let _ = write!(
                            t,
                            "rol=lucrator;actiuni={ACTIONS};domenii={};actiuni_max={};s={};mib={};procese={};regim={};delegare={}",
                            mm.scope.bits(),
                            mm.limits.max_actions,
                            mm.limits.max_duration_s,
                            mm.limits.max_memory_mib,
                            mm.limits.max_processes,
                            if mm.mode == Mode::Autonomous {
                                "autonom"
                            } else {
                                "standard"
                            },
                            if q.delegation { "da" } else { "nu" }
                        );
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            Kind::Task => {
                djenner_rt::logf!("agent_lucrator: sarcina DACP {} — {content}", h.task);
                let r = task(content, &mut t);
                if let Err(e) = r
                    && t.as_str().is_empty()
                {
                    let _ = write!(t, "kernelul a refuzat: {}", e.description_ro());
                }
                djenner_rt::logf!(
                    "agent_lucrator: sarcina {} {} — {}",
                    h.task,
                    if r.is_ok() {
                        "îndeplinită"
                    } else {
                        "refuzată/eșuată"
                    },
                    t.as_str()
                );
                r
            }
            Kind::Collab => {
                let action = content.split(' ').next().unwrap_or("");
                if ACTIONS.split(',').any(|a| a == action) {
                    let _ = write!(t, "accept colaborarea pentru „{action}”");
                    Ok(())
                } else {
                    let _ = write!(t, "refuz: „{action}” nu este în competențele mele");
                    Err(ErrorCode::Unsupported)
                }
            }
            Kind::Delegate => {
                let _ = write!(
                    t,
                    "nu pot delega mai departe: sub-mandatul meu nu include fabrica de procese"
                );
                Err(ErrorCode::PermissionDenied)
            }
            Kind::Result => {
                let _ = write!(t, "un sub-agent nu primește rezultate");
                Err(ErrorCode::InvalidArgument)
            }
        };
        reply(to, h.task, status, t.as_str());
    }
}
