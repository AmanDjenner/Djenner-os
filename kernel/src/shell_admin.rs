//! Administrarea proceselor și a mandatelor din consolă (v0.2.1):
//! `porneste`, `proces`, `procese`, `mandat nou`, `mandat`, `mandate`, `pauza`,
//! `reia`, `opreste`, `cereri`, `aproba`, `respinge`, `jurnal`, `urmareste`.
//!
//! Comenzile rulează în firul kernelului: niciun agent nu le poate apela, bloca
//! sau ocoli. Fiecare funcție întoarce și un rezultat, ca testele T3 să verifice
//! exact ce vede administratorul.

use super::{Out, color};
use crate::cap::Cap;
use crate::process::{self, Launch, Status};
use crate::scheduler::{self, TaskId};
use crate::sync::SpinLock;
use crate::{console, ipc, log, mandate, services, time};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;
use djenner_abi::error::ErrorCode;
use djenner_abi::log::LogLevel;
use djenner_abi::mandate::{Domain, Limits, Mandate, Mode, Scope};

macro_rules! say {
    ($c:expr, $($arg:tt)*) => {{
        color($c);
        let _ = write!(Out, $($arg)*);
    }};
}

fn status_ro(s: &Status) -> String {
    match s {
        Status::Running => "rulează".to_string(),
        Status::Exited(c) => format!("încheiat, cod {c}"),
        Status::Faulted(why) => format!("oprit de kernel: {why}"),
        Status::Killed(why) => format!("oprit: {why}"),
    }
}

fn scope_ro(s: Scope) -> String {
    let names: Vec<&str> = Domain::ALL
        .iter()
        .filter(|d| s.contains(**d))
        .map(|d| d.name_ro())
        .collect();
    if names.is_empty() {
        "niciunul".to_string()
    } else {
        names.join(", ")
    }
}

// ---------------------------------------------------------------------------
// porneste

/// `porneste <program> [--mandat <ID>]`: întoarce PID-ul sau explicația refuzului.
/// Capetele consolei ale canalelor de conversație, pe PID-ul agentului.
static CHATS: SpinLock<BTreeMap<TaskId, Cap>> = SpinLock::new(BTreeMap::new());

/// Cât așteaptă consola răspunsul unui agent.
const CHAT_TIMEOUT_NS: u64 = 5_000_000_000;

pub fn start(arg: &str) -> Result<TaskId, String> {
    let mut words = arg.split_whitespace();
    let Some(name) = words.next() else {
        return Err("folosire: porneste <program> [--mandat <ID>] (vezi programe)".to_string());
    };
    let mandate_id = match (words.next(), words.next(), words.next()) {
        (None, _, _) => None,
        (Some("--mandat"), Some(id), None) => Some(
            id.parse::<u64>()
                .map_err(|_| format!("„{id}” nu este un număr de mandat"))?,
        ),
        _ => return Err("folosire: porneste <program> [--mandat <ID>]".to_string()),
    };
    let policy = process::launch_policy(name)
        .ok_or_else(|| format!("programul „{name}” nu există (vezi comanda programe)"))?;
    match (policy, mandate_id) {
        (Launch::Internal, _) => {
            return Err(format!(
                "„{name}” este un serviciu de sistem sau un program intern al testelor; \
                 nu poate fi pornit din consolă"
            ));
        }
        (Launch::NeedsMandate, None) => {
            return Err(format!(
                "„{name}” este un agent și pornește doar sub un mandat: \
                 porneste {name} --mandat <ID> (creați unul cu „mandat nou”)"
            ));
        }
        _ => {}
    }
    let (mut caps, mut granted): (Vec<_>, Vec<&str>) = match mandate_id {
        Some(m) => {
            mandate::admit(m).map_err(|why| format!("mandatul {m}: {why}"))?;
            mandate::caps_for(m).into_iter().unzip()
        }
        None => (Vec::new(), Vec::new()),
    };
    // Un agent pornit din consolă primește, ultimul, capătul de primire al
    // canalului de conversație; consola păstrează capătul de trimitere.
    let chat = mandate_id.map(|_| ipc::chat_pair());
    if let Some((_, agent_end)) = chat {
        caps.push(agent_end);
        granted
            .push("canalul de conversație cu administratorul (doar primire: spune <PID> <mesaj>)");
    }
    let pid = match process::spawn(name, caps, mandate_id) {
        Ok(pid) => pid,
        Err(e) => {
            if let Some((console_end, agent_end)) = chat {
                ipc::release(&console_end);
                ipc::release(&agent_end);
            }
            return Err(format!("pornirea a eșuat: {}", e.description_ro()));
        }
    };
    if let Some((console_end, _)) = chat {
        CHATS.lock().insert(pid, console_end);
    }
    say!(console::GREEN, "  proces {pid} „{name}” pornit în inelul 3");
    match mandate_id {
        Some(m) => say!(console::CYAN, " sub mandatul {m}\n"),
        None => say!(console::GRAY, " fără mandat (nicio capabilitate)\n"),
    }
    for g in granted {
        say!(console::GRAY, "    capabilitate: {g}\n");
    }
    say!(
        console::GRAY,
        "  urmăriți-l cu: proces {pid}{}\n",
        mandate_id.map_or(String::new(), |m| format!(" · urmareste {m}"))
    );
    Ok(pid)
}

// ---------------------------------------------------------------------------
// procese

fn service_pids() -> Vec<TaskId> {
    services::list().iter().map(|s| s.1).collect()
}

/// `procese`: procesele care rulează.
pub fn processes() {
    let running = process::running();
    if running.is_empty() {
        say!(console::GRAY, "  niciun proces în spațiul utilizator\n");
    }
    let services = service_pids();
    for (id, name) in running {
        let paused = scheduler::is_paused(id);
        say!(console::YELLOW, "  {id:>3} ");
        say!(console::WHITE, "{name:<16}");
        if paused {
            say!(console::YELLOW, " suspendat ");
        } else {
            say!(console::GREEN, " rulează   ");
        }
        say!(console::GRAY, "{:>6} KiB  ", process::anon_pages(id) * 4);
        if services.contains(&id) {
            say!(console::GRAY, "serviciu de sistem\n");
        } else {
            match process::mandate_of(id) {
                Some(m) => say!(console::CYAN, "mandatul {m}\n"),
                None => say!(console::GRAY, "fără mandat\n"),
            }
        }
    }
}

/// `proces <PID>`: detaliile unui proces (și după terminare).
pub fn process_detail(arg: &str) -> Result<(), String> {
    let pid = parse_id(arg, "proces <PID>")?;
    let i = process::info(pid).ok_or_else(|| format!("nu există procesul {pid}"))?;
    say!(console::YELLOW, "  proces {pid} „{}”\n", i.name);
    let st = if i.status == Status::Running && scheduler::is_paused(pid) {
        "suspendat".to_string()
    } else {
        status_ro(&i.status)
    };
    say!(console::WHITE, "    stare:          {st}\n");
    say!(
        console::WHITE,
        "    inel:           {}\n",
        if i.saw_ring3 {
            "3 (confirmat prin syscall)"
        } else {
            "3"
        }
    );
    match i.mandate {
        Some(m) => say!(console::WHITE, "    mandat:         {m}\n"),
        None => say!(console::WHITE, "    mandat:         —\n"),
    }
    match i.parent {
        Some(p) => say!(console::WHITE, "    creat de:       procesul {p}\n"),
        None => say!(console::WHITE, "    creat de:       consolă / kernel\n"),
    }
    say!(
        console::WHITE,
        "    memorie:        {} KiB din {} KiB permiși\n",
        i.anon_pages * 4,
        i.quota_pages * 4
    );
    if i.status == Status::Running {
        say!(
            console::WHITE,
            "    capabilități:   {}\n",
            crate::cap::count_in(pid)
        );
        say!(
            console::WHITE,
            "    procesor:       {} tick-uri, planificat de {} ori\n",
            scheduler::ticks_of(pid).unwrap_or(0),
            scheduler::runs_of(pid).unwrap_or(0)
        );
    }
    say!(
        console::WHITE,
        "    pornit acum:    {} s\n",
        (time::uptime_ns() - i.started_ns) / 1_000_000_000
    );
    Ok(())
}

fn running_process(pid: TaskId) -> Result<(), String> {
    match process::status(pid) {
        None => Err(format!("nu există procesul {pid}")),
        Some(Status::Running) => Ok(()),
        Some(s) => Err(format!("procesul {pid} nu mai rulează ({})", status_ro(&s))),
    }
}

/// `opreste proces <PID>`.
pub fn kill_process(arg: &str) -> Result<(), String> {
    let pid = parse_id(arg, "opreste proces <PID>")?;
    running_process(pid)?;
    if service_pids().contains(&pid) {
        return Err(format!(
            "procesul {pid} este un serviciu de sistem; nu se oprește din consolă"
        ));
    }
    process::terminate(
        pid,
        Status::Killed("oprit de administrator din consolă".to_string()),
    );
    say!(console::YELLOW, "  procesul {pid} a fost oprit\n");
    Ok(())
}

/// `pauza proces <PID>` / `reia proces <PID>`.
pub fn pause_process(arg: &str, pause: bool) -> Result<(), String> {
    let pid = parse_id(arg, "pauza|reia proces <PID>")?;
    running_process(pid)?;
    if service_pids().contains(&pid) {
        return Err(format!("procesul {pid} este un serviciu de sistem"));
    }
    scheduler::set_paused(pid, pause);
    if pause {
        scheduler::request_resched();
        say!(console::YELLOW, "  procesul {pid} suspendat\n");
    } else {
        say!(console::GREEN, "  procesul {pid} reluat\n");
    }
    Ok(())
}

fn parse_id(arg: &str, usage: &str) -> Result<u64, String> {
    arg.trim()
        .parse::<u64>()
        .map_err(|_| format!("folosire: {usage}"))
}

// ---------------------------------------------------------------------------
// mandat nou

/// O întrebare a asistentului `mandat nou`.
pub struct Question {
    pub text: &'static str,
    pub default: String,
}

fn parse_domains(s: &str) -> Result<Scope, String> {
    let mut list = Vec::new();
    for w in s.split([',', ' ']).map(str::trim).filter(|w| !w.is_empty()) {
        let d = Domain::from_key(w).ok_or_else(|| {
            format!(
                "domeniu necunoscut „{w}”. Domenii: lucru, sistem, instalare, servicii, \
                 retea, internet, publicare, agenti, secrete"
            )
        })?;
        list.push(d);
    }
    Ok(Scope::of(&list))
}

fn parse_number<T: core::str::FromStr>(s: &str) -> Result<T, String> {
    s.trim()
        .parse::<T>()
        .map_err(|_| format!("„{}” nu este un număr", s.trim()))
}

fn parse_duration(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, mul) = match s.as_bytes().last() {
        Some(b's') => (&s[..s.len() - 1], 1),
        Some(b'm') => (&s[..s.len() - 1], 60),
        Some(b'h') => (&s[..s.len() - 1], 3600),
        _ => (s, 1),
    };
    parse_number::<u64>(num)?
        .checked_mul(mul)
        .ok_or_else(|| "durată prea mare".to_string())
}

/// Asistentul `mandat nou`. `ask` întoarce răspunsul (gol = valoarea implicită)
/// sau `None` dacă administratorul renunță. Cu `retry`, un răspuns greșit este
/// explicat și întrebarea se repetă; altfel asistentul se oprește cu eroarea.
pub fn new_mandate(
    ask: &mut dyn FnMut(&Question) -> Option<String>,
    retry: bool,
) -> Result<u64, String> {
    // Întreabă până primește un răspuns valid.
    fn field<T>(
        ask: &mut dyn FnMut(&Question) -> Option<String>,
        retry: bool,
        text: &'static str,
        default: &str,
        parse: &dyn Fn(&str) -> Result<T, String>,
    ) -> Result<T, String> {
        loop {
            let q = Question {
                text,
                default: default.to_string(),
            };
            let ans = ask(&q).ok_or_else(|| "mandatul nu a fost creat (anulat)".to_string())?;
            let ans = ans.trim();
            let ans = if ans.is_empty() { default } else { ans };
            match parse(ans) {
                Ok(v) => return Ok(v),
                Err(e) if retry => say!(console::RED, "    {e}\n"),
                Err(e) => return Err(e),
            }
        }
    }
    let d = mandate::DEFAULT_LIMITS;
    let name = field(ask, retry, "Numele mandatului", "agent", &|s| {
        if s.chars().count() > 32 {
            Err("numele are cel mult 32 de caractere".to_string())
        } else {
            Ok(s.to_string())
        }
    })?;
    let task = field(
        ask,
        retry,
        "Descrierea sarcinii",
        "sarcină fără descriere",
        &|s| Ok(s.chars().take(120).collect::<String>()),
    )?;
    let mode = field(
        ask,
        retry,
        "Regimul (standard / autonom)",
        "standard",
        &|s| match s {
            "standard" | "s" => Ok(Mode::Standard),
            "autonom" | "a" => Ok(Mode::Autonomous),
            _ => Err(format!(
                "regim necunoscut „{s}”: scrieți standard sau autonom"
            )),
        },
    )?;
    let scope = field(
        ask,
        retry,
        "Domeniul de acces (ex. lucru,agenti; vezi „domenii”)",
        "lucru",
        &parse_domains,
    )?;
    let irreversible = if mode == Mode::Autonomous {
        field(
            ask,
            retry,
            "Domenii unde acțiunile ireversibile sunt pre-autorizate (gol = niciunul)",
            "-",
            &|s| {
                if s == "-" {
                    Ok(Scope::EMPTY)
                } else {
                    parse_domains(s)
                }
            },
        )?
    } else {
        Scope::EMPTY
    };
    let max_actions = field(
        ask,
        retry,
        "Limita de acțiuni",
        &d.max_actions.to_string(),
        &parse_number::<u32>,
    )?;
    let max_duration_s = field(
        ask,
        retry,
        "Durata mandatului (ex. 600, 10m, 1h)",
        &format!("{}s", d.max_duration_s),
        &parse_duration,
    )?;
    let max_memory_mib = field(
        ask,
        retry,
        "Limita de memorie (MiB)",
        &d.max_memory_mib.to_string(),
        &parse_number::<u32>,
    )?;
    let max_processes = field(
        ask,
        retry,
        "Numărul maxim de procese",
        &d.max_processes.to_string(),
        &parse_number::<u32>,
    )?;
    let delegation = field(
        ask,
        retry,
        "Permiteți delegarea către sub-agenți? (da / nu)",
        "nu",
        &|s| match s {
            "da" | "d" => Ok(true),
            "nu" | "n" => Ok(false),
            _ => Err("răspundeți cu da sau nu".to_string()),
        },
    )?;
    let rules = Mandate {
        mode,
        scope,
        irreversible,
        limits: Limits {
            max_actions,
            max_duration_s,
            max_memory_mib,
            max_processes,
        },
    };
    let id = mandate::grant(&name, &task, rules, delegation)
        .map_err(|why| format!("kernelul a refuzat mandatul: {why}"))?;
    say!(
        console::GREEN,
        "  mandatul {id} a fost creat și validat de kernel\n"
    );
    if delegation && !scope.contains(Domain::Agents) {
        say!(
            console::GRAY,
            "    (domeniul „alți agenți” a fost adăugat: este necesar delegării)\n"
        );
    }
    mandate_detail(&id.to_string())?;
    say!(
        console::GRAY,
        "  Porniți un agent: porneste agent_demo --mandat {id}\n"
    );
    Ok(id)
}

// ---------------------------------------------------------------------------
// mandate / mandat <ID>

/// `mandate`: lista mandatelor.
pub fn mandates() {
    let ids = mandate::ids();
    if ids.is_empty() {
        say!(
            console::GRAY,
            "  niciun mandat acordat (creați unul cu „mandat nou”)\n"
        );
    }
    for id in ids {
        let Some(i) = mandate::info(id) else { continue };
        let l = i.rules.limits;
        say!(console::YELLOW, "  {id:>3} ");
        say!(console::WHITE, "{:<12} ", i.name);
        let c = match i.state {
            mandate::State::Active => console::GREEN,
            mandate::State::Paused => console::YELLOW,
            mandate::State::Stopped => console::RED,
        };
        say!(c, "{:<10}", i.state.label_ro());
        say!(
            console::WHITE,
            "{:<9} {} proc. · {}/{} acțiuni · {}/{} s\n",
            mandate::mode_ro(i.rules.mode),
            i.members.len(),
            i.usage.actions,
            l.max_actions,
            i.usage.elapsed_s.min(l.max_duration_s),
            l.max_duration_s
        );
    }
}

/// `mandat <ID>`: detaliile unui mandat și permisiunile acordate.
pub fn mandate_detail(arg: &str) -> Result<(), String> {
    let id = parse_id(arg, "mandat <ID> | mandat nou")?;
    let i = mandate::info(id).ok_or_else(|| format!("nu există mandatul {id}"))?;
    let l = i.rules.limits;
    say!(
        console::YELLOW,
        "  mandatul {id} „{}”: {}\n",
        i.name,
        i.task
    );
    say!(
        console::WHITE,
        "    stare:        {} · regim {}\n",
        i.state.label_ro(),
        mandate::mode_ro(i.rules.mode)
    );
    say!(
        console::WHITE,
        "    domenii:      {}\n",
        scope_ro(i.rules.scope)
    );
    let irr = match i.rules.mode {
        Mode::Standard => "cer aprobarea administratorului".to_string(),
        Mode::Autonomous => format!("pre-autorizate în: {}", scope_ro(i.rules.irreversible)),
    };
    say!(console::WHITE, "    ireversibil:  {irr}\n");
    say!(
        console::WHITE,
        "    limite:       {} acțiuni · {} s · {} MiB · {} procese\n",
        l.max_actions,
        l.max_duration_s,
        l.max_memory_mib,
        l.max_processes
    );
    say!(
        console::WHITE,
        "    folosit:      {} acțiuni · {} s · {} MiB · {} procese\n",
        i.usage.actions,
        i.usage.elapsed_s,
        i.usage.memory_mib,
        i.usage.processes
    );
    say!(
        console::WHITE,
        "    delegare:     {}\n",
        if i.delegation {
            "permisă (sub-agenți, doar cu drepturi mai mici)"
        } else {
            "interzisă"
        }
    );
    if let Some(p) = i.parent {
        say!(console::WHITE, "    delegat din:  mandatul {p}\n");
    }
    say!(
        console::WHITE,
        "    aprobări cerute: {}\n",
        i.approvals_asked
    );
    say!(
        console::WHITE,
        "    procese:      {}\n",
        if i.members.is_empty() {
            "niciunul".to_string()
        } else {
            i.members
                .iter()
                .map(|p| format!("{p} „{}”", process::name_of(*p).unwrap_or("?")))
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    say!(
        console::WHITE,
        "    capabilități generate de kernel pentru fiecare proces:\n"
    );
    for (_, d) in mandate::caps_for(id) {
        say!(console::GRAY, "      · {d}\n");
    }
    say!(
        console::GRAY,
        "    protejate mereu: kernel, discuri, politici și mandate, audit, oprire de urgență\n"
    );
    Ok(())
}

/// `pauza <ID>`, `reia <ID>`, `opreste <ID>`, `rollback <ID>` pentru un mandat.
pub fn emergency(cmd: &str, arg: &str) -> Result<(), String> {
    let id = parse_id(arg, &format!("{cmd} <ID mandat> | {cmd} proces <PID>"))?;
    if mandate::state(id).is_none() {
        return Err(format!("nu există mandatul {id} (vezi mandate)"));
    }
    match cmd {
        "pauza" => {
            let n = mandate::pause(id).map_err(|e| e.description_ro().to_string())?;
            say!(
                console::YELLOW,
                "  mandatul {id} suspendat: {n} procese înghețate (reluare: reia {id})\n"
            );
        }
        "reia" => {
            if mandate::state(id) != Some(mandate::State::Paused) {
                return Err(format!("mandatul {id} nu este suspendat"));
            }
            let n = mandate::resume(id).map_err(|e| e.description_ro().to_string())?;
            say!(console::GREEN, "  mandatul {id} reluat: {n} procese\n");
        }
        "opreste" => {
            let (p, c) = mandate::stop(id, "comanda administratorului");
            say!(
                console::YELLOW,
                "  mandatul {id} oprit: {p} procese terminate, {c} capabilități retrase\n"
            );
        }
        _ => {
            let _ = mandate::rollback(id);
            say!(
                console::RED,
                "  ROLLBACK indisponibil: nu există încă instantanee ale stării.\n  \
                 Nu s-a modificat nimic. Folosiți „opreste {id}” pentru a opri agentul.\n"
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// cereri de aprobare

/// `cereri`: acțiunile care așteaptă decizia administratorului.
pub fn requests() {
    let rs = mandate::requests();
    if rs.is_empty() {
        say!(console::GRAY, "  nicio cerere de aprobare în așteptare\n");
    }
    for r in rs {
        say!(console::YELLOW, "  #{:<3} ", r.id);
        say!(
            console::WHITE,
            "mandat {} · {}#{}: {} ({}, ireversibil) · de {} s\n",
            r.mandate,
            process::name_of(r.pid).unwrap_or("?"),
            r.pid,
            r.what,
            r.domain.name_ro(),
            (time::uptime_ns() - r.created_ns) / 1_000_000_000
        );
    }
}

/// `aproba <n>` / `respinge <n>`.
pub fn decide(arg: &str, approve: bool) -> Result<(), String> {
    let rid = parse_id(arg, "aproba|respinge <număr cerere> (vezi cereri)")?;
    if approve {
        mandate::approve(rid)?;
        say!(
            console::GREEN,
            "  cererea #{rid} aprobată: acțiunea se execută\n"
        );
    } else {
        mandate::reject(rid)?;
        say!(
            console::YELLOW,
            "  cererea #{rid} respinsă: acțiunea nu se execută\n"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// jurnal / urmareste

fn print_line(time_ns: u64, level: LogLevel, text: &str) {
    let c = match level {
        LogLevel::Error => console::RED,
        LogLevel::Warn => console::YELLOW,
        _ => console::WHITE,
    };
    say!(
        console::GRAY,
        "  [{:>5}.{:03}] ",
        time_ns / 1_000_000_000,
        time_ns / 1_000_000 % 1000
    );
    say!(c, "{text}\n");
}

/// `jurnal [n]`: ultimele `n` linii ale jurnalului (implicit 15).
pub fn journal(arg: &str) -> Result<usize, String> {
    let n = if arg.trim().is_empty() {
        15
    } else {
        parse_id(arg, "jurnal [număr de linii]")? as usize
    };
    let lines = log::since(0);
    let start = lines.len().saturating_sub(n);
    for (_, t, l, text) in &lines[start..] {
        print_line(*t, *l, text);
    }
    super::mark_journal_seen();
    Ok(lines.len() - start)
}

/// `true` dacă linia de jurnal privește mandatul `id` (sau unul dintre procesele lui).
pub fn concerns(id: u64, pids: &[TaskId], text: &str) -> bool {
    let m = [
        format!("mandat {id} "),
        format!("mandat {id}:"),
        format!("mandat {id})"),
        format!("mandatul {id}"),
    ];
    m.iter().any(|p| text.contains(p.as_str()))
        || pids.iter().any(|p| {
            text.contains(&format!("#{p}]"))
                || text.contains(&format!("[de la task {p}]"))
                || text.contains(&format!("proces {p} "))
        })
}

/// Un pas din `urmareste <ID>`: afișează liniile noi ale mandatului și starea lui.
/// Întoarce câte linii noi au fost afișate.
pub fn watch_step(id: u64, last: &mut u64) -> Result<usize, String> {
    let i = mandate::info(id).ok_or_else(|| format!("nu există mandatul {id}"))?;
    let mut n = 0;
    for (seq, t, l, text) in log::since(*last) {
        *last = seq;
        if concerns(id, &i.seen, &text) {
            print_line(t, l, &text);
            n += 1;
        }
    }
    let l = i.rules.limits;
    say!(
        console::CYAN,
        "  ── mandat {id}: {} · {} procese · {}/{} acțiuni · {}/{} s · {} MiB",
        i.state.label_ro(),
        i.members.len(),
        i.usage.actions,
        l.max_actions,
        i.usage.elapsed_s.min(l.max_duration_s),
        l.max_duration_s,
        i.usage.memory_mib
    );
    let waiting = mandate::requests()
        .iter()
        .filter(|r| r.mandate == id)
        .count();
    if waiting > 0 {
        say!(console::YELLOW, " · {waiting} cereri de aprobare (cereri)");
    }
    say!(console::CYAN, "\n");
    Ok(n)
}

// ---------------------------------------------------------------------------
// spune: conversația cu un agent

/// `spune <PID> <mesaj>`: trimite mesajul agentului pe canalul lui de conversație
/// și întoarce răspunsul (agenții actuali nu au model AI: răspund programat).
pub fn tell(arg: &str) -> Result<String, String> {
    let usage = "folosire: spune <PID> <mesaj>";
    let (pid_txt, text) = arg.trim().split_once(' ').ok_or(usage)?;
    let pid = parse_id(pid_txt, "spune <PID> <mesaj>")?;
    let text = text.trim();
    if text.is_empty() {
        return Err(usage.to_string());
    }
    let info = process::info(pid).ok_or_else(|| format!("nu există procesul {pid}"))?;
    let name = info.name;
    // Canalele agenților terminați se eliberează aici.
    let dead: Vec<TaskId> = CHATS
        .lock()
        .keys()
        .copied()
        .filter(|p| process::info(*p).is_none_or(|i| i.status != Status::Running))
        .collect();
    for p in dead {
        if let Some(c) = CHATS.lock().remove(&p) {
            ipc::release(&c);
        }
    }
    if info.status != Status::Running {
        return Err(format!("procesul {pid} „{name}” nu mai rulează"));
    }
    let Some(chat) = CHATS.lock().get(&pid).copied() else {
        return Err(format!(
            "procesul {pid} „{name}” nu are canal de conversație \
             (îl primesc doar agenții porniți din consolă cu --mandat)"
        ));
    };
    if scheduler::is_paused(pid) {
        return Err(format!(
            "procesul {pid} „{name}” este suspendat (reia-l întâi)"
        ));
    }
    crate::klog!(Info, Services, "consolă → {name}#{pid}: {text}");
    let mut reply = [0u8; djenner_abi::ipc::PAYLOAD_MAX];
    let r = ipc::call_timeout(
        chat,
        djenner_abi::ipc::label::CHAT,
        text.as_bytes(),
        &mut reply,
        CHAT_TIMEOUT_NS,
    );
    let h = match r {
        Ok(h) => h,
        Err(ErrorCode::Timeout) => {
            return Err(format!(
                "„{name}” nu a răspuns în 5 s (poate nu citește mesajele acum)"
            ));
        }
        Err(ErrorCode::WouldBlock) => {
            return Err(format!(
                "„{name}” are deja mesaje necitite; încercați mai târziu"
            ));
        }
        Err(ErrorCode::ChannelClosed) => {
            return Err(format!("„{name}” nu mai ascultă pe canalul de conversație"));
        }
        Err(e) => return Err(format!("trimiterea a eșuat: {}", e.description_ro())),
    };
    let n = (h.payload_len as usize).min(reply.len());
    let answer = String::from_utf8_lossy(&reply[..n]).into_owned();
    crate::klog!(Info, Services, "{name}#{pid} → consolă: {answer}");
    say!(console::CYAN, "  {name}#{pid}: ");
    say!(console::WHITE, "{answer}\n");
    Ok(answer)
}

// ---------------------------------------------------------------------------
// rețea (serviciul `retea`, ADR-0010)

fn net_status() -> Result<djenner_abi::net::NetStatus, String> {
    let b = services::call_bytes("retea", djenner_abi::net::STATUS, &[]).map_err(|e| {
        if e.contains("nu rulează") {
            "serviciul de rețea nu rulează (nicio placă virtio-net detectată)".to_string()
        } else {
            e
        }
    })?;
    djenner_abi::net::NetStatus::decode(&b).map_err(|_| "răspuns invalid de la retea".to_string())
}

fn ip_txt(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

/// Adresa IPv4 dată direct sau rezolvată prin DNS.
fn resolve(target: &str) -> Result<[u8; 4], String> {
    if let Some(ip) = djenner_abi::net::parse_ipv4(target) {
        return Ok(ip);
    }
    let b = services::call_bytes("retea", djenner_abi::net::DNS, target.as_bytes())?;
    b.get(..4)
        .and_then(|x| x.try_into().ok())
        .ok_or_else(|| "răspuns DNS invalid".to_string())
}

/// `retea`: starea generală a rețelei.
pub fn net_overview() -> Result<(), String> {
    let s = net_status()?;
    let pid = services::pid_of("retea").unwrap_or(0);
    say!(
        console::YELLOW,
        "  rețea: serviciul retea (proces {pid}, inelul 3) · driver virtio-net · stiva smoltcp\n"
    );
    say!(
        console::WHITE,
        "    stare:     {}\n",
        if s.dhcp == 1 {
            "configurată prin DHCP"
        } else {
            "fără adresă încă (DHCP în curs)"
        }
    );
    say!(
        console::WHITE,
        "    adresă:    {}/{}\n",
        ip_txt(s.ip),
        s.prefix
    );
    say!(console::WHITE, "    ruta:      {}\n", ip_txt(s.gateway));
    say!(console::WHITE, "    DNS:       {}\n", ip_txt(s.dns));
    say!(
        console::WHITE,
        "    trafic:    {} cadre primite · {} trimise · {} erori · {} întreruperi\n",
        s.rx_frames,
        s.tx_frames,
        s.errors,
        s.irqs
    );
    say!(
        console::GRAY,
        "    laborator izolat: fără internet; modelul local la llm:8080 (ADR-0010)\n"
    );
    Ok(())
}

/// `interfete`: interfețele de rețea.
pub fn net_interfaces() -> Result<(), String> {
    let s = net_status()?;
    let m = s.mac;
    let nic = crate::pci::virtio_net();
    say!(
        console::WHITE,
        "  eth0  virtio-net {}  MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}  {}  {}/{}\n",
        nic.map_or(String::new(), |n| format!(
            "{:04x}:{:04x}",
            n.vendor, n.device
        )),
        m[0],
        m[1],
        m[2],
        m[3],
        m[4],
        m[5],
        if s.link_up == 1 {
            "activă"
        } else {
            "inactivă"
        },
        ip_txt(s.ip),
        s.prefix
    );
    Ok(())
}

/// `ip`: configurația IP.
pub fn net_ip() -> Result<(), String> {
    let s = net_status()?;
    say!(console::WHITE, "  eth0: inet {}/{}", ip_txt(s.ip), s.prefix);
    say!(
        console::GRAY,
        " ({})\n",
        if s.dhcp == 1 {
            "DHCP"
        } else {
            "neconfigurată"
        }
    );
    say!(
        console::WHITE,
        "  ruta implicită: via {}\n",
        ip_txt(s.gateway)
    );
    say!(console::WHITE, "  server DNS: {}\n", ip_txt(s.dns));
    Ok(())
}

/// `ping <adresa|nume>`: 4 cereri ICMP echo.
pub fn net_ping(arg: &str) -> Result<(), String> {
    let target = arg.trim();
    if target.is_empty() {
        return Err("folosire: ping <adresa sau nume>".to_string());
    }
    let ip = resolve(target)?;
    say!(console::WHITE, "  ping {target} ({}):\n", ip_txt(ip));
    let mut ok = 0;
    for seq in 1..=4 {
        let mut p = Vec::from(ip);
        p.extend_from_slice(&1000u32.to_le_bytes());
        match services::call_bytes("retea", djenner_abi::net::PING, &p) {
            Ok(b) if b.len() >= 4 => {
                let us = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                say!(
                    console::GREEN,
                    "    răspuns de la {}: secvența {seq}, {}.{:03} ms\n",
                    ip_txt(ip),
                    us / 1000,
                    us % 1000
                );
                ok += 1;
            }
            Ok(_) => say!(console::RED, "    secvența {seq}: răspuns invalid\n"),
            Err(e) => say!(console::RED, "    secvența {seq}: {e}\n"),
        }
    }
    say!(console::GRAY, "  {ok} din 4 răspunsuri\n");
    Ok(())
}

/// `dns <domeniu>`.
pub fn net_dns(arg: &str) -> Result<(), String> {
    let name = arg.trim();
    if name.is_empty() {
        return Err("folosire: dns <domeniu>".to_string());
    }
    let ip = resolve(name)?;
    say!(console::GREEN, "  {name} → {}\n", ip_txt(ip));
    Ok(())
}

/// `conexiuni`: conexiunile deschise ale serviciului de rețea.
pub fn net_connections() -> Result<(), String> {
    let b = services::call_bytes("retea", djenner_abi::net::CONNECTIONS, &[])?;
    for line in String::from_utf8_lossy(&b).lines() {
        say!(console::WHITE, "  {line}\n");
    }
    Ok(())
}
