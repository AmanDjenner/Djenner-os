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
    // Identitatea de stocare (ADR-0013): spațiul agentului vine din numele mandatului.
    if let Some(m) = mandate_id
        && crate::storage::available()
    {
        crate::storage::bind(pid, m);
    }
    say!(console::GREEN, "  proces {pid} „{name}” pornit în inelul 3");
    match mandate_id {
        Some(m) => say!(console::CYAN, " sub mandatul {m}\n"),
        None => say!(console::GRAY, " fără mandat (nicio capabilitate)\n"),
    }
    for g in granted {
        say!(console::GRAY, "    capabilitate: {g}\n");
    }
    if let Some(m) = mandate_id
        && crate::storage::available()
    {
        say!(
            console::GRAY,
            "    stocare persistentă: spațiul {} (cu domeniul „spațiul de lucru” în mandat)\n",
            crate::storage::namespace_of(m)
        );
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
    new_mandate_with(ask, retry, &[])
}

/// Ca [`new_mandate`], cu alte valori implicite pentru unele întrebări: `(întrebare, valoare)`.
pub fn new_mandate_with(
    ask: &mut dyn FnMut(&Question) -> Option<String>,
    retry: bool,
    overrides: &[(&str, &str)],
) -> Result<u64, String> {
    // Întreabă până primește un răspuns valid.
    fn field<T>(
        ask: &mut dyn FnMut(&Question) -> Option<String>,
        retry: bool,
        overrides: &[(&str, &str)],
        text: &'static str,
        default: &str,
        parse: &dyn Fn(&str) -> Result<T, String>,
    ) -> Result<T, String> {
        let default = overrides
            .iter()
            .find(|(t, _)| *t == text)
            .map_or(default, |(_, d)| *d);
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
    let name = field(ask, retry, overrides, "Numele mandatului", "agent", &|s| {
        if s.chars().count() > 32 {
            Err("numele are cel mult 32 de caractere".to_string())
        } else {
            Ok(s.to_string())
        }
    })?;
    let task = field(
        ask,
        retry,
        overrides,
        "Descrierea sarcinii",
        "sarcină fără descriere",
        &|s| Ok(s.chars().take(120).collect::<String>()),
    )?;
    let mode = field(
        ask,
        retry,
        overrides,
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
        overrides,
        "Domeniul de acces (ex. lucru,agenti; vezi „domenii”)",
        "lucru",
        &parse_domains,
    )?;
    let irreversible = if mode == Mode::Autonomous {
        field(
            ask,
            retry,
            overrides,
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
        overrides,
        "Limita de acțiuni",
        &d.max_actions.to_string(),
        &parse_number::<u32>,
    )?;
    let max_duration_s = field(
        ask,
        retry,
        overrides,
        "Durata mandatului (ex. 600, 10m, 1h)",
        &format!("{}s", d.max_duration_s),
        &parse_duration,
    )?;
    let max_memory_mib = field(
        ask,
        retry,
        overrides,
        "Limita de memorie (MiB)",
        &d.max_memory_mib.to_string(),
        &parse_number::<u32>,
    )?;
    let max_processes = field(
        ask,
        retry,
        overrides,
        "Numărul maxim de procese",
        &d.max_processes.to_string(),
        &parse_number::<u32>,
    )?;
    let delegation = field(
        ask,
        retry,
        overrides,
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
        "  Porniți un agent: porneste agent_ai --mandat {id} (model AI) sau agent_demo (programat)\n"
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
/// și întoarce răspunsul (așteaptă cel mult 5 s).
pub fn tell(arg: &str) -> Result<String, String> {
    let usage = "folosire: spune <PID> <mesaj>";
    let (pid_txt, text) = arg.trim().split_once(' ').ok_or(usage)?;
    let pid = parse_id(pid_txt, "spune <PID> <mesaj>")?;
    let text = text.trim();
    if text.is_empty() {
        return Err(usage.to_string());
    }
    tell_pid(pid, text, CHAT_TIMEOUT_NS, &mut || false)
}

/// `vorbeste <PID> <mesaj>`: ca `spune`, dar așteaptă răspunsul modelului (cel mult
/// 180 s). Orice tastă anulează așteptarea: consola și oprirea de urgență rămân
/// disponibile oricât ar dura modelul.
pub fn talk(arg: &str) -> Result<String, String> {
    let usage = "folosire: vorbeste <PID> <mesaj>";
    let (pid_txt, text) = arg.trim().split_once(' ').ok_or(usage)?;
    let pid = parse_id(pid_txt, "vorbeste <PID> <mesaj>")?;
    let text = text.trim();
    if text.is_empty() {
        return Err(usage.to_string());
    }
    say!(
        console::GRAY,
        "  (aștept răspunsul agentului; orice tastă anulează așteptarea)\n"
    );
    tell_pid(pid, text, 180_000_000_000, &mut || key_pressed())
}

/// O comandă de administrare trimisă agentului (`/istoric`, `/conversatie`, `/inchide`).
pub fn agent_command(arg: &str, command: &str, usage: &str) -> Result<String, String> {
    let pid = parse_id(arg, usage)?;
    tell_pid(pid, command, 30_000_000_000, &mut || key_pressed())
}

/// O tastă apăsată anulează așteptarea (în imaginea de test nu există tastatură).
fn key_pressed() -> bool {
    #[cfg(not(feature = "qemu-exit"))]
    {
        crate::keyboard::poll().is_some()
    }
    #[cfg(feature = "qemu-exit")]
    {
        false
    }
}

fn tell_pid(
    pid: TaskId,
    text: &str,
    timeout_ns: u64,
    abort: &mut dyn FnMut() -> bool,
) -> Result<String, String> {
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
    let mut aborted = false;
    let r = ipc::call_timeout(
        chat,
        djenner_abi::ipc::label::CHAT,
        text.as_bytes(),
        &mut reply,
        timeout_ns,
        &mut || {
            let a = abort();
            aborted |= a;
            a
        },
    );
    let h = match r {
        Ok(h) => h,
        Err(ErrorCode::Timeout) if aborted => {
            return Err(format!(
                "așteptarea a fost anulată; „{name}” își continuă lucrul"
            ));
        }
        Err(ErrorCode::Timeout) => {
            return Err(format!(
                "„{name}” nu a răspuns în {} s (poate e ocupat sau nu citește mesajele)",
                timeout_ns / 1_000_000_000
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
// agenți AI (ADR-0011)

/// `agenti`: agenții care rulează (programele care pornesc doar sub mandat).
pub fn agents() {
    let mut any = false;
    for (pid, name, ..) in scheduler::list() {
        let Some(i) = process::info(pid) else {
            continue;
        };
        if i.status != Status::Running || process::launch_policy(name) != Some(Launch::NeedsMandate)
        {
            continue;
        }
        any = true;
        let m = i.mandate.and_then(mandate::info);
        let chat = CHATS.lock().contains_key(&pid);
        say!(console::YELLOW, "  {pid:>4} ");
        say!(console::WHITE, "{name:<16}");
        match (i.mandate, m) {
            (Some(id), Some(mi)) => say!(
                console::CYAN,
                " mandatul {id} „{}” · {}",
                mi.name,
                mandate::mode_ro(mi.rules.mode)
            ),
            _ => say!(console::GRAY, " fără mandat"),
        }
        if scheduler::is_paused(pid) {
            say!(console::YELLOW, " · suspendat");
        }
        say!(
            console::GRAY,
            "{}\n",
            if chat {
                " · conversație: vorbeste/istoric"
            } else {
                ""
            }
        );
    }
    if !any {
        say!(
            console::GRAY,
            "  niciun agent nu rulează (creați unul cu „agent nou”)\n"
        );
    }
}

/// Modelul servit de `llm`, din starea serviciului `ai`.
fn served_model() -> Result<String, String> {
    let (_, text) = services::call("ai", djenner_abi::ai::STATUS, &[])
        .map_err(|_| "serviciul ai nu rulează".to_string())?;
    text.split("model disponibil: ")
        .nth(1)
        .and_then(|r| r.split(" · ").next())
        .map(ToString::to_string)
        .ok_or_else(|| format!("modelul local nu este disponibil ({text})"))
}

/// `agent nou`: alege modelul, creează mandatul, pornește `agent_ai` și îi dă sarcina.
pub fn agent_new(
    ask: &mut dyn FnMut(&Question) -> Option<String>,
    retry: bool,
) -> Result<TaskId, String> {
    let model = served_model()?;
    say!(
        console::CYAN,
        "  Modelul AI disponibil în laborator: {model}\n"
    );
    loop {
        let q = Question {
            text: "Modelul AI",
            default: model.clone(),
        };
        let ans = ask(&q).ok_or_else(|| "agentul nu a fost creat (anulat)".to_string())?;
        let ans = ans.trim();
        if ans.is_empty() || ans == model {
            break;
        }
        let e = format!(
            "doar „{model}” este servit acum; alt model se alege din DJENNER_MODEL al serviciului llm"
        );
        if !retry {
            return Err(e);
        }
        say!(console::RED, "    {e}\n");
    }
    let id = new_mandate_with(
        ask,
        retry,
        &[
            ("Regimul (standard / autonom)", "autonom"),
            (
                "Domeniul de acces (ex. lucru,agenti; vezi „domenii”)",
                "lucru,retea",
            ),
        ],
    )?;
    let has_net = mandate::info(id).is_some_and(|i| i.rules.scope.contains(Domain::LocalNetwork));
    if !has_net {
        say!(
            console::YELLOW,
            "  atenție: fără domeniul „retea”, agentul nu poate vorbi cu modelul (va raporta blocajul)\n"
        );
    }
    let task = loop {
        let q = Question {
            text: "Sarcina agentului (în română)",
            default: String::from("verifică dacă serverul llm răspunde și raportează"),
        };
        let ans = ask(&q).ok_or_else(|| "agentul nu a fost pornit (anulat)".to_string())?;
        let t = if ans.trim().is_empty() {
            q.default
        } else {
            ans.trim().to_string()
        };
        if t.chars().count() <= 500 {
            break t;
        }
        if !retry {
            return Err("sarcina are cel mult 500 de caractere".to_string());
        }
        say!(console::RED, "    sarcina are cel mult 500 de caractere\n");
    };
    let pid = start(&format!("agent_ai --mandat {id}"))?;
    // Agentul confirmă imediat sarcina, apoi lucrează singur.
    let end = time::uptime_ns() + 3_000_000_000;
    let r = loop {
        match tell_pid(
            pid,
            &format!("/sarcina {task}"),
            CHAT_TIMEOUT_NS,
            &mut || false,
        ) {
            Err(e) if e.contains("nu a răspuns") && time::uptime_ns() < end => {}
            other => break other,
        }
    };
    r?;
    say!(
        console::GRAY,
        "  urmăriți: urmareste {id} · vorbeste {pid} <mesaj> · istoric {pid} · opreste {id}\n"
    );
    Ok(pid)
}

/// `ai`: starea serviciului AI și a modelului.
/// Trimite gateway-ului AI starea (doar kernelul poate s-o schimbe).
pub fn set_ai_enabled(on: bool) -> Result<(), String> {
    services::post("ai", djenner_abi::compute::DISABLE, &[u8::from(!on)])
        .map_err(|_| String::from("serviciul ai nu rulează (nicio placă de rețea)"))
}

/// `ai dezactiveaza | activeaza` (modul fără model): gateway-ul refuză explicit cererile AI.
pub fn ai_enable(on: bool) -> Result<(), String> {
    set_ai_enabled(on)?;
    say!(
        console::YELLOW,
        "  {}\n",
        if on {
            "AI reactivat: cererile ajung din nou la model"
        } else {
            "AI dezactivat: cererile de inferență sunt refuzate explicit, modelul nu e contactat; detecția și răspunsul deterministe funcționează în continuare"
        }
    );
    Ok(())
}

pub fn ai_status() -> Result<(), String> {
    let (_, text) = services::call("ai", djenner_abi::ai::STATUS, &[])
        .map_err(|_| "serviciul ai nu rulează (nicio placă de rețea)".to_string())?;
    say!(console::WHITE, "  {text}\n");
    let list = crate::cluster::backends()?;
    say!(
        console::CYAN,
        "  backend-uri de calcul AI (ADR-0015):\n  {:<4} {:<14} {:<10} {:<20} {:<9} {}\n",
        "TIP",
        "STARE",
        "VERIFICAT",
        "FURNIZOR",
        "NOD",
        "DETALII"
    );
    for b in &list {
        let color = match b.status {
            djenner_abi::compute::BackendStatus::Available => console::GREEN,
            djenner_abi::compute::BackendStatus::Unavailable => console::YELLOW,
            djenner_abi::compute::BackendStatus::NotImplemented => console::GRAY,
        };
        say!(
            color,
            "  {:<4} {:<14} {:<10} {:<20} {:<9} {}\n",
            b.kind.name(),
            b.status.ro(),
            if b.verified { "da" } else { "nu" },
            b.provider,
            b.node,
            b.detail
        );
    }
    Ok(())
}

/// `noduri`: registrul nodurilor (cloud hibrid, ADR-0015) și deciziile de plasare.
pub fn nodes() -> Result<(), String> {
    use djenner_abi::compute::Location;
    let list = crate::cluster::backends().unwrap_or_default();
    let mut rm = crate::cluster::registry(&list);
    say!(
        console::CYAN,
        "  {:<3} {:<10} {:<10} {:<10} {:<8} {:<6} {:<6} {}\n",
        "ID",
        "NOD",
        "LOC",
        "ÎNCREDERE",
        "ONLINE",
        "CPU",
        "GPU",
        "NPU"
    );
    let mark = |(s, v): (djenner_abi::compute::BackendStatus, bool)| match (s, v) {
        (djenner_abi::compute::BackendStatus::Available, true) => "da",
        (djenner_abi::compute::BackendStatus::NotImplemented, _) => "—",
        _ => "nu",
    };
    for n in rm.nodes() {
        say!(
            console::WHITE,
            "  {:<3} {:<10} {:<10} {:<10} {:<8} {:<6} {:<6} {}\n",
            n.id,
            n.name,
            if n.location == Location::Local {
                "local"
            } else {
                "distanță"
            },
            if n.trusted { "da" } else { "nu" },
            if n.online { "da" } else { "nu" },
            mark(n.backends[0]),
            mark(n.backends[1]),
            mark(n.backends[2])
        );
    }
    say!(
        console::GRAY,
        "  (CPU/GPU/NPU = inferență disponibilă și verificată; „—” = neimplementat)\n"
    );
    say!(
        console::CYAN,
        "  plasare (reguli: docs/architecture/HYBRID_AI_CLOUD.md):\n"
    );
    for (i, (what, d)) in crate::cluster::demo_demands().into_iter().enumerate() {
        match rm.place(i as u64, d) {
            Ok(p) => {
                let name = rm
                    .nodes()
                    .iter()
                    .find(|n| n.id == p.node)
                    .map_or("?", |n| n.name.as_str());
                say!(
                    console::GREEN,
                    "  {what:<36} → nodul {} „{name}”, {}{}\n",
                    p.node,
                    p.backend.name(),
                    if p.fallback {
                        " (cădere pe CPU: backend-ul preferat lipsește)"
                    } else {
                        ""
                    }
                );
            }
            Err(e) => say!(console::YELLOW, "  {what:<36} → refuz: {}\n", e.ro()),
        }
    }
    match crate::resources::nodes() {
        Ok(t) => {
            say!(
                console::CYAN,
                "  managerul de resurse (rezervări și încărcare reale, ADR-0016):\n"
            );
            for l in t.lines() {
                let c = if l.contains("CĂZUT") || l.contains("NEVERIFICAT") {
                    console::YELLOW
                } else {
                    console::WHITE
                };
                say!(c, "  {l}\n");
            }
        }
        Err(e) => say!(console::YELLOW, "  managerul de resurse: {e}\n"),
    }
    Ok(())
}

/// `noduri adauga <nume> <gazdă> <port> <cpu|gpu|npu> <sloturi>`: un nod de inferență nou
/// (neverificat), fără nicio schimbare în kernel.
pub fn node_add(arg: &str) -> Result<(), String> {
    let usage = "folosire: noduri adauga <nume> <gazdă> <port> <cpu|gpu|npu> <sloturi>";
    let w: Vec<&str> = arg.split_whitespace().collect();
    let [name, host, port, kind, slots] = w[..] else {
        return Err(usage.to_string());
    };
    let port: u16 = port.parse().map_err(|_| usage.to_string())?;
    let slots: u16 = slots.parse().map_err(|_| usage.to_string())?;
    let backend = match kind {
        "cpu" => 1,
        "gpu" => 2,
        "npu" => 3,
        _ => return Err(usage.to_string()),
    };
    let id = crate::resources::add_node(
        djenner_abi::resource::role::INFERENCE,
        backend,
        slots,
        port,
        host,
        name,
    )?;
    say!(
        console::GREEN,
        "  nodul {id} „{name}” adăugat ({host}:{port}, {kind}, {slots} sloturi)\n"
    );
    say!(
        console::YELLOW,
        "  identitatea nodului NU este verificată (v0.6): comunicarea cu el nu e considerată securizată\n"
    );
    Ok(())
}

/// `noduri elimina <id>`.
pub fn node_remove(arg: &str) -> Result<(), String> {
    let id = parse_id(arg, "noduri elimina <id>")?;
    let id = u16::try_from(id).map_err(|_| "id invalid".to_string())?;
    crate::resources::remove_node(id)?;
    say!(console::GREEN, "  nodul {id} eliminat\n");
    Ok(())
}

/// `gateway`: cererile în curs și consumul pe proces (ADR-0016 §2).
pub fn gateway_usage() -> Result<(), String> {
    let (_, text) = services::call("ai", djenner_abi::compute::USAGE, &[])
        .map_err(|_| "serviciul ai nu rulează (nicio placă de rețea)".to_string())?;
    for l in text.lines() {
        say!(
            console::WHITE,
            "  {l}
"
        );
    }
    Ok(())
}

/// `gateway termen <secunde>`: termenul implicit al cererilor AI (0 = implicit, 120 s).
pub fn gateway_timeout(arg: &str) -> Result<(), String> {
    let usage = "folosire: gateway termen <secunde> (1–600; 0 = implicit, 120 s)";
    let s: u32 = arg.trim().parse().map_err(|_| usage.to_string())?;
    if s > 600 {
        return Err(usage.to_string());
    }
    let ms = if s == 0 { 0 } else { s * 1000 };
    services::post("ai", djenner_abi::compute::SET_TIMEOUT, &ms.to_le_bytes())
        .map_err(|e| format!("configurarea a eșuat: {}", e.description_ro()))?;
    say!(
        console::GREEN,
        "  termenul cererilor AI: {} s
",
        if s == 0 { 120 } else { s }
    );
    Ok(())
}

/// `ai model <gazdă> <port>`: adresa serverului de model (doar din consolă).
pub fn ai_model(arg: &str) -> Result<(), String> {
    let usage = "folosire: ai model <gazdă> <port> (ex. ai model llm 8080)";
    let mut w = arg.split_whitespace();
    let (Some(host), Some(port), None) = (w.next(), w.next(), w.next()) else {
        return Err(usage.to_string());
    };
    let port: u16 = port.parse().map_err(|_| usage.to_string())?;
    if port == 0 || host.len() > 64 {
        return Err(usage.to_string());
    }
    crate::resources::set_ai_endpoint(host, port)
        .map_err(|e| format!("configurarea a eșuat: {}", e.description_ro()))?;
    say!(
        console::GREEN,
        "  serviciul ai folosește acum {host}:{port}\n"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// stocare (serviciul `stocare`, ADR-0013)

fn storage_call(lbl: u32, payload: &[u8]) -> Result<String, String> {
    if !crate::storage::available() {
        return Err("serviciul stocare nu rulează (niciun disc virtio atașat)".to_string());
    }
    crate::storage::call(lbl, payload).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// `stocare`: starea discului, a DJFS și a jurnalului persistent.
pub fn storage_status() -> Result<(), String> {
    let text = storage_call(djenner_abi::store::STATUS, &[])?;
    say!(console::WHITE, "  {text}\n");
    let lost = crate::storage::lost();
    if lost > 0 {
        say!(
            console::YELLOW,
            "  {lost} linii de jurnal s-au pierdut înainte de predarea către disc (marcate „GOL”)\n"
        );
    }
    Ok(())
}

/// `fisiere [agent]`: spațiile de stocare sau fișierele unui agent.
pub fn storage_files(arg: &str) -> Result<(), String> {
    let arg = arg.trim();
    let ns = if arg.is_empty() {
        String::new()
    } else if arg == "sistem" || arg.starts_with("agent/") {
        arg.to_string()
    } else {
        format!("agent/{arg}")
    };
    let text = storage_call(djenner_abi::store::LIST_NS, ns.as_bytes())?;
    if ns.is_empty() {
        say!(
            console::CYAN,
            "  {:<32} {:>7} {:>10}\n",
            "SPAȚIU",
            "FIȘIERE",
            "OCTEȚI"
        );
        for l in text.lines() {
            let mut f = l.split('\t');
            let (a, b, c) = (
                f.next().unwrap_or(""),
                f.next().unwrap_or(""),
                f.next().unwrap_or(""),
            );
            say!(console::WHITE, "  {a:<32} {b:>7} {c:>10}\n");
        }
        say!(
            console::GRAY,
            "  detalii: fisiere <agent> (numele mandatului)\n"
        );
        return Ok(());
    }
    if text.trim().is_empty() {
        say!(console::GRAY, "  {ns}: niciun fișier\n");
        return Ok(());
    }
    say!(console::CYAN, "  {ns}\n");
    for l in text.lines() {
        let mut f = l.split('\t');
        let name = f.next().unwrap_or("");
        let size = f.next().unwrap_or("");
        let shares = f.next().unwrap_or("");
        let flag = f.next().unwrap_or("");
        let shared = if shares.is_empty() {
            String::new()
        } else {
            format!("  partajat cu: {shares}")
        };
        say!(console::WHITE, "  {name:<40} {size:>8} o  {flag}{shared}\n");
    }
    Ok(())
}

/// `jurnal disc [n]`: ultimele înregistrări din jurnalul persistent.
pub fn disk_journal(arg: &str) -> Result<(), String> {
    let arg = arg.trim();
    let n: u16 = if arg.is_empty() {
        20
    } else {
        parse_id(arg, "jurnal disc [număr]")?.min(200) as u16
    };
    crate::storage::flush();
    let text = storage_call(djenner_abi::store::JOURNAL_TAIL, &n.to_le_bytes())?;
    for l in text.lines() {
        say!(console::WHITE, "  {l}\n");
    }
    Ok(())
}

/// `verifica stocare`: sumele de control ale tuturor fișierelor și lanțul jurnalului.
pub fn storage_verify() -> Result<(), String> {
    crate::storage::flush();
    let text = storage_call(djenner_abi::store::VERIFY, &[])?;
    for l in text.lines() {
        let c = if l.contains("COMPROMIS") || l.contains("CORUPȚIE") {
            console::RED
        } else {
            console::GREEN
        };
        say!(c, "  {l}\n");
    }
    Ok(())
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

// ---------------------------------------------------------------------------
// securitate (ADR-0012): jurnalul structurat, sigilii, carantina

/// `jurnal securitate [n]`: ultimele evenimente de securitate din memorie.
pub fn sec_journal(arg: &str) -> Result<(), String> {
    use djenner_abi::secev::{SecRecord, Severity};
    let arg = arg.trim();
    let n = if arg.is_empty() {
        20
    } else {
        parse_id(arg, "jurnal securitate [număr]")?.min(200) as usize
    };
    let (_, seq, _) = crate::secjournal::checkpoint();
    let recs = crate::secjournal::read(seq.saturating_sub(n as u64), n);
    say!(
        console::CYAN,
        "  {:>6} {:>10} {:<8} {:<22} {:>5} {:>5}  TEXT\n",
        "SEQ",
        "TIMP (s)",
        "RISC",
        "TIP",
        "PID",
        "MAND."
    );
    for b in &recs {
        let Ok(r) = SecRecord::decode(b) else {
            say!(console::RED, "  înregistrare invalidă\n");
            continue;
        };
        let color = match r.severity {
            Severity::High | Severity::Critical => console::RED,
            Severity::Medium => console::YELLOW,
            _ => console::WHITE,
        };
        say!(
            color,
            "  {:>6} {:>10} {:<8} {:<22} {:>5} {:>5}  {}{}\n",
            r.seq,
            r.time_ns / 1_000_000_000,
            r.severity.name_ro(),
            r.kind.name_ro(),
            r.pid,
            r.mandate,
            if r.source == djenner_abi::secev::Source::Service {
                alloc::format!("[serviciul #{}] ", r.args[3])
            } else {
                String::new()
            },
            r.text()
        );
    }
    let (emitted, suppressed, mem, disk) = crate::secjournal::stats();
    say!(
        console::GRAY,
        "  emise {emitted}, limitate {suppressed}, în memorie {mem}, pe disc până la seq {disk}\n"
    );
    Ok(())
}

/// `verifica jurnal`: lanțul din memorie, copia de pe disc și sigiliul curent.
pub fn sec_verify() -> Result<(), String> {
    match crate::secjournal::verify_memory() {
        Ok((n, seq)) => say!(
            console::GREEN,
            "  memorie: lanț valid ({n} înregistrări păstrate, ultimul seq {seq})\n"
        ),
        Err(e) => say!(console::RED, "  memorie: INTEGRITATE COMPROMISĂ: {e}\n"),
    }
    if crate::storage::available() {
        crate::storage::flush_security();
        let text = storage_call(djenner_abi::store::VERIFY, &[])?;
        for l in text
            .lines()
            .filter(|l| l.starts_with("jurnal de securitate"))
        {
            let c = if l.contains("COMPROMIS") || l.contains("ruptură") {
                console::RED
            } else {
                console::GREEN
            };
            say!(c, "  disc: {l}\n");
        }
    } else {
        say!(
            console::YELLOW,
            "  disc: niciun disc — jurnalul trăiește doar în memorie\n"
        );
    }
    let (boot, seq, head) = crate::secjournal::checkpoint();
    say!(
        console::WHITE,
        "  sigiliu: pornire={boot} seq={seq} hash={}\n  (comparați cu ultima linie SIGILIU de pe serial: martorul extern)\n",
        crate::secjournal::full(&head)
    );
    Ok(())
}

/// `sigiliu`: sigiliu nou, scris pe serial.
pub fn sec_seal() -> Result<(), String> {
    let (boot, seq, head) = crate::secjournal::seal("cerut din consolă");
    say!(
        console::GREEN,
        "  SIGILIU pornire={boot} seq={seq} hash={}\n",
        crate::secjournal::full(&head)
    );
    Ok(())
}

/// `carantina <PID>`: suspendare reversibilă, direct din kernel (fără aparare).
pub fn quarantine(arg: &str) -> Result<(), String> {
    if arg.trim().is_empty() {
        let l = crate::contain::list();
        if l.is_empty() {
            say!(console::WHITE, "  niciun proces în carantină\n");
        }
        let now = time::uptime_ns();
        for q in l {
            say!(
                console::YELLOW,
                "  {} „{}” — {}{}; expiră în {} s\n",
                q.pid,
                crate::process::name_of(q.pid).unwrap_or("?"),
                if q.by == 0 {
                    "din consolă"
                } else {
                    "de aparare"
                },
                if q.incident == 0 {
                    String::new()
                } else {
                    alloc::format!(", incidentul {}", q.incident)
                },
                q.expires_ns.saturating_sub(now) / 1_000_000_000
            );
        }
        return Ok(());
    }
    let usage = "carantina <PID> [minute] (implicit 10, cel mult 1440)";
    let mut words = arg.split_whitespace();
    let pid = parse_id(words.next().unwrap_or(""), usage)?;
    let minutes: u64 = match words.next() {
        None => 10,
        Some(w) => w
            .parse()
            .ok()
            .filter(|m| (1..=1440).contains(m))
            .ok_or_else(|| format!("folosire: {usage}"))?,
    };
    crate::contain::quarantine_for(0, pid, 0, minutes * 60_000_000_000).map_err(|e| match e {
        djenner_abi::error::ErrorCode::PermissionDenied => {
            "ținta e protejată (serviciu de sistem sau fir al kernelului); doar agenții pot fi puși în carantină".to_string()
        }
        djenner_abi::error::ErrorCode::NotFound => "procesul nu rulează".to_string(),
        e => e.description_ro().to_string(),
    })
}

/// `elibereaza <PID>`.
pub fn release(arg: &str) -> Result<(), String> {
    let pid = parse_id(arg, "elibereaza <PID>")?;
    crate::contain::release(0, pid).map_err(|_| "procesul nu este în carantină".to_string())
}

fn guard_error(e: djenner_abi::error::ErrorCode) -> String {
    match e {
        djenner_abi::error::ErrorCode::PermissionDenied => {
            "ținta e protejată (serviciu de sistem, fir al kernelului sau consola); doar agenții pot fi restricționați".to_string()
        }
        djenner_abi::error::ErrorCode::NotFound => "procesul nu rulează".to_string(),
        e => e.description_ro().to_string(),
    }
}

/// `izoleaza <PID> [minute]` (v0.5, P3): izolarea de rețea, aplicată de kernel.
pub fn isolate(arg: &str) -> Result<(), String> {
    let usage = "izoleaza <PID> [minute] (implicit 10, cel mult 1440)";
    let mut words = arg.split_whitespace();
    let pid = parse_id(words.next().unwrap_or(""), usage)?;
    let minutes: u64 = match words.next() {
        None => 10,
        Some(w) => w
            .parse()
            .ok()
            .filter(|m| (1..=1440).contains(m))
            .ok_or_else(|| format!("folosire: {usage}"))?,
    };
    crate::guard::isolate(0, pid, 0, minutes * 60_000_000_000).map_err(guard_error)
}

/// `elibereaza retea <PID>`.
pub fn release_net(arg: &str) -> Result<(), String> {
    let pid = parse_id(arg.trim(), "elibereaza retea <PID>")?;
    crate::guard::release_network(0, pid)
        .map_err(|_| "procesul nu este izolat de rețea".to_string())
}

/// `limiteaza <PID> cpu <1-99> memorie <MiB> procese <n> conexiuni <n/min> ai <n/min>` sau
/// `limiteaza <PID> sterge`.
pub fn limit(arg: &str) -> Result<(), String> {
    let usage = "limiteaza <PID> [cpu <1-99>] [memorie <MiB>] [procese <n>] [conexiuni <n/min>] [ai <n/min>] | limiteaza <PID> sterge";
    let mut words = arg.split_whitespace();
    let pid = parse_id(words.next().unwrap_or(""), usage)?;
    let rest: Vec<&str> = words.collect();
    let mut l = crate::guard::Limits::default();
    if rest.as_slice() != ["sterge"] {
        if rest.is_empty() || !rest.len().is_multiple_of(2) {
            return Err(format!("folosire: {usage}"));
        }
        for kv in rest.chunks(2) {
            let n: u32 = kv[1].parse().map_err(|_| format!("folosire: {usage}"))?;
            match kv[0] {
                "cpu" if (1..=99).contains(&n) => l.cpu_pct = Some(n as u8),
                "memorie" if n >= 1 => l.memory_mib = Some(n),
                "procese" => l.processes = Some(n),
                "conexiuni" => l.conn_per_min = Some(n),
                "ai" => l.ai_per_min = Some(n),
                _ => return Err(format!("folosire: {usage}")),
            }
        }
    }
    crate::guard::set_limits(pid, l).map_err(guard_error)
}

/// `restrictii`: izolările de rețea și limitele active.
pub fn restrictions() -> Result<(), String> {
    let l = crate::guard::list();
    if l.is_empty() {
        say!(console::WHITE, "  nicio restricție activă\n");
    }
    let now = time::uptime_ns();
    for r in l {
        let net = match r.net {
            Some((by, inc, exp)) => alloc::format!(
                "izolat de rețea ({}{}; expiră în {} s, {} cereri blocate)",
                if by == 0 {
                    "din consolă"
                } else {
                    "de aparare"
                },
                if inc == 0 {
                    String::new()
                } else {
                    alloc::format!(", incidentul {inc}")
                },
                exp.saturating_sub(now) / 1_000_000_000,
                r.blocked
            ),
            None => String::from("rețea permisă"),
        };
        say!(
            console::YELLOW,
            "  {} „{}” — {net}; {}\n",
            r.pid,
            r.name,
            r.limits.describe()
        );
    }
    Ok(())
}

/// `registru`: registrul agenților (serviciul `registru`).
pub fn registry() -> Result<(), String> {
    let b = services::call_bytes("registru", djenner_abi::registry::LIST, &[])?;
    for l in String::from_utf8_lossy(&b).lines() {
        say!(console::WHITE, "  {l}\n");
    }
    Ok(())
}

fn print_lines(text: &str) {
    for l in text.lines() {
        say!(console::WHITE, "  {l}\n");
    }
}

/// `aparare [auto da|nu | opreste | porneste]` (ADR-0012 §8).
pub fn defense(arg: &str) -> Result<(), String> {
    let usage = "folosire: aparare [auto da|nu | opreste | porneste | prag implicit | prag <fereastra|factor|operatii|conexiuni|ai|destinatii|ferestre|invatare> <valoare>]";
    let words: Vec<&str> = arg.split_whitespace().collect();
    let text = match words.as_slice() {
        [] => {
            print_lines(&crate::aparare::supervision());
            crate::aparare::call(djenner_abi::secev::aparare::STATUS, &[])?
        }
        ["auto", "da"] => crate::aparare::set_auto(true)?,
        ["auto", "nu"] => crate::aparare::set_auto(false)?,
        ["opreste"] => crate::aparare::stop_service()?,
        ["prag", "implicit"] => crate::aparare::set_thresholds(None)?,
        ["prag", name, value] => {
            let v: u32 = value.parse().map_err(|_| usage.to_string())?;
            let mut t = crate::aparare::thresholds();
            match *name {
                "fereastra" => t.window_ms = v,
                "factor" => t.factor_pct = v,
                "operatii" => t.min_ops = v,
                "conexiuni" => t.min_conn = v,
                "ai" => t.min_ai = v,
                "destinatii" => t.min_dest = v,
                "ferestre" => t.sustain = v,
                "invatare" => t.learn = v,
                _ => return Err(usage.to_string()),
            }
            if djenner_sec::profile::Thresholds::decode(&t.encode()).is_none() {
                return Err(String::from(
                    "valoare respinsă: fereastra 100–600000 ms, factor ≥ 110%, ferestre 1–100, învățare ≤ 1000",
                ));
            }
            crate::aparare::set_thresholds(Some(t))?
        }
        ["porneste"] => crate::aparare::start_service()?,
        _ => return Err(usage.to_string()),
    };
    print_lines(&text);
    Ok(())
}

/// `incidente`.
pub fn incidents() -> Result<(), String> {
    print_lines(&crate::aparare::call(
        djenner_abi::secev::aparare::INCIDENTS,
        &[],
    )?);
    Ok(())
}

/// `incident <ID> [inchide|fals]`.
pub fn incident(arg: &str) -> Result<(), String> {
    let usage = "folosire: incident <ID | P<pornire>-<cheie>> [inchide|fals]";
    let words: Vec<&str> = arg.split_whitespace().collect();
    let first = words.first().ok_or_else(|| usage.to_string())?;
    // `P<pornire>-<cheie>`: un incident din registrul persistent (altă pornire).
    let key = first.strip_prefix('P').and_then(|k| {
        let (b, s) = k.split_once('-')?;
        Some((b.parse::<u64>().ok()?, s.parse::<u64>().ok()?))
    });
    let id: u32 = match key {
        Some(_) => 0,
        None => first.parse().map_err(|_| usage.to_string())?,
    };
    let with_key = |mut p: Vec<u8>| {
        if let Some((b, k)) = key {
            p.extend_from_slice(&b.to_le_bytes());
            p.extend_from_slice(&k.to_le_bytes());
        }
        p
    };
    let text = match words.get(1..).unwrap_or(&[]) {
        [] => crate::aparare::call(
            djenner_abi::secev::aparare::INCIDENT,
            &with_key(id.to_le_bytes().to_vec()),
        )?,
        [w] if *w == "inchide" || *w == "fals" => {
            let mut p = id.to_le_bytes().to_vec();
            p.push(u8::from(*w == "fals"));
            crate::aparare::call(djenner_abi::secev::aparare::CLOSE, &with_key(p))?
        }
        _ => return Err(usage.to_string()),
    };
    print_lines(&text);
    Ok(())
}
