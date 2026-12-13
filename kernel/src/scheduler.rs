//! Schedulerul: round-robin cu preempție la fiecare tick al timerului APIC.
//! Proiect: docs/kernel/SCHEDULER_DESIGN.md.
//!
//! În v0.1 task-urile sunt fire ale kernelului (ring 0). Comutarea se face la
//! ieșirea din întrerupere: dispecerul primește adresa cadrului salvat pe stiva
//! task-ului curent și întoarce cadrul task-ului care urmează; stub-ul assembly
//! încarcă acea stivă și execută `iretq`.

use crate::gdt;
use crate::interrupts::{self, InterruptFrame};
use crate::klog;
use crate::sync::SpinLock;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use djenner_abi::error::ErrorCode;

/// Vectorul software pentru cedarea voluntară a procesorului.
pub const YIELD_VECTOR: u8 = 0x81;
const STACK_SIZE: usize = 16 * 1024;

pub type TaskId = u64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Ready,
    Running,
    /// Așteaptă un eveniment (ex. un mesaj IPC); nu primește procesor.
    Blocked,
    Dead,
}

impl State {
    pub fn label_ro(self) -> &'static str {
        match self {
            State::Ready => "pregătit",
            State::Running => "rulează",
            State::Blocked => "blocat",
            State::Dead => "terminat",
        }
    }
}

struct Task {
    id: TaskId,
    name: &'static str,
    state: State,
    /// Adresa `InterruptFrame`-ului salvat (valid când task-ul nu rulează).
    frame: u64,
    /// Stiva proprie (de kernel); `None` pentru firul de pornire al kernelului.
    stack: Option<Box<[u8]>>,
    /// Spațiul de adrese (PML4); 0 = al kernelului.
    cr3: u64,
    /// Vârful stivei de kernel (pentru întreruperi și syscall-uri din inelul 3).
    kstack_top: u64,
    /// Suspendat de administrator (oprire de urgență, PAUSE): nu primește procesor.
    paused: bool,
    /// Proces din spațiul utilizator.
    user: bool,
    /// Tick-uri ale timerului în care task-ul a rulat.
    ticks: u64,
    runs: u64,
    /// Termenul de trezire (ns de la pornire) pentru un task adormit; 0 = niciunul.
    wake_at: u64,
    /// Limita de procesor (procent; 100 = fără limită): tick-urile folosite în perioada
    /// `cpu_period` (de [`CPU_PERIOD`] tick-uri).
    cpu_pct: u8,
    cpu_period: u64,
    cpu_used: u64,
}

struct Scheduler {
    tasks: Vec<Task>,
    current: usize,
    next_id: TaskId,
    /// Tick-urile timerului de la pornire.
    tick_count: u64,
}

/// Perioada bugetului de procesor (20 de tick-uri = 200 ms).
const CPU_PERIOD: u64 = 20;

static SCHED: SpinLock<Scheduler> = SpinLock::new(Scheduler {
    tasks: Vec::new(),
    current: 0,
    next_id: 1,
    tick_count: 0,
});
static NEED_RESCHED: AtomicBool = AtomicBool::new(false);
static IDLE_ID: AtomicU64 = AtomicU64::new(u64::MAX);
static SWITCHES: AtomicU64 = AtomicU64::new(0);

/// Înregistrează firul curent ca task-ul 0 („kernel”) și vectorul de cedare.
pub fn init() {
    SCHED.lock().tasks.push(Task {
        id: 0,
        name: "kernel",
        state: State::Running,
        frame: 0,
        stack: None,
        cr3: 0,
        kstack_top: 0,
        paused: false,
        user: false,
        ticks: 0,
        runs: 0,
        wake_at: 0,
        cpu_pct: 100,
        cpu_period: 0,
        cpu_used: 0,
    });
    // Task-ul inactiv rulează doar când nimeni altcineva nu este pregătit, așa
    // că schedulerul are mereu un loc unde să meargă (ex. după ce procesul
    // curent s-a terminat).
    let idle = spawn("inactiv", || {
        loop {
            crate::arch::enable_interrupts();
            crate::arch::halt();
        }
    })
    .expect("task-ul inactiv");
    IDLE_ID.store(idle, Ordering::Relaxed);
    interrupts::register(YIELD_VECTOR, |_| {
        NEED_RESCHED.store(true, Ordering::Relaxed)
    })
    .expect("vectorul de cedare e liber");
    klog!(
        Info,
        Scheduler,
        "scheduler round-robin pornit (cuantă = 1 tick = 10 ms)"
    );
}

/// Cere o replanificare la ieșirea din întreruperea curentă (apelat de timer).
pub fn on_tick() {
    {
        let now = crate::time::uptime_ns();
        let mut s = SCHED.lock();
        let c = s.current;
        s.tick_count += 1;
        let period = s.tick_count / CPU_PERIOD;
        if let Some(t) = s.tasks.get_mut(c) {
            t.ticks += 1;
            if t.cpu_pct < 100 {
                if t.cpu_period != period {
                    t.cpu_period = period;
                    t.cpu_used = 0;
                }
                t.cpu_used += 1;
            }
        }
        // Trezim task-urile adormite al căror termen a trecut.
        for t in s.tasks.iter_mut() {
            if t.state == State::Blocked && t.wake_at != 0 && now >= t.wake_at {
                t.state = State::Ready;
                t.wake_at = 0;
            }
        }
    }
    NEED_RESCHED.store(true, Ordering::Relaxed);
}

/// Cere replanificare la ieșirea din întreruperea sau syscall-ul curent.
pub fn request_resched() {
    NEED_RESCHED.store(true, Ordering::Relaxed);
}

/// Tick-uri în care task-ul a rulat.
pub fn ticks_of(id: TaskId) -> Option<u64> {
    SCHED
        .lock()
        .tasks
        .iter()
        .find(|t| t.id == id)
        .map(|t| t.ticks)
}

/// De câte ori a primit task-ul procesorul (pentru verificarea suspendării).
pub fn runs_of(id: TaskId) -> Option<u64> {
    SCHED
        .lock()
        .tasks
        .iter()
        .find(|t| t.id == id)
        .map(|t| t.runs)
}

/// Suspendă (`true`) sau reia (`false`) un task. Întoarce `false` dacă nu există.
pub fn set_paused(id: TaskId, paused: bool) -> bool {
    let mut s = SCHED.lock();
    match s.tasks.iter_mut().find(|t| t.id == id && t.stack.is_some()) {
        Some(t) => {
            t.paused = paused;
            true
        }
        None => false,
    }
}

/// Limita de procesor a unui task (procent din planificări; 100 = fără limită).
pub fn set_cpu_pct(id: TaskId, pct: u8) {
    let mut s = SCHED.lock();
    if let Some(t) = s.tasks.iter_mut().find(|t| t.id == id) {
        t.cpu_pct = pct.clamp(1, 100);
        t.cpu_used = 0;
    }
}

/// `true` dacă task-ul este suspendat.
pub fn is_paused(id: TaskId) -> bool {
    SCHED.lock().tasks.iter().any(|t| t.id == id && t.paused)
}

/// Marchează un task ca terminat (nu mai primește procesor). Resursele lui
/// (stivă, PML4) sunt eliberate de scheduler după ce nu mai rulează.
pub fn mark_dead(id: TaskId) {
    let mut s = SCHED.lock();
    if let Some(t) = s.tasks.iter_mut().find(|t| t.id == id && t.stack.is_some()) {
        t.state = State::Dead;
    }
    drop(s);
    NEED_RESCHED.store(true, Ordering::Relaxed);
}

/// Creează un proces în inelul 3: stivă de kernel proprie, spațiul de adrese
/// `cr3`, intrare la `entry` cu stiva utilizator `user_rsp`. Task-ul pornește
/// suspendat; apelantul îl pornește cu `set_paused(id, false)` după ce i-a
/// pregătit capabilitățile.
pub fn spawn_user(
    name: &'static str,
    cr3: u64,
    entry: u64,
    user_rsp: u64,
) -> Result<TaskId, ErrorCode> {
    let mut stack = alloc::vec![0u8; STACK_SIZE].into_boxed_slice();
    let top = (stack.as_mut_ptr() as u64 + STACK_SIZE as u64) & !0xF;
    let frame_addr = top - size_of::<InterruptFrame>() as u64;
    let frame = InterruptFrame {
        r15: 0,
        r14: 0,
        r13: 0,
        r12: 0,
        r11: 0,
        r10: 0,
        r9: 0,
        r8: 0,
        rbp: 0,
        rdi: 0,
        rsi: 0,
        rdx: 0,
        rcx: 0,
        rbx: 0,
        rax: 0,
        vector: 0,
        error_code: 0,
        rip: entry,
        cs: u64::from(gdt::USER_CODE),
        rflags: 0x202,
        rsp: user_rsp,
        ss: u64::from(gdt::USER_DATA),
    };
    // SAFETY: `frame_addr` se află în interiorul stivei proaspăt alocate.
    unsafe { (frame_addr as *mut InterruptFrame).write(frame) };
    let mut s = SCHED.lock();
    let id = s.next_id;
    s.next_id += 1;
    s.tasks.push(Task {
        id,
        name,
        state: State::Ready,
        frame: frame_addr,
        stack: Some(stack),
        cr3,
        kstack_top: top,
        paused: true,
        user: true,
        ticks: 0,
        runs: 0,
        wake_at: 0,
        cpu_pct: 100,
        cpu_period: 0,
        cpu_used: 0,
    });
    Ok(id)
}

/// Lista task-urilor: (id, nume, stare, proces utilizator, suspendat).
pub fn list_full() -> Vec<(TaskId, &'static str, State, bool, bool)> {
    SCHED
        .lock()
        .tasks
        .iter()
        .map(|t| (t.id, t.name, t.state, t.user, t.paused))
        .collect()
}

/// Lista task-urilor: (id, nume, stare).
pub fn list() -> Vec<(TaskId, &'static str, State)> {
    SCHED
        .lock()
        .tasks
        .iter()
        .map(|t| (t.id, t.name, t.state))
        .collect()
}

/// Câte comutări de context au avut loc.
pub fn switches() -> u64 {
    SWITCHES.load(Ordering::Relaxed)
}

/// Id-ul task-ului curent.
pub fn current_id() -> TaskId {
    let s = SCHED.lock();
    s.tasks[s.current].id
}

/// Starea unui task (`None` dacă nu există sau a fost eliberat).
pub fn state(id: TaskId) -> Option<State> {
    SCHED
        .lock()
        .tasks
        .iter()
        .find(|t| t.id == id)
        .map(|t| t.state)
}

extern "sysv64" fn task_start(entry: u64) -> ! {
    // SAFETY: `entry` a fost pus de `spawn` dintr-un `fn()`.
    let f: fn() = unsafe { core::mem::transmute::<u64, fn()>(entry) };
    f();
    exit()
}

/// Creează un task nou care rulează `entry` pe o stivă proprie.
pub fn spawn(name: &'static str, entry: fn()) -> Result<TaskId, ErrorCode> {
    let mut stack = alloc::vec![0u8; STACK_SIZE].into_boxed_slice();
    let top = (stack.as_mut_ptr() as u64 + STACK_SIZE as u64) & !0xF;
    // Cadrul inițial: `iretq` sare în `task_start(entry)` cu RSP aliniat ca la
    // intrarea într-o funcție (top - 8), întreruperile activate.
    let frame_addr = top - 64 - size_of::<InterruptFrame>() as u64;
    let frame = InterruptFrame {
        r15: 0,
        r14: 0,
        r13: 0,
        r12: 0,
        r11: 0,
        r10: 0,
        r9: 0,
        r8: 0,
        rbp: 0,
        rdi: entry as usize as u64,
        rsi: 0,
        rdx: 0,
        rcx: 0,
        rbx: 0,
        rax: 0,
        vector: 0,
        error_code: 0,
        rip: task_start as *const () as u64,
        cs: u64::from(gdt::KERNEL_CODE),
        rflags: 0x202,
        rsp: top - 8,
        ss: u64::from(gdt::KERNEL_DATA),
    };
    // SAFETY: `frame_addr` se află în interiorul stivei proaspăt alocate.
    unsafe { (frame_addr as *mut InterruptFrame).write(frame) };
    let mut s = SCHED.lock();
    let id = s.next_id;
    s.next_id += 1;
    s.tasks.push(Task {
        id,
        name,
        state: State::Ready,
        frame: frame_addr,
        stack: Some(stack),
        cr3: 0,
        kstack_top: top,
        paused: false,
        user: false,
        ticks: 0,
        runs: 0,
        wake_at: 0,
        cpu_pct: 100,
        cpu_period: 0,
        cpu_used: 0,
    });
    drop(s);
    klog!(
        Debug,
        Scheduler,
        "task {id} „{name}” creat (stivă {} KiB)",
        STACK_SIZE / 1024
    );
    Ok(id)
}

/// Cedează procesorul următorului task pregătit.
pub fn yield_now() {
    // SAFETY: vectorul YIELD_VECTOR are handler înregistrat în `init`.
    unsafe { core::arch::asm!("int 0x81") };
}

/// Încheie task-ul curent. Stiva lui este eliberată de scheduler mai târziu.
pub fn exit() -> ! {
    {
        let mut s = SCHED.lock();
        let c = s.current;
        if s.tasks[c].stack.is_none() {
            panic!("firul de pornire al kernelului nu poate ieși");
        }
        s.tasks[c].state = State::Dead;
    }
    loop {
        yield_now();
    }
}

/// Marchează task-ul curent ca blocat. Se apelează ținând lacătul obiectului
/// pe care se așteaptă (ex. canalul IPC), apoi, după eliberarea lacătului,
/// [`yield_now`]. Astfel o trezire care vine între timp nu se pierde: `wake`
/// găsește task-ul deja blocat și îl face din nou pregătit.
pub fn prepare_block() {
    let mut s = SCHED.lock();
    let c = s.current;
    s.tasks[c].state = State::Blocked;
}

/// Ca [`prepare_block`], dar timerul trezește task-ul cel târziu la `deadline`.
pub fn prepare_block_until(deadline: u64) {
    let mut s = SCHED.lock();
    let c = s.current;
    s.tasks[c].wake_at = deadline;
    s.tasks[c].state = State::Blocked;
}

/// Adoarme task-ul curent până la `deadline` (ns de la pornire), fără să ocupe
/// procesorul: este blocat și trezit de timer (precizie: un tick, 10 ms).
/// Poate reveni mai devreme dacă task-ul e trezit cu [`wake`]; apelantul își
/// verifică din nou condiția.
pub fn sleep_until(deadline: u64) {
    if crate::time::uptime_ns() >= deadline {
        return;
    }
    {
        let mut s = SCHED.lock();
        let c = s.current;
        s.tasks[c].wake_at = deadline;
        s.tasks[c].state = State::Blocked;
    }
    yield_now();
}

/// Trezește un task blocat.
pub fn wake(id: TaskId) {
    let mut s = SCHED.lock();
    if let Some(t) = s
        .tasks
        .iter_mut()
        .find(|t| t.id == id && t.state == State::Blocked)
    {
        t.state = State::Ready;
        t.wake_at = 0;
    }
}

/// Apelat de dispecer la ieșirea din fiecare întrerupere. Întoarce cadrul la
/// care se revine (al aceluiași task sau al următorului).
pub fn schedule(frame: u64) -> u64 {
    if !NEED_RESCHED.swap(false, Ordering::Relaxed) {
        return frame;
    }
    let mut s = SCHED.lock();
    if s.tasks.is_empty() {
        return frame;
    }
    let cur = s.current;
    s.tasks[cur].frame = frame;
    if s.tasks[cur].state == State::Running {
        s.tasks[cur].state = State::Ready;
    }
    // Eliberăm stivele task-urilor terminate (nu și pe cea a task-ului curent,
    // pe care încă rulăm).
    let mut current = cur;
    let mut i = 0;
    while i < s.tasks.len() {
        if i != current && s.tasks[i].state == State::Dead {
            let t = s.tasks.remove(i);
            if t.cr3 != 0 {
                let _ = crate::memory::free_frame(t.cr3);
            }
            if i < current {
                current -= 1;
            }
        } else {
            i += 1;
        }
    }
    let len = s.tasks.len();
    let idle = IDLE_ID.load(Ordering::Relaxed);
    let runnable = |t: &Task| t.state == State::Ready && !t.paused;
    // Limita de procesor (`guard`): un task limitat la p% rulează cel mult p% din tick-urile
    // fiecărei perioade de `CPU_PERIOD`; după ce și-a consumat bugetul e sărit până la
    // perioada următoare (ca și cum n-ar fi gata).
    let period = s.tick_count / CPU_PERIOD;
    let within_budget = |t: &Task| {
        t.cpu_pct >= 100
            || t.cpu_period != period
            || t.cpu_used < (u64::from(t.cpu_pct) * CPU_PERIOD / 100).max(1)
    };
    let pick = (1..=len)
        .map(|k| (current + k) % len)
        .find(|&i| runnable(&s.tasks[i]) && s.tasks[i].id != idle && within_budget(&s.tasks[i]));
    let pick = pick.or_else(|| (0..len).find(|&i| runnable(&s.tasks[i]) && s.tasks[i].id == idle));
    let Some(next) = pick else {
        // Nici măcar task-ul inactiv (doar înainte de `init`): revenim.
        s.current = current;
        if s.tasks[current].state == State::Ready {
            s.tasks[current].state = State::Running;
        }
        return frame;
    };
    s.current = next;
    s.tasks[next].state = State::Running;
    s.tasks[next].runs += 1;
    if next != current {
        SWITCHES.fetch_add(1, Ordering::Relaxed);
    }
    let t = &s.tasks[next];
    // Spațiul de adrese și stiva de kernel ale task-ului următor. Rulăm pe stiva
    // (de kernel) a task-ului vechi, care e în jumătatea partajată a memoriei.
    crate::memory::switch_to(t.cr3);
    if t.user {
        gdt::set_rsp0(t.kstack_top);
        crate::syscall::set_kernel_stack(t.kstack_top);
    }
    t.frame
}

/// PML4-ul task-ului curent (0 = al kernelului).
pub fn current_cr3() -> u64 {
    let s = SCHED.lock();
    s.tasks[s.current].cr3
}
