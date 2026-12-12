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
    /// Stiva proprie; `None` pentru firul de pornire al kernelului.
    stack: Option<Box<[u8]>>,
}

struct Scheduler {
    tasks: Vec<Task>,
    current: usize,
    next_id: TaskId,
}

static SCHED: SpinLock<Scheduler> = SpinLock::new(Scheduler {
    tasks: Vec::new(),
    current: 0,
    next_id: 1,
});
static NEED_RESCHED: AtomicBool = AtomicBool::new(false);
static SWITCHES: AtomicU64 = AtomicU64::new(0);

/// Înregistrează firul curent ca task-ul 0 („kernel”) și vectorul de cedare.
pub fn init() {
    SCHED.lock().tasks.push(Task {
        id: 0,
        name: "kernel",
        state: State::Running,
        frame: 0,
        stack: None,
    });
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
    NEED_RESCHED.store(true, Ordering::Relaxed);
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

/// Trezește un task blocat.
pub fn wake(id: TaskId) {
    let mut s = SCHED.lock();
    if let Some(t) = s
        .tasks
        .iter_mut()
        .find(|t| t.id == id && t.state == State::Blocked)
    {
        t.state = State::Ready;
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
            s.tasks.remove(i);
            if i < current {
                current -= 1;
            }
        } else {
            i += 1;
        }
    }
    let len = s.tasks.len();
    let Some(next) = (1..=len)
        .map(|k| (current + k) % len)
        .find(|&i| s.tasks[i].state == State::Ready)
    else {
        // Niciun task pregătit (cel curent e blocat sau terminat): revenim în el;
        // va ceda din nou procesorul la următorul tick.
        s.current = current;
        return frame;
    };
    s.current = next;
    s.tasks[next].state = State::Running;
    if next != current {
        SWITCHES.fetch_add(1, Ordering::Relaxed);
    }
    s.tasks[next].frame
}
