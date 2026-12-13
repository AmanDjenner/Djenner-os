//! Intrarea în kernel prin instrucțiunea `syscall` și dispecerul apelurilor.
//! ABI: `core/abi/src/syscall.rs`; documentație: docs/kernel/SYSCALLS.md.
//!
//! Intrarea construiește pe stiva de kernel a procesului același cadru ca o
//! întrerupere (`InterruptFrame`, vector [`SYSCALL_VECTOR`]) și continuă prin
//! stub-ul comun, deci schedulerul poate comuta task-ul și la ieșirea dintr-un
//! syscall (cedare, blocare în IPC, terminare). Întoarcerea se face cu `iretq`.

use crate::interrupts::InterruptFrame;
use crate::scheduler::{self, TaskId};
use crate::{cap, gdt, ipc, klog, mandate, memory, process, services, time};
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU64, Ordering};
use djenner_abi::cap::{Handle, ObjectKind, Rights, service_object, task_object};
use djenner_abi::error::ErrorCode;
use djenner_abi::ipc::{HEADER_SIZE, MAX_CAPS, MESSAGE_MAX, MessageHeader, recv_flags};
use djenner_abi::log::{LogLevel, Subsystem};
use djenner_abi::mandate::{Action, Domain, Mandate, Risk};
use djenner_abi::syscall::Syscall;

/// Vectorul (în afara celor 256 reale) cu care marcăm cadrele de syscall.
pub const SYSCALL_VECTOR: u64 = 0x100;

/// Vârful stivei de kernel a procesului curent (setat de scheduler).
#[unsafe(no_mangle)]
static SYSCALL_KERNEL_RSP: AtomicU64 = AtomicU64::new(0);
/// RSP-ul utilizator, salvat la intrare (un singur CPU, întreruperi oprite).
#[unsafe(no_mangle)]
static SYSCALL_USER_RSP: AtomicU64 = AtomicU64::new(0);

global_asm!(
    ".section .text",
    ".global syscall_entry",
    "syscall_entry:",
    // IF este 0 (SFMASK). Trecem pe stiva de kernel a procesului.
    "    mov [rip + SYSCALL_USER_RSP], rsp",
    "    mov rsp, [rip + SYSCALL_KERNEL_RSP]",
    "    push {user_ss}",
    "    push qword ptr [rip + SYSCALL_USER_RSP]",
    "    push r11",
    "    push {user_cs}",
    "    push rcx",
    "    push 0",
    "    push {vector}",
    "    jmp isr_common",
    user_ss = const gdt::USER_DATA as u64,
    user_cs = const gdt::USER_CODE as u64,
    vector = const SYSCALL_VECTOR,
);

unsafe extern "C" {
    fn syscall_entry();
}

fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: MSR-urile citite aici există pe orice CPU x86-64.
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack)) };
    (u64::from(hi) << 32) | u64::from(lo)
}

fn wrmsr(msr: u32, v: u64) {
    // SAFETY: scriem MSR-urile arhitecturale pentru `syscall` (EFER, STAR, LSTAR, SFMASK).
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") v as u32, in("edx") (v >> 32) as u32, options(nomem, nostack))
    };
}

/// Setează stiva de kernel folosită la următorul syscall.
pub fn set_kernel_stack(top: u64) {
    SYSCALL_KERNEL_RSP.store(top, Ordering::Relaxed);
}

/// Activează `syscall` și protecțiile SMEP/SMAP (dacă procesorul le are).
pub fn init() -> (bool, bool) {
    const EFER: u32 = 0xC000_0080;
    const STAR: u32 = 0xC000_0081;
    const LSTAR: u32 = 0xC000_0082;
    const SFMASK: u32 = 0xC000_0084;
    wrmsr(EFER, rdmsr(EFER) | 1); // SCE
    // STAR[47:32] = CS kernel (SS = +8); STAR[63:48] = bază pentru sysret (CS = +16, SS = +8).
    wrmsr(STAR, (u64::from(gdt::KERNEL_CODE) << 32) | (0x10u64 << 48));
    wrmsr(LSTAR, syscall_entry as *const () as u64);
    // La intrare: IF, DF, TF, AC = 0.
    wrmsr(SFMASK, (1 << 9) | (1 << 10) | (1 << 8) | (1 << 18));

    // `__cpuid_count` era `unsafe` în versiunile mai vechi de Rust; rust-version = 1.88.
    // SAFETY: frunza 7 este verificată de procesor; pe CPU-uri vechi întoarce 0.
    #[allow(unused_unsafe)]
    let ebx = unsafe { core::arch::x86_64::__cpuid_count(7, 0) }.ebx;
    let (smep, smap) = (ebx & (1 << 7) != 0, ebx & (1 << 20) != 0);
    let mut cr4: u64;
    // SAFETY: citirea/scrierea CR4 la inițializare; setăm doar biții suportați.
    unsafe {
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        if smep {
            cr4 |= 1 << 20;
        }
        if smap {
            cr4 |= 1 << 21;
        }
        asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
    }
    (smep, smap)
}

/// Adresa PCI din capabilitatea `Device` a handle-ului `v` (cere `MANAGE`).
fn device_arg(v: u64) -> Result<u32, ErrorCode> {
    let c = cap::check(handle_arg(v)?, ObjectKind::Device, Rights::MANAGE)?;
    u32::try_from(c.object).map_err(|_| ErrorCode::InvalidHandle)
}

fn handle_arg(v: u64) -> Result<Handle, ErrorCode> {
    u32::try_from(v)
        .ok()
        .and_then(Handle::new)
        .ok_or(ErrorCode::InvalidHandle)
}

fn read_user<const N: usize>(pml4: u64, ptr: u64, len: u64) -> Result<([u8; N], usize), ErrorCode> {
    let len = usize::try_from(len).map_err(|_| ErrorCode::InvalidArgument)?;
    if len > N {
        return Err(ErrorCode::InvalidArgument);
    }
    let mut buf = [0u8; N];
    memory::copy_from_user(pml4, ptr, &mut buf[..len])?;
    Ok((buf, len))
}

fn read_handles(pml4: u64, ptr: u64, count: u64) -> Result<([Handle; MAX_CAPS], usize), ErrorCode> {
    let n = usize::try_from(count).map_err(|_| ErrorCode::InvalidArgument)?;
    if n > MAX_CAPS {
        return Err(ErrorCode::InvalidArgument);
    }
    let mut raw = [0u8; MAX_CAPS * 4];
    memory::copy_from_user(pml4, ptr, &mut raw[..n * 4])?;
    let mut out = [Handle::new(1).expect("1 nenul"); MAX_CAPS];
    for (i, h) in out.iter_mut().enumerate().take(n) {
        let v = u32::from_le_bytes([raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2], raw[i * 4 + 3]]);
        *h = Handle::new(v).ok_or(ErrorCode::InvalidHandle)?;
    }
    Ok((out, n))
}

/// Verifică mandatul procesului pentru o acțiune (dacă procesul are mandat).
fn check_mandate(pid: TaskId, action: Action, what: &str) -> Result<(), ErrorCode> {
    match process::mandate_of(pid) {
        Some(m) => mandate::check(m, pid, action, what),
        None => Ok(()),
    }
}

/// Tratează un syscall: citește `rax` și argumentele din cadru, scrie rezultatul.
pub fn dispatch(frame: &mut InterruptFrame) {
    let pid = scheduler::current_id();
    if frame.cs & 3 == 3 {
        process::note_ring3(pid);
    }
    if let Some(m) = process::mandate_of(pid) {
        mandate::on_syscall(m);
    }
    // Procesul poate fi fost oprit chiar acum (ex. mandat expirat): nu mai executăm nimic.
    if process::status(pid).is_some_and(|s| s != process::Status::Running) {
        frame.rax = u64::from(ErrorCode::PermissionDenied.as_raw());
        return;
    }
    let a = [
        frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9,
    ];
    let number = frame.rax;
    let result = match Syscall::from_number(number) {
        Some(call) => handle(pid, call, a),
        None => Err(ErrorCode::Unsupported),
    };
    // Magistrala de evenimente de securitate (ADR-0012): doar refuzurile, nu apelurile reușite.
    if frame.cs & 3 == 3 {
        security_event(pid, number, &result);
    }
    match result {
        Ok(v) => {
            frame.rax = 0;
            frame.rdx = v;
        }
        Err(e) => {
            frame.rax = u64::from(e.as_raw());
            frame.rdx = 0;
        }
    }
}

/// Evenimentele de securitate ale unui syscall refuzat: handle invalid / drepturi lipsă pe
/// un apel cu handle, syscall necunoscut. Refuzurile de mandat sunt emise de `mandate::check`.
fn security_event(pid: TaskId, number: u64, result: &Result<u64, ErrorCode>) {
    use djenner_abi::secev::{EventKind, Severity};
    let Err(e) = result else { return };
    let call = Syscall::from_number(number);
    let handle_call = matches!(
        call,
        Some(
            Syscall::ChannelSend
                | Syscall::ChannelRecv
                | Syscall::ChannelCall
                | Syscall::ChannelCallStart
                | Syscall::HandleClose
                | Syscall::HandleRestrict
                | Syscall::HandleInspect
                | Syscall::HandleRevoke
                | Syscall::DeviceInfo
                | Syscall::DeviceConfigRead
                | Syscall::DeviceMap
                | Syscall::DmaAlloc
                | Syscall::SecRead
                | Syscall::SecSubscribe
                | Syscall::SecAppend
                | Syscall::SecCheckpoint
                | Syscall::Contain
                | Syscall::ContainRelease
                | Syscall::SystemInfo
        )
    );
    match (call, e) {
        (None, _) => crate::secjournal::event(
            EventKind::SyscallUnknown,
            Severity::Low,
            pid,
            [number, 0, 0, 0],
            "syscall necunoscut",
        ),
        (Some(_), ErrorCode::InvalidHandle) | (Some(_), ErrorCode::PermissionDenied)
            if handle_call =>
        {
            crate::secjournal::event(
                EventKind::CapDenied,
                Severity::Low,
                pid,
                [number, u64::from(e.as_raw()), 0, 0],
                e.description_ro(),
            )
        }
        _ => {}
    }
}

/// Capabilitatea `AuditLog`. Un proces cu mandat e refuzat chiar dacă o deține (domeniul
/// „audit” e protejat, ADR-0007): agenții nu citesc și nu scriu jurnalul de securitate.
fn audit_cap(pid: TaskId, v: u64, need: Rights) -> Result<cap::Cap, ErrorCode> {
    let c = cap::check(handle_arg(v)?, ObjectKind::AuditLog, need)?;
    if process::mandate_of(pid).is_some() {
        return Err(ErrorCode::PermissionDenied);
    }
    Ok(c)
}

fn handle(pid: TaskId, call: Syscall, a: [u64; 6]) -> Result<u64, ErrorCode> {
    let pml4 = scheduler::current_cr3();
    match call {
        Syscall::Log => {
            let asked = u8::try_from(a[0])
                .ok()
                .and_then(LogLevel::from_raw)
                .ok_or(ErrorCode::InvalidArgument)?;
            // G2: un proces sub mandat (agent) nu poate scrie la nivelul „Eroare”; linia e
            // scrisă ca „Atenție”, iar tentativa apare în jurnalul de securitate.
            let mandated = process::mandate_of(pid).is_some();
            let level = if mandated && asked == LogLevel::Error {
                LogLevel::Warn
            } else {
                asked
            };
            // Subsistemul e validat (compatibilitate), dar o linie a unui proces e mereu
            // „Servicii”: un proces nu poate semna ca „Securitate” sau „Kernel” (G2).
            u8::try_from(a[1])
                .ok()
                .and_then(Subsystem::from_raw)
                .ok_or(ErrorCode::InvalidArgument)?;
            let (buf, len) = read_user::<512>(pml4, a[2], a[3])?;
            let text = core::str::from_utf8(&buf[..len]).map_err(|_| ErrorCode::InvalidArgument)?;
            let name = process::name_of(pid).unwrap_or("?");
            let clean = crate::log::sanitize(text);
            crate::log::log(
                level,
                Subsystem::Services,
                format_args!("[{name}#{pid}] {clean}"),
            );
            use djenner_abi::secev::{EventKind, Severity};
            let changed = clean
                .chars()
                .zip(text.chars())
                .filter(|(a, b)| a != b)
                .count();
            if changed > 0 {
                crate::secjournal::event(
                    EventKind::LogForgery,
                    Severity::Low,
                    pid,
                    [changed as u64, 0, 0, 0],
                    "caractere de control neutralizate în jurnal",
                );
            }
            if level != asked {
                crate::secjournal::event(
                    EventKind::LogLevelCapped,
                    Severity::Low,
                    pid,
                    [asked as u64, level as u64, 0, 0],
                    "nivelul „Eroare” cerut de un agent",
                );
            }
            Ok(0)
        }
        Syscall::Yield => {
            scheduler::request_resched();
            Ok(0)
        }
        Syscall::Exit => {
            process::terminate(pid, process::Status::Exited(a[0] as i64));
            Ok(0)
        }
        Syscall::Sleep => {
            let deadline = time::uptime_ns().saturating_add(a[0].min(60_000_000_000));
            // Procesul este blocat (nu ocupă procesorul) și trezit de timer.
            while time::uptime_ns() < deadline {
                scheduler::sleep_until(deadline);
            }
            Ok(0)
        }
        Syscall::ClockMonotonic => Ok(time::uptime_ns()),
        Syscall::MemoryMap => {
            let rights = u32::try_from(a[2])
                .ok()
                .and_then(Rights::from_bits)
                .ok_or(ErrorCode::InvalidArgument)?;
            if !rights.contains(Rights::READ) {
                return Err(ErrorCode::InvalidArgument);
            }
            if a[1] == 0 {
                return Err(ErrorCode::InvalidArgument);
            }
            check_mandate(
                pid,
                Action {
                    domain: Domain::Workspace,
                    risk: Risk::Reversible,
                },
                "alocare de memorie",
            )?;
            let pages = a[1].div_ceil(4096) as usize;
            if let Some(m) = process::mandate_of(pid) {
                mandate::reserve_memory(m, pages)?;
            }
            let r = process::map_anon(pid, a[0], a[1], rights.contains(Rights::WRITE));
            if r.is_err()
                && let Some(m) = process::mandate_of(pid)
            {
                mandate::release_memory(m, pages);
            }
            r
        }
        Syscall::MemoryUnmap => {
            process::unmap_anon(pid, a[0], a[1])?;
            if let Some(m) = process::mandate_of(pid) {
                mandate::release_memory(m, a[1].div_ceil(4096) as usize);
            }
            Ok(0)
        }
        Syscall::HandleClose => {
            let h = handle_arg(a[0])?;
            let c = cap::get(h)?;
            if c.kind == ObjectKind::Channel {
                ipc::close(h)
            } else {
                cap::remove(h).map(|_| ())
            }
            .map(|_| 0)
        }
        Syscall::HandleInspect => {
            let c = cap::get(handle_arg(a[0])?)?;
            Ok((u64::from(c.kind as u32) << 32) | u64::from(c.rights.bits()))
        }
        Syscall::HandleRestrict => {
            let h = handle_arg(a[0])?;
            let mask = u32::try_from(a[1])
                .ok()
                .and_then(Rights::from_bits)
                .ok_or(ErrorCode::InvalidArgument)?;
            let c = cap::get(h)?;
            let nh = if c.kind == ObjectKind::Channel {
                ipc::derive(h, mask)?
            } else {
                cap::derive(h, mask)?.1
            };
            Ok(u64::from(nh.raw()))
        }
        Syscall::HandleRevoke => {
            let n = cap::revoke(handle_arg(a[0])?)?;
            Ok(n as u64)
        }
        Syscall::ChannelCreate => {
            let (x, y) = ipc::channel_create();
            Ok(u64::from(x.raw()) | (u64::from(y.raw()) << 32))
        }
        Syscall::ChannelSend => {
            let h = handle_arg(a[0])?;
            let (msg, len) = read_user::<MESSAGE_MAX>(pml4, a[1], a[2])?;
            let header = MessageHeader::decode(&msg[..len])?;
            if HEADER_SIZE + header.payload_len as usize != len {
                return Err(ErrorCode::InvalidArgument);
            }
            let (caps, ncaps) = read_handles(pml4, a[3], a[4])?;
            crate::guard::check_send(pid, h, header.label, &msg[HEADER_SIZE..len])?;
            ipc::send_caps(
                h,
                header.label,
                header.flags,
                &msg[HEADER_SIZE..len],
                &caps[..ncaps],
            )
            .map(|_| 0)
        }
        Syscall::ChannelRecv => {
            let h = handle_arg(a[0])?;
            if a[2] < HEADER_SIZE as u64 || a[4] & !recv_flags::KNOWN != 0 {
                return Err(ErrorCode::InvalidArgument);
            }
            // Validăm destinațiile înainte de a scoate mesajul din coadă.
            let cap_len = (MAX_CAPS * 4) as u64;
            check_writable(pml4, a[1], a[2].min(MESSAGE_MAX as u64))?;
            check_writable(pml4, a[3], cap_len)?;
            let mut buf = [0u8; MESSAGE_MAX];
            let wait = if a[4] & recv_flags::NONBLOCK != 0 {
                ipc::Wait::No
            } else if a[4] & recv_flags::TIMEOUT != 0 {
                ipc::Wait::Until(crate::time::uptime_ns().saturating_add(a[5]))
            } else {
                ipc::Wait::Forever
            };
            let limit = (a[2] as usize).min(MESSAGE_MAX) - HEADER_SIZE;
            let (header, caps) =
                ipc::recv_caps(h, &mut buf[HEADER_SIZE..HEADER_SIZE + limit], wait)?;
            buf[..HEADER_SIZE].copy_from_slice(&header.encode()?);
            let total = HEADER_SIZE + header.payload_len as usize;
            memory::copy_to_user(pml4, a[1], &buf[..total])?;
            let mut raw = [0u8; MAX_CAPS * 4];
            for (i, c) in caps.iter().enumerate() {
                raw[i * 4..i * 4 + 4].copy_from_slice(&c.raw().to_le_bytes());
            }
            memory::copy_to_user(pml4, a[3], &raw)?;
            Ok(total as u64)
        }
        Syscall::ChannelCall => {
            let h = handle_arg(a[0])?;
            let (msg, len) = read_user::<MESSAGE_MAX>(pml4, a[1], a[2])?;
            let header = MessageHeader::decode(&msg[..len])?;
            if HEADER_SIZE + header.payload_len as usize != len || a[4] < HEADER_SIZE as u64 {
                return Err(ErrorCode::InvalidArgument);
            }
            check_writable(pml4, a[3], a[4].min(MESSAGE_MAX as u64))?;
            crate::guard::check_send(pid, h, header.label, &msg[HEADER_SIZE..len])?;
            let mut buf = [0u8; MESSAGE_MAX];
            let limit = (a[4] as usize).min(MESSAGE_MAX) - HEADER_SIZE;
            let reply = ipc::call(
                h,
                header.label,
                &msg[HEADER_SIZE..len],
                &mut buf[HEADER_SIZE..HEADER_SIZE + limit],
            )?;
            buf[..HEADER_SIZE].copy_from_slice(&reply.encode()?);
            let total = HEADER_SIZE + reply.payload_len as usize;
            memory::copy_to_user(pml4, a[3], &buf[..total])?;
            Ok(total as u64)
        }
        Syscall::ChannelCallStart => {
            let h = handle_arg(a[0])?;
            let (msg, len) = read_user::<MESSAGE_MAX>(pml4, a[1], a[2])?;
            let header = MessageHeader::decode(&msg[..len])?;
            if HEADER_SIZE + header.payload_len as usize != len {
                return Err(ErrorCode::InvalidArgument);
            }
            crate::guard::check_send(pid, h, header.label, &msg[HEADER_SIZE..len])?;
            ipc::call_start(h, header.label, &msg[HEADER_SIZE..len]).map(|r| u64::from(r.raw()))
        }
        Syscall::ProcessCreate => {
            cap::check(handle_arg(a[0])?, ObjectKind::Task, Rights::MANAGE).and_then(|c| {
                if c.object == task_object::FACTORY {
                    Ok(c)
                } else {
                    Err(ErrorCode::InvalidHandle)
                }
            })?;
            crate::guard::may_spawn(pid)?;
            let (name, nlen) = read_user::<32>(pml4, a[1], a[2])?;
            let name =
                core::str::from_utf8(&name[..nlen]).map_err(|_| ErrorCode::InvalidArgument)?;
            let (handles, ncaps) = read_handles(pml4, a[3], a[4])?;
            let parent_mandate = process::mandate_of(pid);
            if let Some(m) = parent_mandate {
                // Sub mandat: doar dacă administratorul a permis delegarea și doar
                // programe care pot rula sub mandat (nu servicii sau programe interne).
                if !mandate::delegation_allowed(m) {
                    klog!(
                        Warn,
                        Services,
                        "mandat {m} · proces {pid}: pornirea procesului „{name}” refuzată — \
                         delegarea nu este permisă în acest mandat"
                    );
                    return Err(ErrorCode::PermissionDenied);
                }
                if process::launch_policy(name).ok_or(ErrorCode::NotFound)?
                    == process::Launch::Internal
                {
                    klog!(
                        Warn,
                        Services,
                        "mandat {m} · proces {pid}: „{name}” este un program intern; refuzat"
                    );
                    return Err(ErrorCode::PermissionDenied);
                }
            }
            let child_mandate = if a[5] != 0 {
                let (enc, _) = read_user::<{ Mandate::ENCODED_SIZE }>(
                    pml4,
                    a[5],
                    Mandate::ENCODED_SIZE as u64,
                )?;
                let m = Mandate::decode(&enc).map_err(|_| ErrorCode::InvalidArgument)?;
                Some(mandate::delegate(parent_mandate, pid, m)?)
            } else {
                if let Some(m) = parent_mandate {
                    mandate::check(
                        m,
                        pid,
                        Action {
                            domain: Domain::Agents,
                            risk: Risk::Reversible,
                        },
                        "pornirea unui proces",
                    )?;
                    mandate::reserve_process(m)?;
                }
                parent_mandate
            };
            // Capabilitățile se mută doar după ce toate au fost verificate (GRANT). Un proces
            // sub mandat nu primește niciodată jurnalul de audit, izolarea sau un dispozitiv.
            for h in &handles[..ncaps] {
                let c = cap::get(*h)?;
                if !c.rights.can_transfer() {
                    return Err(ErrorCode::PermissionDenied);
                }
                if child_mandate.is_some()
                    && matches!(
                        c.kind,
                        ObjectKind::AuditLog | ObjectKind::Containment | ObjectKind::Device
                    )
                {
                    return Err(ErrorCode::PermissionDenied);
                }
            }
            let mut moved = alloc::vec::Vec::new();
            for h in &handles[..ncaps] {
                moved.push(cap::remove(*h)?);
            }
            let child = process::spawn_child(name, moved, child_mandate, Some(pid))?;
            let th = cap::insert(cap::Cap::new(
                ObjectKind::Task,
                child,
                Rights::READ | Rights::MANAGE,
            ));
            Ok(u64::from(th.raw()))
        }
        Syscall::ProcessTerminate => {
            let c = cap::check(handle_arg(a[0])?, ObjectKind::Task, Rights::MANAGE)?;
            if c.object == task_object::FACTORY {
                return Err(ErrorCode::InvalidHandle);
            }
            let child = c.object;
            if process::status(child) != Some(process::Status::Running) {
                return Err(ErrorCode::NotFound);
            }
            let what = alloc::format!(
                "oprirea procesului copil {child} „{}”",
                process::name_of(child).unwrap_or("?")
            );
            check_mandate(
                pid,
                Action {
                    domain: Domain::Agents,
                    risk: Risk::Irreversible,
                },
                &what,
            )?;
            // Aprobarea poate dura: copilul s-ar fi putut încheia între timp.
            if process::status(child) != Some(process::Status::Running) {
                return Err(ErrorCode::NotFound);
            }
            process::terminate(
                child,
                process::Status::Killed(alloc::format!("oprit de procesul părinte {pid}")),
            );
            Ok(0)
        }
        Syscall::ServiceConnect => {
            let dir = cap::check(handle_arg(a[0])?, ObjectKind::Service, Rights::READ)?;
            if dir.object != service_object::DIRECTORY {
                return Err(ErrorCode::InvalidHandle);
            }
            let (name, nlen) = read_user::<32>(pml4, a[1], a[2])?;
            let name =
                core::str::from_utf8(&name[..nlen]).map_err(|_| ErrorCode::InvalidArgument)?;
            let domain = services::domain_of(name).ok_or(ErrorCode::NotFound)?;
            check_mandate(
                pid,
                Action {
                    domain,
                    risk: Risk::Read,
                },
                "conectarea la un serviciu",
            )?;
            services::connect(name).map(|h| u64::from(h.raw()))
        }
        Syscall::SystemInfo => {
            let c = cap::check(handle_arg(a[0])?, ObjectKind::Service, Rights::READ)?;
            if c.object != service_object::SYSTEM_INFO {
                return Err(ErrorCode::InvalidHandle);
            }
            let stats = services::system_stats().encode();
            if (a[2] as usize) < stats.len() {
                return Err(ErrorCode::InvalidArgument);
            }
            memory::copy_to_user(pml4, a[1], &stats)?;
            Ok(stats.len() as u64)
        }
        Syscall::DeviceInfo => {
            let addr = device_arg(a[0])?;
            let info = crate::pci::by_address(addr).ok_or(ErrorCode::NotFound)?;
            let bytes = info.encode();
            if (a[2] as usize) < bytes.len() {
                return Err(ErrorCode::InvalidArgument);
            }
            memory::copy_to_user(pml4, a[1], &bytes)?;
            Ok(bytes.len() as u64)
        }
        Syscall::DeviceConfigRead => {
            let addr = device_arg(a[0])?;
            let off = u16::try_from(a[1]).map_err(|_| ErrorCode::InvalidArgument)?;
            let len = u8::try_from(a[2]).map_err(|_| ErrorCode::InvalidArgument)?;
            crate::pci::read(addr, off, len).map(u64::from)
        }
        Syscall::DeviceMap => {
            let addr = device_arg(a[0])?;
            let info = crate::pci::by_address(addr).ok_or(ErrorCode::NotFound)?;
            let bar = info
                .bars
                .get(a[1] as usize)
                .copied()
                .ok_or(ErrorCode::InvalidArgument)?;
            let (off, len) = (a[2], a[3]);
            let end = off.checked_add(len).ok_or(ErrorCode::InvalidArgument)?;
            if bar.base == 0
                || bar.flags & djenner_abi::device::Bar::IO != 0
                || len == 0
                || !off.is_multiple_of(4096)
                || end > bar.size.max(4096)
            {
                return Err(ErrorCode::InvalidArgument);
            }
            crate::pci::enable_bus_master(addr);
            process::map_device(pid, addr, bar.base + off, len.div_ceil(4096))
        }
        Syscall::DmaAlloc => {
            let addr = device_arg(a[0])?;
            let (virt, phys) = process::dma_page(pid, addr)?;
            if a[1] != 0 {
                memory::copy_to_user(pml4, a[1], &phys.to_le_bytes())?;
            }
            Ok(virt)
        }
        Syscall::SecRead => {
            audit_cap(pid, a[0], Rights::READ)?;
            let max = (a[3] as usize / djenner_abi::secev::RECORD_SIZE).min(24);
            let recs = crate::secjournal::read(a[1], max);
            let mut bytes = alloc::vec::Vec::with_capacity(recs.len() * 160);
            for r in &recs {
                bytes.extend_from_slice(r);
            }
            memory::copy_to_user(pml4, a[2], &bytes)?;
            if let Some(last) = recs.last() {
                crate::secjournal::mark_read(
                    pid,
                    u64::from_le_bytes(last[..8].try_into().unwrap_or([0; 8])),
                );
            }
            Ok(recs.len() as u64)
        }
        Syscall::SecSubscribe => {
            audit_cap(pid, a[0], Rights::READ)?;
            let ch = cap::check(handle_arg(a[1])?, ObjectKind::Channel, Rights::SEND)?;
            crate::ipc::retain(&ch);
            crate::secjournal::subscribe(pid, ch);
            klog!(
                Info,
                Security,
                "jurnalul de securitate: procesul {pid} s-a abonat"
            );
            Ok(0)
        }
        Syscall::SecAppend => {
            audit_cap(pid, a[0], Rights::APPEND)?;
            let (buf, len) =
                read_user::<{ djenner_abi::secev::APPEND_HEADER + 256 }>(pml4, a[1], a[2])?;
            crate::secjournal::append_finding(pid, &buf[..len])
        }
        Syscall::SecCheckpoint => {
            audit_cap(pid, a[0], Rights::READ)?;
            let (boot, seq, head) = crate::secjournal::checkpoint();
            let mut out = [0u8; djenner_abi::secev::CHECKPOINT_SIZE];
            out[..8].copy_from_slice(&seq.to_le_bytes());
            out[8..40].copy_from_slice(&head);
            out[40..48].copy_from_slice(&boot.to_le_bytes());
            memory::copy_to_user(pml4, a[1], &out)?;
            Ok(seq)
        }
        Syscall::Contain | Syscall::ContainRelease => {
            cap::check(handle_arg(a[0])?, ObjectKind::Containment, Rights::MANAGE)?;
            if process::mandate_of(pid).is_some() {
                return Err(ErrorCode::PermissionDenied);
            }
            crate::contain::apply(pid, call == Syscall::Contain, a[1], a[2], a[3])
        }
        Syscall::MandateQuery => {
            let m = process::mandate_of(pid).ok_or(ErrorCode::NotFound)?;
            let bytes = mandate::query(m).ok_or(ErrorCode::NotFound)?;
            if (a[1] as usize) < bytes.len() {
                return Err(ErrorCode::InvalidArgument);
            }
            memory::copy_to_user(pml4, a[0], &bytes)?;
            Ok(bytes.len() as u64)
        }
    }
}

/// Validează un interval utilizator ca scriptibil, fără să scrie nimic (ca un
/// mesaj să nu fie scos din coadă dacă nu poate fi livrat).
fn check_writable(pml4: u64, addr: u64, len: u64) -> Result<(), ErrorCode> {
    if len == 0 {
        return Ok(());
    }
    let mut va = addr & !0xFFF;
    let end = addr.checked_add(len).ok_or(ErrorCode::InvalidArgument)?;
    if end > memory::USER_END {
        return Err(ErrorCode::InvalidArgument);
    }
    while va < end {
        let pte = memory::user_page(pml4, va).ok_or(ErrorCode::InvalidArgument)?;
        if pte & memory::flags::WRITABLE == 0 {
            return Err(ErrorCode::InvalidArgument);
        }
        va += 4096;
    }
    Ok(())
}
