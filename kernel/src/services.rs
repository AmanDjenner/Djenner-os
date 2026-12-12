//! Serviciile de bază ale v0.1: `log` și `monitor`.
//!
//! Fiecare serviciu rulează ca task separat și comunică doar prin IPC, pe un
//! canal propriu. Răspunsurile sunt text în limba română, ca administratorul
//! să poată citi direct ce face sistemul. În v0.1 serviciile sunt fire ale
//! kernelului; din v0.2 se mută în spațiul utilizator, cu același protocol.

use crate::sync::SpinLock;
use crate::{apic, cap, ipc, klog, memory, scheduler, time};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use djenner_abi::cap::{Handle, Rights};
use djenner_abi::error::ErrorCode;
use djenner_abi::ipc::{MessageFlags, MessageHeader, PAYLOAD_MAX, label};

/// `log`: scrie payload-ul (text UTF-8) în jurnalul sistemului.
pub const LOG_WRITE: u32 = label::SERVICE_BASE + 1;

struct Service {
    name: &'static str,
    entry: fn(),
    /// Capătul serverului, în spațiul task-ului serviciului (0 = încă nepublicat).
    server_end: AtomicU32,
}

static SERVICES: [Service; 2] = [
    Service {
        name: "log",
        entry: log_service,
        server_end: AtomicU32::new(0),
    },
    Service {
        name: "monitor",
        entry: monitor_service,
        server_end: AtomicU32::new(0),
    },
];

/// Capetele client, în spațiul firului kernelului (task 0).
static CLIENTS: SpinLock<Vec<(&'static str, Handle)>> = SpinLock::new(Vec::new());
static LOG_LINES: AtomicU64 = AtomicU64::new(0);

/// Pornește toate serviciile.
pub fn start() -> Result<(), ErrorCode> {
    for s in &SERVICES {
        let (client, server) = ipc::channel_create();
        let id = scheduler::spawn(s.name, s.entry)?;
        let moved = cap::transfer(server, id)?;
        s.server_end.store(moved.raw(), Ordering::Release);
        CLIENTS.lock().push((s.name, client));
    }
    Ok(())
}

/// Un handle client (SEND|RECV, fără GRANT) către serviciul `name`.
pub fn connect(name: &str) -> Result<Handle, ErrorCode> {
    let h = CLIENTS
        .lock()
        .iter()
        .find(|(n, _)| *n == name)
        .map(|&(_, h)| h)
        .ok_or(ErrorCode::NotFound)?;
    ipc::derive(h, Rights::SEND | Rights::RECV)
}

/// Trimite o cerere și așteaptă răspunsul; întoarce antetul și textul.
pub fn call(h: Handle, lbl: u32, payload: &[u8]) -> Result<(MessageHeader, String), ErrorCode> {
    ipc::send(h, lbl, MessageFlags::NONE, payload)?;
    let mut buf = alloc::vec![0u8; PAYLOAD_MAX];
    let m = ipc::recv(h, &mut buf)?;
    let text = String::from_utf8_lossy(&buf[..m.payload_len as usize]).into_owned();
    Ok((m, text))
}

fn own_handle(index: usize) -> Handle {
    loop {
        if let Some(h) = Handle::new(SERVICES[index].server_end.load(Ordering::Acquire)) {
            return h;
        }
        scheduler::yield_now();
    }
}

/// Bucla comună: primește cereri, tratează PING aici, restul prin `handle`.
fn serve(index: usize, handle: fn(&MessageHeader, &[u8], &mut String) -> Result<(), &'static str>) {
    let name = SERVICES[index].name;
    let h = own_handle(index);
    klog!(
        Info,
        Services,
        "serviciul „{name}” pornit (task {})",
        scheduler::current_id()
    );
    let mut buf = alloc::vec![0u8; PAYLOAD_MAX];
    let mut reply = String::new();
    while let Ok(m) = ipc::recv(h, &mut buf) {
        reply.clear();
        let result = match m.label {
            label::PING => {
                reply.push_str("pong");
                Ok(())
            }
            label::SHUTDOWN => break,
            _ => handle(&m, &buf[..m.payload_len as usize], &mut reply),
        };
        let flags = match result {
            Ok(()) => MessageFlags::REPLY,
            Err(why) => {
                reply.clear();
                reply.push_str(why);
                MessageFlags::from_bits(MessageFlags::REPLY.bits() | MessageFlags::ERROR.bits())
                    .expect("flaguri cunoscute")
            }
        };
        if m.flags.contains(MessageFlags::ONEWAY) {
            continue;
        }
        if ipc::send(h, m.label, flags, reply.as_bytes()).is_err() {
            break;
        }
    }
    klog!(Info, Services, "serviciul „{name}” s-a oprit");
}

fn log_service() {
    serve(0, |m, payload, reply| match m.label {
        LOG_WRITE => {
            let text = core::str::from_utf8(payload).map_err(|_| "textul nu este UTF-8 valid")?;
            klog!(Info, Services, "[log, de la task {}] {}", m.sender, text);
            let n = LOG_LINES.fetch_add(1, Ordering::Relaxed) + 1;
            let _ = write!(reply, "scris (linia {n})");
            Ok(())
        }
        label::STATUS => {
            let _ = write!(
                reply,
                "log: activ, {} linii scrise prin IPC",
                LOG_LINES.load(Ordering::Relaxed)
            );
            Ok(())
        }
        _ => Err("etichetă necunoscută pentru serviciul log"),
    });
}

fn monitor_service() {
    serve(1, |m, _, reply| match m.label {
        label::STATUS => {
            let up = time::uptime_ns();
            let (frames_free, _) = memory::frame_stats();
            let (heap_free, heap_total) = memory::heap_stats();
            let tasks = scheduler::list();
            let _ = write!(
                reply,
                "monitor: funcționez de {}.{:03} s; {} tick-uri timer; {} comutări de context; \
                 memorie liberă {} MiB; heap liber {} / {} KiB; {} task-uri:",
                up / 1_000_000_000,
                up / 1_000_000 % 1000,
                apic::ticks(),
                scheduler::switches(),
                frames_free as u64 * 4096 / (1024 * 1024),
                heap_free / 1024,
                heap_total / 1024,
                tasks.len()
            );
            for (id, name, state) in tasks {
                let _ = write!(reply, " {id}:{name}({})", state.label_ro());
            }
            Ok(())
        }
        _ => Err("etichetă necunoscută pentru serviciul monitor"),
    });
}
