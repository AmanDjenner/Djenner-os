//! Runtime-ul minimal al programelor DJENNER OS (ring 3).
//!
//! Oferă punctul de intrare (`entry!`), handler-ul de panică și funcții sigure
//! peste apelurile de sistem din `djenner_abi::syscall`. Convenția de apel:
//! `rax` = număr, argumente în `rdi, rsi, rdx, r10, r8, r9`; la întoarcere
//! `rax` = 0 sau codul de eroare, `rdx` = valoarea.

#![no_std]

pub mod service;

use core::arch::asm;
use core::fmt;
pub mod heap;
pub use djenner_abi as abi;
use djenner_abi::error::ErrorCode;
use djenner_abi::ipc::{HEADER_SIZE, MAX_CAPS, MESSAGE_MAX, MessageFlags, MessageHeader};
use djenner_abi::log::{LogLevel, Subsystem};
use djenner_abi::mandate::{Domain, Mandate, Usage};
use djenner_abi::syscall::Syscall;
use djenner_abi::sysinfo::SystemStats;

/// Rezultatul unui apel de sistem.
pub type SysResult<T> = Result<T, ErrorCode>;

/// Un handle din spațiul de capabilități al procesului.
pub type Handle = u32;

/// Apel de sistem brut (folosit și de testele care trimit argumente invalide).
#[inline(always)]
pub fn raw_syscall(n: u64, a: [u64; 6]) -> (u64, u64) {
    let (rax, rdx): (u64, u64);
    // SAFETY: `syscall` intră în kernel, care validează toate argumentele;
    // instrucțiunea distruge doar `rcx` și `r11`, declarați mai jos.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") n => rax,
            in("rdi") a[0],
            in("rsi") a[1],
            inlateout("rdx") a[2] => rdx,
            in("r10") a[3],
            in("r8") a[4],
            in("r9") a[5],
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    (rax, rdx)
}

fn sys(call: Syscall, a: [u64; 6]) -> SysResult<u64> {
    let (rax, rdx) = raw_syscall(call.number(), a);
    if rax == 0 {
        Ok(rdx)
    } else {
        Err(ErrorCode::from_raw(rax as u32).unwrap_or(ErrorCode::Unsupported))
    }
}

/// Scrie o linie în jurnalul sistemului.
pub fn log_with(level: LogLevel, text: &str) {
    let _ = sys(
        Syscall::Log,
        [
            level as u64,
            Subsystem::Services as u64,
            text.as_ptr() as u64,
            text.len() as u64,
            0,
            0,
        ],
    );
}

/// Scrie o linie informativă în jurnal.
pub fn log(text: &str) {
    log_with(LogLevel::Info, text);
}

/// Termină procesul.
pub fn exit(code: i64) -> ! {
    let _ = sys(Syscall::Exit, [code as u64, 0, 0, 0, 0, 0]);
    loop {
        core::hint::spin_loop();
    }
}

/// Cedează procesorul.
pub fn yield_now() {
    let _ = sys(Syscall::Yield, [0; 6]);
}

/// Doarme cel puțin `ns` nanosecunde.
pub fn sleep_ns(ns: u64) {
    let _ = sys(Syscall::Sleep, [ns, 0, 0, 0, 0, 0]);
}

/// Nanosecunde de la pornire.
pub fn clock_ns() -> u64 {
    sys(Syscall::ClockMonotonic, [0; 6]).unwrap_or(0)
}

/// Mapează memorie anonimă, umplută cu zero. `hint` = 0 lasă kernelul să aleagă adresa.
pub fn memory_map(hint: u64, len: u64, writable: bool) -> SysResult<u64> {
    let rights = abi::cap::Rights::READ.bits()
        | if writable {
            abi::cap::Rights::WRITE.bits()
        } else {
            0
        };
    sys(Syscall::MemoryMap, [hint, len, u64::from(rights), 0, 0, 0])
}

/// Eliberează memorie mapată cu [`memory_map`].
pub fn memory_unmap(addr: u64, len: u64) -> SysResult<()> {
    sys(Syscall::MemoryUnmap, [addr, len, 0, 0, 0, 0]).map(|_| ())
}

/// Închide un handle.
pub fn handle_close(h: Handle) -> SysResult<()> {
    sys(Syscall::HandleClose, [u64::from(h), 0, 0, 0, 0, 0]).map(|_| ())
}

/// Tipul obiectului și drepturile unui handle: `(kind, rights)`.
pub fn handle_inspect(h: Handle) -> SysResult<(u32, u32)> {
    sys(Syscall::HandleInspect, [u64::from(h), 0, 0, 0, 0, 0]).map(|v| ((v >> 32) as u32, v as u32))
}

/// Un handle nou către același obiect, cu drepturi restrânse.
pub fn handle_restrict(h: Handle, mask: abi::cap::Rights) -> SysResult<Handle> {
    sys(
        Syscall::HandleRestrict,
        [u64::from(h), u64::from(mask.bits()), 0, 0, 0, 0],
    )
    .map(|v| v as Handle)
}

/// Retrage toate capabilitățile derivate din `h`.
pub fn handle_revoke(h: Handle) -> SysResult<()> {
    sys(Syscall::HandleRevoke, [u64::from(h), 0, 0, 0, 0, 0]).map(|_| ())
}

/// Creează un canal; întoarce cele două capete.
pub fn channel_create() -> SysResult<(Handle, Handle)> {
    sys(Syscall::ChannelCreate, [0; 6]).map(|v| (v as Handle, (v >> 32) as Handle))
}

fn encode(
    label: u32,
    flags: MessageFlags,
    payload: &[u8],
    buf: &mut [u8; MESSAGE_MAX],
) -> SysResult<usize> {
    let h = MessageHeader {
        label,
        flags,
        cap_count: 0,
        payload_len: payload.len() as u32,
        sender: 0,
    };
    buf[..HEADER_SIZE].copy_from_slice(&h.encode()?);
    buf[HEADER_SIZE..HEADER_SIZE + payload.len()].copy_from_slice(payload);
    Ok(HEADER_SIZE + payload.len())
}

/// Trimite un mesaj; capabilitățile din `caps` (cu drept `GRANT`) sunt mutate la destinatar.
pub fn send(
    h: Handle,
    label: u32,
    flags: MessageFlags,
    payload: &[u8],
    caps: &[Handle],
) -> SysResult<()> {
    let mut buf = [0u8; MESSAGE_MAX];
    let n = encode(label, flags, payload, &mut buf)?;
    sys(
        Syscall::ChannelSend,
        [
            u64::from(h),
            buf.as_ptr() as u64,
            n as u64,
            caps.as_ptr() as u64,
            caps.len() as u64,
            0,
        ],
    )
    .map(|_| ())
}

/// Un mesaj primit.
pub struct Received {
    /// Antetul (expeditorul este completat de kernel).
    pub header: MessageHeader,
    /// Capabilitățile primite (primele `header.cap_count`).
    pub caps: [Handle; MAX_CAPS],
}

impl Received {
    /// Payload-ul, din bufferul dat la primire.
    pub fn payload<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[HEADER_SIZE..HEADER_SIZE + self.header.payload_len as usize]
    }
}

/// Primește un mesaj (blocant) în `buf`.
pub fn recv(h: Handle, buf: &mut [u8; MESSAGE_MAX]) -> SysResult<Received> {
    let mut caps = [0 as Handle; MAX_CAPS];
    sys(
        Syscall::ChannelRecv,
        [
            u64::from(h),
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            caps.as_mut_ptr() as u64,
            0,
            0,
        ],
    )?;
    Ok(Received {
        header: MessageHeader::decode(buf)?,
        caps,
    })
}

/// Primește un mesaj, așteptând cel mult `timeout_ns`: `Ok(None)` la expirare.
pub fn recv_timeout(
    h: Handle,
    buf: &mut [u8; MESSAGE_MAX],
    timeout_ns: u64,
) -> SysResult<Option<Received>> {
    let mut caps = [0 as Handle; MAX_CAPS];
    match sys(
        Syscall::ChannelRecv,
        [
            u64::from(h),
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            caps.as_mut_ptr() as u64,
            djenner_abi::ipc::recv_flags::TIMEOUT,
            timeout_ns,
        ],
    ) {
        Ok(_) => Ok(Some(Received {
            header: MessageHeader::decode(buf)?,
            caps,
        })),
        Err(ErrorCode::Timeout) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Descrierea dispozitivului PCI al capabilității `Device` (ADR-0010).
pub fn device_info(dev: Handle) -> SysResult<djenner_abi::device::DeviceInfo> {
    let mut b = [0u8; djenner_abi::device::DeviceInfo::ENCODED_SIZE];
    sys(
        Syscall::DeviceInfo,
        [
            u64::from(dev),
            b.as_mut_ptr() as u64,
            b.len() as u64,
            0,
            0,
            0,
        ],
    )?;
    djenner_abi::device::DeviceInfo::decode(&b)
}

/// Citește 1, 2 sau 4 octeți din spațiul de configurare PCI.
pub fn device_config_read(dev: Handle, offset: u16, len: u8) -> SysResult<u32> {
    sys(
        Syscall::DeviceConfigRead,
        [u64::from(dev), u64::from(offset), u64::from(len), 0, 0, 0],
    )
    .map(|v| v as u32)
}

/// Mapează `len` octeți din BAR-ul `bar`, de la `offset` (multiplu de 4096).
pub fn device_map(dev: Handle, bar: u8, offset: u64, len: u64) -> SysResult<u64> {
    sys(
        Syscall::DeviceMap,
        [u64::from(dev), u64::from(bar), offset, len, 0, 0],
    )
}

/// O pagină pentru DMA: `(adresă virtuală, adresă fizică)`.
pub fn dma_alloc(dev: Handle) -> SysResult<(u64, u64)> {
    let mut phys = 0u64;
    let virt = sys(
        Syscall::DmaAlloc,
        [u64::from(dev), &raw mut phys as u64, 0, 0, 0, 0],
    )?;
    Ok((virt, phys))
}

/// Primește un mesaj fără să aștepte: `Ok(None)` dacă nu există niciunul.
pub fn try_recv(h: Handle, buf: &mut [u8; MESSAGE_MAX]) -> SysResult<Option<Received>> {
    let mut caps = [0 as Handle; MAX_CAPS];
    match sys(
        Syscall::ChannelRecv,
        [
            u64::from(h),
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            caps.as_mut_ptr() as u64,
            djenner_abi::ipc::recv_flags::NONBLOCK,
            0,
        ],
    ) {
        Ok(_) => Ok(Some(Received {
            header: MessageHeader::decode(buf)?,
            caps,
        })),
        Err(ErrorCode::WouldBlock) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Un mesaj de la administrator (comanda `spune` din consolă).
pub struct ChatMessage {
    reply_to: Option<Handle>,
    len: usize,
    buf: [u8; MESSAGE_MAX],
}

impl ChatMessage {
    /// Textul mesajului (UTF-8; ce nu e valid se ignoră).
    pub fn text(&self) -> &str {
        let p = &self.buf[HEADER_SIZE..HEADER_SIZE + self.len];
        match core::str::from_utf8(p) {
            Ok(s) => s,
            Err(e) => core::str::from_utf8(&p[..e.valid_up_to()]).unwrap_or(""),
        }
    }

    /// Trimite răspunsul și închide capătul de răspuns.
    pub fn answer(self, text: &str) -> SysResult<()> {
        let Some(r) = self.reply_to else {
            return Err(ErrorCode::InvalidArgument);
        };
        let n = text.len().min(djenner_abi::ipc::PAYLOAD_MAX);
        let mut cut = n;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        let res = send(
            r,
            djenner_abi::ipc::label::CHAT,
            MessageFlags::REPLY,
            &text.as_bytes()[..cut],
            &[],
        );
        let _ = handle_close(r);
        res
    }
}

/// Verifică (fără să aștepte) dacă administratorul a trimis un mesaj pe canalul
/// de conversație. `Err` înseamnă că agentul nu are canal (sau s-a închis).
pub fn chat_poll(chat: Handle) -> SysResult<Option<ChatMessage>> {
    let mut buf = [0u8; MESSAGE_MAX];
    let Some(m) = try_recv(chat, &mut buf)? else {
        return Ok(None);
    };
    let n = m.header.cap_count as usize;
    let call = m.header.flags.contains(MessageFlags::CALL) && n > 0;
    let reply_to = call.then(|| m.caps[n - 1]);
    for &c in &m.caps[..n.saturating_sub(usize::from(call))] {
        let _ = handle_close(c);
    }
    Ok(Some(ChatMessage {
        reply_to,
        len: m.header.payload_len as usize,
        buf,
    }))
}

/// Trimite o cerere și așteaptă răspunsul (RPC). Răspunsul ajunge în `reply`.
pub fn call(
    h: Handle,
    label: u32,
    payload: &[u8],
    reply: &mut [u8; MESSAGE_MAX],
) -> SysResult<MessageHeader> {
    let mut buf = [0u8; MESSAGE_MAX];
    let n = encode(label, MessageFlags::NONE, payload, &mut buf)?;
    sys(
        Syscall::ChannelCall,
        [
            u64::from(h),
            buf.as_ptr() as u64,
            n as u64,
            reply.as_mut_ptr() as u64,
            reply.len() as u64,
            0,
        ],
    )?;
    MessageHeader::decode(reply)
}

/// RPC asincron: trimite cererea și întoarce imediat handle-ul pe care va sosi răspunsul
/// (citit cu [`try_recv`] / [`recv_timeout`], apoi închis cu [`handle_close`]).
pub fn call_start(h: Handle, label: u32, payload: &[u8]) -> SysResult<Handle> {
    let mut buf = [0u8; MESSAGE_MAX];
    let n = encode(label, MessageFlags::NONE, payload, &mut buf)?;
    let r = sys(
        Syscall::ChannelCallStart,
        [u64::from(h), buf.as_ptr() as u64, n as u64, 0, 0, 0],
    )?;
    Handle::try_from(r).map_err(|_| ErrorCode::InvalidHandle)
}

/// Creează un proces din programul `name` al imaginii de boot.
pub fn process_create(
    factory: Handle,
    name: &str,
    caps: &[Handle],
    mandate: Option<&Mandate>,
) -> SysResult<Handle> {
    let enc = mandate.map(Mandate::encode);
    let mptr = enc.as_ref().map_or(0, |b| b.as_ptr() as u64);
    sys(
        Syscall::ProcessCreate,
        [
            u64::from(factory),
            name.as_ptr() as u64,
            name.len() as u64,
            caps.as_ptr() as u64,
            caps.len() as u64,
            mptr,
        ],
    )
    .map(|v| v as Handle)
}

/// Conectare la serviciul `name`.
pub fn service_connect(directory: Handle, name: &str) -> SysResult<Handle> {
    sys(
        Syscall::ServiceConnect,
        [
            u64::from(directory),
            name.as_ptr() as u64,
            name.len() as u64,
            0,
            0,
            0,
        ],
    )
    .map(|v| v as Handle)
}

/// Statisticile sistemului.
pub fn system_info(h: Handle) -> SysResult<SystemStats> {
    let mut buf = [0u8; SystemStats::SIZE];
    sys(
        Syscall::SystemInfo,
        [
            u64::from(h),
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            0,
            0,
            0,
        ],
    )?;
    SystemStats::decode(&buf).ok_or(ErrorCode::InvalidArgument)
}

/// Mărimea răspunsului `MandateQuery`: mandatul + consumul.
pub const MANDATE_QUERY_SIZE: usize = Mandate::QUERY_SIZE;

/// Mandatul procesului curent, așa cum îl vede kernelul (doar citire).
#[derive(Clone, Copy, Debug)]
pub struct MandateInfo {
    pub mandate: Mandate,
    pub usage: Usage,
    /// Administratorul a permis delegarea (sub-agenți).
    pub delegation: bool,
}

/// Citește mandatul procesului curent. Nu există niciun apel care să-l modifice.
pub fn mandate_query() -> SysResult<MandateInfo> {
    let mut b = [0u8; MANDATE_QUERY_SIZE];
    sys(
        Syscall::MandateQuery,
        [b.as_mut_ptr() as u64, b.len() as u64, 0, 0, 0, 0],
    )?;
    let m = Mandate::decode(&b).map_err(|_| ErrorCode::InvalidArgument)?;
    let o = Mandate::ENCODED_SIZE;
    let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let mut e = [0u8; 8];
    e.copy_from_slice(&b[o + 4..o + 12]);
    Ok(MandateInfo {
        mandate: m,
        usage: Usage {
            actions: u32_at(o),
            elapsed_s: u64::from_le_bytes(e),
            memory_mib: u32_at(o + 12),
            processes: u32_at(o + 16),
        },
        delegation: u32_at(o + 20) & Mandate::FLAG_DELEGATION != 0,
    })
}

/// Capabilitățile pe care kernelul le dă unui proces pornit sub mandat din
/// consolă (docs/kernel/SYSCALLS.md): 1 = directorul de servicii, apoi fabrica
/// de procese (doar dacă delegarea e permisă), apoi statisticile sistemului
/// (doar dacă domeniul „servicii” e în mandat).
#[derive(Clone, Copy, Debug)]
pub struct AgentCaps {
    pub directory: Handle,
    pub factory: Option<Handle>,
    pub sysinfo: Option<Handle>,
    /// Locul canalului de conversație cu administratorul. Îl primesc doar agenții
    /// porniți din consolă (`porneste … --mandat`); pentru ceilalți, [`chat_poll`]
    /// pe acest handle întoarce o eroare, iar agentul nu are conversație.
    pub chat: Handle,
}

/// Calculează handle-urile [`AgentCaps`] din mandat.
pub fn agent_caps(info: &MandateInfo) -> AgentCaps {
    let mut next = 2;
    let factory = info.delegation.then(|| {
        next += 1;
        next - 1
    });
    let sysinfo = info
        .mandate
        .scope
        .contains(Domain::Services)
        .then_some(next);
    AgentCaps {
        directory: 1,
        factory,
        sysinfo,
        chat: next + Handle::from(sysinfo.is_some()),
    }
}

/// Oprește un proces copil (handle-ul `Task` primit de la `process_create`).
/// Sub mandat este o acțiune ireversibilă: în regim standard, apelul așteaptă
/// decizia administratorului.
pub fn process_terminate(task: Handle) -> SysResult<()> {
    sys(Syscall::ProcessTerminate, [u64::from(task), 0, 0, 0, 0, 0]).map(|_| ())
}

/// Jurnalul de securitate (ADR-0012): înregistrările cu `seq > after` → `out` (multiplu de
/// 160 o); întoarce câte au fost copiate. Cere `AuditLog` cu `READ`.
pub fn sec_read(cap: Handle, after: u64, out: &mut [u8]) -> SysResult<usize> {
    sys(
        Syscall::SecRead,
        [
            u64::from(cap),
            after,
            out.as_mut_ptr() as u64,
            out.len() as u64,
            0,
            0,
        ],
    )
    .map(|n| n as usize)
}

/// Abonare: kernelul anunță pe canalul `channel` (handle cu `SEND`) înregistrările noi.
pub fn sec_subscribe(cap: Handle, channel: Handle) -> SysResult<()> {
    sys(
        Syscall::SecSubscribe,
        [u64::from(cap), u64::from(channel), 0, 0, 0, 0],
    )
    .map(|_| ())
}

/// O constatare în jurnalul de securitate (`AuditLog` cu `APPEND`); autorul îl pune kernelul.
pub fn sec_append(
    cap: Handle,
    kind: djenner_abi::secev::EventKind,
    severity: djenner_abi::secev::Severity,
    subject: u32,
    args: [u64; 3],
    text: &str,
) -> SysResult<u64> {
    let mut b = [0u8; djenner_abi::secev::APPEND_HEADER + 256];
    b[0..2].copy_from_slice(&(kind as u16).to_le_bytes());
    b[2] = severity as u8;
    b[4..8].copy_from_slice(&subject.to_le_bytes());
    for (i, a) in args.iter().enumerate() {
        b[8 + i * 8..16 + i * 8].copy_from_slice(&a.to_le_bytes());
    }
    let mut n = text.len().min(256);
    while !text.is_char_boundary(n) {
        n -= 1;
    }
    let h = djenner_abi::secev::APPEND_HEADER;
    b[h..h + n].copy_from_slice(&text.as_bytes()[..n]);
    sys(
        Syscall::SecAppend,
        [u64::from(cap), b.as_ptr() as u64, (h + n) as u64, 0, 0, 0],
    )
}

/// Sigiliul curent: (seq, capăt, pornire).
pub fn sec_checkpoint(cap: Handle) -> SysResult<(u64, [u8; 32], u64)> {
    let mut b = [0u8; djenner_abi::secev::CHECKPOINT_SIZE];
    sys(
        Syscall::SecCheckpoint,
        [u64::from(cap), b.as_mut_ptr() as u64, 0, 0, 0, 0],
    )?;
    let mut h = [0u8; 32];
    h.copy_from_slice(&b[8..40]);
    Ok((
        u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8])),
        h,
        u64::from_le_bytes(b[40..48].try_into().unwrap_or([0; 8])),
    ))
}

/// Izolare reversibilă (`Containment`): acțiunea [`djenner_abi::contain::Action`].
pub fn contain(cap: Handle, pid: u32, action: u64, incident: u64) -> SysResult<()> {
    sys(
        Syscall::Contain,
        [u64::from(cap), u64::from(pid), action, incident, 0, 0],
    )
    .map(|_| ())
}

/// Eliberarea din carantină.
pub fn contain_release(cap: Handle, pid: u32) -> SysResult<()> {
    sys(
        Syscall::ContainRelease,
        [u64::from(cap), u64::from(pid), 0, 0, 0, 0],
    )
    .map(|_| ())
}

/// Apel brut cu un număr arbitrar (pentru testele de securitate).
pub fn raw_call(number: u64) -> SysResult<u64> {
    let (rax, rdx) = raw_syscall(number, [0; 6]);
    if rax == 0 {
        Ok(rdx)
    } else {
        Err(ErrorCode::from_raw(rax as u32).unwrap_or(ErrorCode::InvalidArgument))
    }
}

/// Buffer de text de mărime fixă, pentru formatare fără alocare.
pub struct Text<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Text<N> {
    /// Buffer gol.
    pub const fn new() -> Self {
        Text {
            buf: [0; N],
            len: 0,
        }
    }

    /// Conținutul (textul este trunchiat la N octeți, la o limită de caracter).
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    /// Golește bufferul.
    pub fn clear(&mut self) {
        self.len = 0;
    }
}

impl<const N: usize> Default for Text<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Write for Text<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for ch in s.chars() {
            let mut tmp = [0u8; 4];
            let enc = ch.encode_utf8(&mut tmp).as_bytes();
            if self.len + enc.len() > N {
                return Err(fmt::Error);
            }
            self.buf[self.len..self.len + enc.len()].copy_from_slice(enc);
            self.len += enc.len();
        }
        Ok(())
    }
}

/// `logf!("x = {}", x)` — jurnal formatat, fără alocare.
#[macro_export]
macro_rules! logf {
    ($($arg:tt)*) => {{
        let mut t = $crate::Text::<512>::new();
        let _ = core::fmt::Write::write_fmt(&mut t, format_args!($($arg)*));
        $crate::log(t.as_str());
    }};
}

/// Definește punctul de intrare: `entry!(main)`, cu `fn main() -> i64`.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn _start() -> ! {
            let code: i64 = $main();
            $crate::exit(code)
        }
    };
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let mut t = Text::<512>::new();
    let _ = fmt::Write::write_fmt(&mut t, format_args!("panică în proces: {}", info.message()));
    log_with(LogLevel::Error, t.as_str());
    exit(-1)
}
