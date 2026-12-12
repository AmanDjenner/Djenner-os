//! Canale IPC cu mesaje (antet djenner-abi + payload + până la 4 capabilități),
//! cozi fixe de 64 de mesaje și blocare la coadă goală/plină.
//! Proiect: docs/kernel/IPC_DESIGN.md.
//!
//! * Capabilitățile atașate cer `GRANT` și sunt **mutate** atomic odată cu
//!   mesajul; dacă trimiterea eșuează, rămân la emitent, cu aceleași handle-uri.
//! * `call` creează un canal de răspuns de unică folosință: capătul serverului
//!   (doar `SEND`) pleacă ultimul în mesaj, cu indicatorul `CALL`.

use crate::cap::{self, Cap};
use crate::scheduler::{self, TaskId};
use crate::sync::SpinLock;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use djenner_abi::cap::{Handle, ObjectKind, Rights};
use djenner_abi::error::ErrorCode;
use djenner_abi::ipc::{MAX_CAPS, MessageFlags, MessageHeader, PAYLOAD_MAX};

pub const QUEUE_CAPACITY: usize = 64;

struct Message {
    header: MessageHeader,
    payload: Vec<u8>,
    caps: Vec<Cap>,
}

struct Endpoint {
    peer: usize,
    /// Mesajele care așteaptă să fie primite pe acest capăt.
    queue: VecDeque<Message>,
    /// Câte capabilități indică acest capăt; la 0 capătul se închide.
    refs: usize,
    closed: bool,
    waiting_receiver: Option<TaskId>,
    waiting_senders: Vec<TaskId>,
}

static ENDPOINTS: SpinLock<Vec<Option<Endpoint>>> = SpinLock::new(Vec::new());

fn endpoint(peer: usize) -> Endpoint {
    Endpoint {
        peer,
        queue: VecDeque::new(),
        refs: 1,
        closed: false,
        waiting_receiver: None,
        waiting_senders: Vec::new(),
    }
}

fn create_pair() -> (usize, usize) {
    let mut eps = ENDPOINTS.lock();
    // Refolosim locurile libere, ca tabelul să nu crească la nesfârșit.
    let free: Vec<usize> = eps
        .iter()
        .enumerate()
        .filter(|(_, e)| e.is_none())
        .map(|(i, _)| i)
        .take(2)
        .collect();
    let (a, b) = match free[..] {
        [a, b] => (a, b),
        _ => {
            let a = eps.len();
            eps.push(None);
            eps.push(None);
            (a, a + 1)
        }
    };
    eps[a] = Some(endpoint(b));
    eps[b] = Some(endpoint(a));
    (a, b)
}

/// Creează un canal; întoarce cele două capete în spațiul task-ului curent,
/// fiecare cu drepturile `SEND | RECV | GRANT`.
pub fn channel_create() -> (Handle, Handle) {
    let (a, b) = create_pair();
    let rights = Rights::SEND | Rights::RECV | Rights::GRANT;
    let ha = cap::insert(Cap::new(ObjectKind::Channel, a as u64, rights));
    let hb = cap::insert(Cap::new(ObjectKind::Channel, b as u64, rights));
    (ha, hb)
}

fn add_ref(object: u64) {
    if let Some(Some(ep)) = ENDPOINTS.lock().get_mut(object as usize) {
        ep.refs += 1;
    }
}

/// Un handle nou către același capăt, cu drepturi restrânse la `mask`.
pub fn derive(h: Handle, mask: Rights) -> Result<Handle, ErrorCode> {
    cap::check(h, ObjectKind::Channel, Rights::NONE)?;
    let (c, nh) = cap::derive(h, mask)?;
    add_ref(c.object);
    Ok(nh)
}

/// Ca [`derive`], dar handle-ul nou ajunge în spațiul lui `to`.
pub fn derive_between(
    owner: TaskId,
    h: Handle,
    mask: Rights,
    to: TaskId,
) -> Result<Handle, ErrorCode> {
    let src = cap::get_in(owner, h)?;
    if src.kind != ObjectKind::Channel {
        return Err(ErrorCode::InvalidHandle);
    }
    let (c, nh) = cap::derive_between(owner, h, mask, to)?;
    add_ref(c.object);
    Ok(nh)
}

/// Eliberează referința unei capabilități scoase deja dintr-un spațiu. Când
/// ultima referință a unui capăt dispare, celălalt capăt primește `ChannelClosed`.
pub fn release(c: &Cap) {
    if c.kind != ObjectKind::Channel {
        return;
    }
    let mut eps = ENDPOINTS.lock();
    let idx = c.object as usize;
    let (peer, last) = match eps.get_mut(idx) {
        Some(Some(ep)) => {
            ep.refs = ep.refs.saturating_sub(1);
            (ep.peer, ep.refs == 0)
        }
        _ => return,
    };
    if !last {
        return;
    }
    let mut to_wake = Vec::new();
    if let Some(Some(p)) = eps.get_mut(peer) {
        p.closed = true;
        to_wake.extend(p.waiting_receiver.take());
        to_wake.append(&mut p.waiting_senders);
    }
    let mut orphans: Vec<Cap> = Vec::new();
    let dead = eps[idx].take().expect("verificat");
    orphans.extend(dead.queue.into_iter().flat_map(|m| m.caps));
    to_wake.extend(dead.waiting_senders);
    let peer_gone = eps
        .get(peer)
        .is_some_and(|p| p.as_ref().is_some_and(|p| p.refs == 0));
    if peer_gone && let Some(p) = eps[peer].take() {
        orphans.extend(p.queue.into_iter().flat_map(|m| m.caps));
    }
    drop(eps);
    for t in to_wake {
        scheduler::wake(t);
    }
    // Capabilitățile din mesajele neprimite nu se pierd: obiectele lor sunt eliberate.
    for o in orphans {
        release(&o);
    }
}

/// Închide handle-ul.
pub fn close(h: Handle) -> Result<(), ErrorCode> {
    cap::check(h, ObjectKind::Channel, Rights::NONE)?;
    let c = cap::remove(h)?;
    release(&c);
    Ok(())
}

/// Pune mesajul în coada capătului opus lui `src`; blochează cât timp e plină.
/// `take_caps` scoate capabilitățile din spațiul emitentului chiar în momentul
/// punerii în coadă (sub lacătul canalului), ca eșecul să nu le piardă.
fn enqueue(
    src: Cap,
    header: MessageHeader,
    payload: &[u8],
    mut take_caps: impl FnMut() -> Result<Vec<Cap>, ErrorCode>,
) -> Result<(), ErrorCode> {
    let me = scheduler::current_id();
    let mut payload = Some(payload.to_vec());
    loop {
        let mut eps = ENDPOINTS.lock();
        let mine = eps
            .get(src.object as usize)
            .and_then(Option::as_ref)
            .ok_or(ErrorCode::ChannelClosed)?;
        if mine.closed {
            return Err(ErrorCode::ChannelClosed);
        }
        let peer = mine.peer;
        let dst = eps
            .get_mut(peer)
            .and_then(Option::as_mut)
            .ok_or(ErrorCode::ChannelClosed)?;
        if dst.queue.len() < QUEUE_CAPACITY {
            let caps = take_caps()?;
            let header = MessageHeader {
                cap_count: caps.len() as u8,
                ..header
            };
            dst.queue.push_back(Message {
                header,
                payload: payload.take().expect("o dată"),
                caps,
            });
            let w = dst.waiting_receiver.take();
            drop(eps);
            if let Some(t) = w {
                scheduler::wake(t);
            }
            return Ok(());
        }
        dst.waiting_senders.push(me);
        scheduler::prepare_block();
        drop(eps);
        scheduler::yield_now();
    }
}

fn header_for(label: u32, flags: MessageFlags, payload: &[u8]) -> Result<MessageHeader, ErrorCode> {
    if payload.len() > PAYLOAD_MAX {
        return Err(ErrorCode::MessageTooLarge);
    }
    let h = MessageHeader {
        label,
        flags,
        cap_count: 0,
        payload_len: payload.len() as u32,
        sender: scheduler::current_id() as u32, // kernelul suprascrie expeditorul
    };
    h.validate()?;
    Ok(h)
}

/// Trimite un mesaj fără capabilități.
pub fn send(h: Handle, label: u32, flags: MessageFlags, payload: &[u8]) -> Result<(), ErrorCode> {
    send_caps(h, label, flags, payload, &[])
}

/// Trimite un mesaj cu capabilități atașate (mutate la destinatar).
pub fn send_caps(
    h: Handle,
    label: u32,
    flags: MessageFlags,
    payload: &[u8],
    handles: &[Handle],
) -> Result<(), ErrorCode> {
    let c = cap::check(h, ObjectKind::Channel, Rights::SEND)?;
    // Indicatorul CALL îl pune doar kernelul (prin `call`).
    let flags = MessageFlags::from_bits(flags.bits() & !MessageFlags::CALL.bits())
        .ok_or(ErrorCode::InvalidArgument)?;
    let header = header_for(label, flags, payload)?;
    if handles.len() > MAX_CAPS {
        return Err(ErrorCode::InvalidArgument);
    }
    for x in handles {
        if *x == h {
            return Err(ErrorCode::InvalidArgument);
        }
        if !cap::get(*x)?.rights.can_transfer() {
            return Err(ErrorCode::PermissionDenied);
        }
    }
    enqueue(c, header, payload, || cap::remove_many(handles))
}

fn recv_endpoint(idx: usize, buf: &mut [u8]) -> Result<(MessageHeader, Vec<Cap>), ErrorCode> {
    let me = scheduler::current_id();
    loop {
        let mut eps = ENDPOINTS.lock();
        let ep = eps
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(ErrorCode::ChannelClosed)?;
        if let Some(front) = ep.queue.front() {
            if front.payload.len() > buf.len() {
                return Err(ErrorCode::MessageTooLarge);
            }
            let m = ep.queue.pop_front().expect("verificat mai sus");
            let senders = core::mem::take(&mut ep.waiting_senders);
            drop(eps);
            buf[..m.payload.len()].copy_from_slice(&m.payload);
            for t in senders {
                scheduler::wake(t);
            }
            return Ok((m.header, m.caps));
        }
        if ep.closed {
            return Err(ErrorCode::ChannelClosed);
        }
        ep.waiting_receiver = Some(me);
        scheduler::prepare_block();
        drop(eps);
        scheduler::yield_now();
    }
}

/// Primește următorul mesaj de pe capătul `h` în `buf` (blocant). Capabilitățile
/// mesajului ajung în spațiul task-ului curent; întoarce antetul și handle-urile.
pub fn recv_caps(
    h: Handle,
    buf: &mut [u8],
    cap_room: usize,
) -> Result<(MessageHeader, Vec<Handle>), ErrorCode> {
    let c = cap::check(h, ObjectKind::Channel, Rights::RECV)?;
    let _ = cap_room.min(MAX_CAPS);
    let (header, caps) = recv_endpoint(c.object as usize, buf)?;
    let handles: Vec<Handle> = caps.into_iter().map(cap::insert).collect();
    Ok((
        MessageHeader {
            cap_count: handles.len() as u8,
            ..header
        },
        handles,
    ))
}

/// Primește un mesaj fără să aștepte capabilități (cele primite sunt închise).
pub fn recv(h: Handle, buf: &mut [u8]) -> Result<MessageHeader, ErrorCode> {
    let (header, handles) = recv_caps(h, buf, 0)?;
    for x in handles {
        let _ = close(x);
    }
    Ok(header)
}

/// RPC: trimite cererea pe `h` și așteaptă răspunsul pe un canal de unică
/// folosință. Răspunsul ajunge în `reply` (capabilitățile din răspuns sunt închise).
pub fn call(
    h: Handle,
    label: u32,
    payload: &[u8],
    reply: &mut [u8],
) -> Result<MessageHeader, ErrorCode> {
    let c = cap::check(h, ObjectKind::Channel, Rights::SEND)?;
    let header = header_for(label, MessageFlags::CALL, payload)?;
    let (mine, theirs) = create_pair();
    let reply_cap = Cap::new(ObjectKind::Channel, theirs as u64, Rights::SEND);
    let mut once = Some(reply_cap);
    let sent = enqueue(c, header, payload, || Ok(once.take().into_iter().collect()));
    let mine_cap = Cap::new(ObjectKind::Channel, mine as u64, Rights::RECV);
    if let Err(e) = sent {
        if let Some(rc) = once {
            release(&rc);
        }
        release(&mine_cap);
        return Err(e);
    }
    let r = recv_endpoint(mine, reply);
    release(&mine_cap);
    let (h, caps) = r?;
    for x in caps {
        release(&x);
    }
    Ok(MessageHeader { cap_count: 0, ..h })
}
