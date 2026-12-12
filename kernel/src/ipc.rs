//! Canale IPC cu mesaje (antet djenner-abi + payload), cozi fixe de 64 de
//! mesaje și blocare la coadă goală/plină. Proiect: docs/kernel/IPC_DESIGN.md.
//!
//! În v0.1 transferul capabilităților în mesaje nu este încă implementat
//! (`cap_count > 0` → `Unsupported`); capabilitățile se transferă cu
//! `cap::transfer`.

use crate::cap::{self, Cap};
use crate::scheduler::{self, TaskId};
use crate::sync::SpinLock;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use djenner_abi::cap::{Handle, ObjectKind, Rights};
use djenner_abi::error::ErrorCode;
use djenner_abi::ipc::{MessageFlags, MessageHeader, PAYLOAD_MAX};

pub const QUEUE_CAPACITY: usize = 64;

struct Message {
    header: MessageHeader,
    payload: Vec<u8>,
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

fn endpoint(refs: usize, peer: usize) -> Endpoint {
    Endpoint {
        peer,
        queue: VecDeque::new(),
        refs,
        closed: false,
        waiting_receiver: None,
        waiting_senders: Vec::new(),
    }
}

/// Creează un canal; întoarce cele două capete în spațiul task-ului curent,
/// fiecare cu drepturile `SEND | RECV | GRANT`.
pub fn channel_create() -> (Handle, Handle) {
    let (a, b) = {
        let mut eps = ENDPOINTS.lock();
        let a = eps.len();
        eps.push(Some(endpoint(1, a + 1)));
        eps.push(Some(endpoint(1, a)));
        (a, a + 1)
    };
    let rights = Rights::SEND | Rights::RECV | Rights::GRANT;
    let ha = cap::insert(Cap {
        kind: ObjectKind::Channel,
        object: a as u64,
        rights,
    });
    let hb = cap::insert(Cap {
        kind: ObjectKind::Channel,
        object: b as u64,
        rights,
    });
    (ha, hb)
}

/// Un handle nou către același capăt, cu drepturi restrânse la `mask`.
pub fn derive(h: Handle, mask: Rights) -> Result<Handle, ErrorCode> {
    cap::check(h, ObjectKind::Channel, Rights::NONE)?;
    let (c, nh) = cap::derive(h, mask)?;
    if let Some(Some(ep)) = ENDPOINTS.lock().get_mut(c.object as usize) {
        ep.refs += 1;
    }
    Ok(nh)
}

/// Închide handle-ul. Când ultimul handle al unui capăt dispare, celălalt capăt
/// primește `ChannelClosed`.
pub fn close(h: Handle) -> Result<(), ErrorCode> {
    cap::check(h, ObjectKind::Channel, Rights::NONE)?;
    let c = cap::remove(h)?;
    let mut eps = ENDPOINTS.lock();
    let idx = c.object as usize;
    let (peer, last) = match eps.get_mut(idx) {
        Some(Some(ep)) => {
            ep.refs -= 1;
            (ep.peer, ep.refs == 0)
        }
        _ => return Ok(()),
    };
    if !last {
        return Ok(());
    }
    let mut to_wake = Vec::new();
    if let Some(Some(p)) = eps.get_mut(peer) {
        p.closed = true;
        to_wake.extend(p.waiting_receiver.take());
        to_wake.append(&mut p.waiting_senders);
    }
    let peer_gone = eps
        .get(peer)
        .is_some_and(|p| p.as_ref().is_some_and(|p| p.refs == 0));
    eps[idx] = None;
    if peer_gone {
        eps[peer] = None;
    }
    drop(eps);
    for t in to_wake {
        scheduler::wake(t);
    }
    Ok(())
}

/// Trimite un mesaj prin capătul `h`; blochează cât timp coada celuilalt capăt e plină.
pub fn send(h: Handle, label: u32, flags: MessageFlags, payload: &[u8]) -> Result<(), ErrorCode> {
    let c = cap::check(h, ObjectKind::Channel, Rights::SEND)?;
    if payload.len() > PAYLOAD_MAX {
        return Err(ErrorCode::MessageTooLarge);
    }
    let me = scheduler::current_id();
    let header = MessageHeader {
        label,
        flags,
        cap_count: 0,
        payload_len: payload.len() as u32,
        sender: me as u32,
    };
    header.validate()?;
    let mut msg = Some(Message {
        header,
        payload: payload.to_vec(),
    });
    loop {
        let mut eps = ENDPOINTS.lock();
        let mine = eps[c.object as usize]
            .as_ref()
            .ok_or(ErrorCode::ChannelClosed)?;
        if mine.closed {
            return Err(ErrorCode::ChannelClosed);
        }
        let peer = mine.peer;
        let dst = eps[peer].as_mut().ok_or(ErrorCode::ChannelClosed)?;
        if dst.queue.len() < QUEUE_CAPACITY {
            dst.queue
                .push_back(msg.take().expect("mesajul se trimite o dată"));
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

/// Primește următorul mesaj de pe capătul `h` în `buf`; blochează cât timp coada e goală.
/// Întoarce antetul; payload-ul ocupă `buf[..header.payload_len]`.
pub fn recv(h: Handle, buf: &mut [u8]) -> Result<MessageHeader, ErrorCode> {
    let c = cap::check(h, ObjectKind::Channel, Rights::RECV)?;
    let me = scheduler::current_id();
    loop {
        let mut eps = ENDPOINTS.lock();
        let ep = eps[c.object as usize]
            .as_mut()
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
            return Ok(m.header);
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
