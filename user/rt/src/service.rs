//! Bucla comună a serviciilor: primesc cereri pe handle-ul de ascultare (1),
//! răspund pe capătul de răspuns atașat de kernel (`ChannelCall`).

use crate::{Handle, Text, handle_close, recv, send};
use djenner_abi::ipc::{MESSAGE_MAX, MessageFlags, MessageHeader, label};

/// Rezultatul tratării unei cereri: textul răspunsului sau o explicație de eroare.
pub type Reply = Result<(), &'static str>;

/// Servește cereri pentru totdeauna. `handle(header, payload, răspuns)`.
pub fn serve(
    listen: Handle,
    mut handle: impl FnMut(&MessageHeader, &[u8], &mut Text<1024>) -> Reply,
) -> ! {
    let mut buf = [0u8; MESSAGE_MAX];
    let mut reply = Text::<1024>::new();
    loop {
        let Ok(m) = recv(listen, &mut buf) else {
            crate::log("canalul de ascultare s-a închis; serviciul se oprește");
            crate::exit(1);
        };
        let n = m.header.cap_count as usize;
        let reply_to =
            (m.header.flags.contains(MessageFlags::CALL) && n > 0).then(|| m.caps[n - 1]);
        // Capabilitățile care nu sunt capătul de răspuns nu sunt folosite: le închidem.
        for &c in &m.caps[..n.saturating_sub(usize::from(reply_to.is_some()))] {
            let _ = handle_close(c);
        }
        reply.clear();
        let result = match m.header.label {
            label::PING => {
                let _ = core::fmt::Write::write_str(&mut reply, "pong");
                Ok(())
            }
            _ => handle(&m.header, m.payload(&buf), &mut reply),
        };
        if let Some(r) = reply_to {
            let (flags, text) = match result {
                Ok(()) => (MessageFlags::REPLY, reply.as_str()),
                Err(why) => (MessageFlags::REPLY.with(MessageFlags::ERROR), why),
            };
            let _ = send(r, m.header.label, flags, text.as_bytes(), &[]);
            let _ = handle_close(r);
        }
    }
}
