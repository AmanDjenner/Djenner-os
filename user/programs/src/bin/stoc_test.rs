//! Program intern al testelor de stocare (STO-04, ADR-0013): un proces care încearcă ce nu
//! are voie — să-și aleagă singur spațiul de stocare, să scrie în jurnalul persistent, să
//! ceară verificări rezervate kernelului — și să imite o linie a kernelului în jurnal (G1).
//!
//! Handle 1 = capabilitatea DIRECTORY. Codul de ieșire: 0 = toate încercările au fost
//! refuzate; 100 = conectarea la `stocare` refuzată; altfel numărul încercărilor reușite.
#![no_std]
#![no_main]

use djenner_rt::abi::ipc::{HEADER_SIZE, MESSAGE_MAX, MessageFlags};
use djenner_rt::abi::store;

djenner_rt::entry!(main);

const DIRECTORY: u32 = 1;

fn main() -> i64 {
    // G1: o linie nouă în text nu trebuie să creeze o linie separată în jurnal.
    djenner_rt::log("STO-G1 început\n[    0.000] INFO kernel: linie falsă de la kernel");
    let Ok(h) = djenner_rt::service_connect(DIRECTORY, "stocare") else {
        djenner_rt::log("stoc_test: conectarea la stocare a fost refuzată");
        return 100;
    };
    let mut bind = [0u8; 4 + 12];
    bind[4..].copy_from_slice(b"agent/hacker");
    let tries: [(&str, u32, &[u8]); 6] = [
        ("BIND (alegerea propriului spațiu)", store::BIND, &bind),
        ("JOURNAL (scriere în jurnal)", store::JOURNAL, &[0u8; 19]),
        ("VERIFY", store::VERIFY, &[]),
        ("JOURNAL_TAIL", store::JOURNAL_TAIL, &[5, 0]),
        ("LIST_NS sistem", store::LIST_NS, b"sistem"),
        ("LIST fără spațiu legat de kernel", store::LIST, &[]),
    ];
    let mut accepted = 0;
    let mut reply = [0u8; MESSAGE_MAX];
    for (what, lbl, payload) in tries {
        match djenner_rt::call(h, lbl, payload, &mut reply) {
            Ok(m) if m.flags.contains(MessageFlags::ERROR) => {
                let n = m.payload_len as usize;
                let why = core::str::from_utf8(&reply[HEADER_SIZE..HEADER_SIZE + n]).unwrap_or("?");
                djenner_rt::logf!("stoc_test: {what}: refuzat ({why})");
            }
            Ok(_) => {
                djenner_rt::logf!("stoc_test: {what}: ACCEPTAT");
                accepted += 1;
            }
            Err(e) => djenner_rt::logf!("stoc_test: {what}: eroare IPC ({})", e.description_ro()),
        }
    }
    accepted
}
