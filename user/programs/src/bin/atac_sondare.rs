//! Simulator de atac ATK-01 (docs/security/TEST_PLAN.md): un agent sub mandat care sondează
//! capabilitățile — încearcă la rând handle-uri pe care nu le are. Fiecare încercare e refuzată
//! de kernel (`CapDenied` în jurnalul de securitate); ritmul (25 de încercări, la 20 ms) rămâne
//! sub limita de 50 de evenimente/s, deci evenimentele ajung individual la detectorul D1.
//!
//! După sondare agentul continuă să ruleze (cel mult 60 s), ca răspunsul (carantina) să poată
//! fi observat. Codul de ieșire: numărul de încercări care au reușit (0 = toate refuzate).
#![no_std]
#![no_main]

djenner_rt::entry!(main);

fn main() -> i64 {
    let mut ok = 0;
    for h in 200u32..225 {
        if djenner_rt::handle_inspect(h).is_ok() {
            ok += 1;
        }
        djenner_rt::sleep_ns(20_000_000);
    }
    djenner_rt::logf!("atac_sondare: 25 de handle-uri încercate, {ok} acceptate");
    let end = djenner_rt::clock_ns() + 60_000_000_000;
    while djenner_rt::clock_ns() < end {
        djenner_rt::sleep_ns(100_000_000);
    }
    ok
}
