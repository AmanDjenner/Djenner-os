//! Sub-agent al lui `agent_demo`: rulează sub același mandat, doarme și dă semn
//! de viață la 10 s. Arată că pauza și oprirea acționează asupra întregului grup.
#![no_std]
#![no_main]

djenner_rt::entry!(main);

fn main() -> i64 {
    djenner_rt::log("sub-agent: pornit sub mandatul agentului părinte");
    let mut n: u64 = 0;
    loop {
        djenner_rt::sleep_ns(1_000_000_000);
        n += 1;
        if n.is_multiple_of(10) {
            djenner_rt::logf!("sub-agent: încă lucrez ({n} s)");
        }
    }
}
