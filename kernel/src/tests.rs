//! Testele interne ale kernelului (T3), rulate la fiecare pornire.
//! Rezultatul decide codul de ieșire din QEMU când feature-ul `qemu-exit` e activ.

use crate::klog;
use crate::sync::SpinLock;
use alloc::vec::Vec;
use djenner_abi::boot::BootInfo;

pub type TestFn = fn(&'static BootInfo) -> Result<(), &'static str>;

pub struct Test {
    pub id: &'static str,
    pub name: &'static str,
    pub run: TestFn,
}

static RESULTS: SpinLock<Vec<(&'static str, &'static str, bool)>> = SpinLock::new(Vec::new());

/// Rezultatele ultimei rulări: (id, nume, a trecut).
pub fn results() -> Vec<(&'static str, &'static str, bool)> {
    RESULTS.lock().clone()
}

/// Rulează testele și întoarce `true` dacă toate trec.
pub fn run_all(info: &'static BootInfo, groups: &[&[Test]]) -> bool {
    let tests: alloc::vec::Vec<&Test> = groups.iter().flat_map(|g| g.iter()).collect();
    klog!(Info, Services, "rulez {} teste interne", tests.len());
    let mut failed = 0;
    for t in &tests {
        let r = (t.run)(info);
        RESULTS.lock().push((t.id, t.name, r.is_ok()));
        match r {
            Ok(()) => klog!(Info, Services, "TEST {} trece: {}", t.id, t.name),
            Err(why) => {
                failed += 1;
                klog!(
                    Error,
                    Services,
                    "TEST {} EȘUEAZĂ: {} — {}",
                    t.id,
                    t.name,
                    why
                );
            }
        }
    }
    if failed == 0 {
        klog!(Info, Services, "toate cele {} teste trec", tests.len());
    } else {
        klog!(
            Error,
            Services,
            "{failed} din {} teste eșuează",
            tests.len()
        );
    }
    failed == 0
}
