//! Testele interne ale kernelului (T3), rulate la fiecare pornire.
//! Rezultatul decide codul de ieșire din QEMU când feature-ul `qemu-exit` e activ.

use crate::klog;
use djenner_abi::boot::BootInfo;

pub type TestFn = fn(&'static BootInfo) -> Result<(), &'static str>;

pub struct Test {
    pub id: &'static str,
    pub name: &'static str,
    pub run: TestFn,
}

/// Rulează testele și întoarce `true` dacă toate trec.
pub fn run_all(info: &'static BootInfo, tests: &[Test]) -> bool {
    klog!(Info, Services, "rulez {} teste interne", tests.len());
    let mut failed = 0;
    for t in tests {
        match (t.run)(info) {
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
