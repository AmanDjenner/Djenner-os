//! Backend-ul CPU nativ (ADR-0015 §2): nuclee de calcul **întregi** pentru inferență
//! cuantizată (int8 × int8 → i32), fără virgulă mobilă.
//!
//! De ce întregi: programele din inelul 3 sunt compilate fără SSE, iar kernelul nu salvează
//! starea FPU/SSE la comutarea task-urilor. Instrucțiunile SIMD cer întâi un ADR de kernel
//! (salvarea contextului FPU). **Nu există încă un model care să ruleze nativ**: furnizorul
//! [`NativeCpu`] răspunde `NotImplemented` la inferență și o spune explicit.

use crate::provider::{InferError, Inference, InferenceProvider, ProviderInfo};
use alloc::format;
use djenner_abi::compute::{AIRequest, BackendKind, BackendStatus, Location};

/// Lungimea maximă a unui produs scalar (acumulatorul i32 nu poate depăși: 128·128·65536 = 2³⁰).
pub const DOT_MAX: usize = 65536;

/// Produsul scalar int8 × int8 → i32.
pub fn dot_i8(a: &[i8], b: &[i8]) -> i32 {
    assert!(a.len() == b.len() && a.len() <= DOT_MAX);
    let mut acc = 0i32;
    // Patru acumulatori: mai puține dependențe între iterații (și pe CPU fără SIMD).
    let (mut s0, mut s1, mut s2, mut s3) = (0i32, 0i32, 0i32, 0i32);
    let chunks = a.len() / 4;
    for i in 0..chunks {
        let j = i * 4;
        s0 += i32::from(a[j]) * i32::from(b[j]);
        s1 += i32::from(a[j + 1]) * i32::from(b[j + 1]);
        s2 += i32::from(a[j + 2]) * i32::from(b[j + 2]);
        s3 += i32::from(a[j + 3]) * i32::from(b[j + 3]);
    }
    for j in chunks * 4..a.len() {
        acc += i32::from(a[j]) * i32::from(b[j]);
    }
    acc + s0 + s1 + s2 + s3
}

/// `out[r] = Σ w[r][c] · x[c]` — matricea `w` are `rows × cols` elemente, pe rânduri.
pub fn matvec_i8(w: &[i8], rows: usize, cols: usize, x: &[i8], out: &mut [i32]) {
    assert!(w.len() == rows * cols && x.len() == cols && out.len() == rows);
    for (r, o) in out.iter_mut().enumerate() {
        *o = dot_i8(&w[r * cols..(r + 1) * cols], x);
    }
}

/// Recuantizare: `round(acc · mult / 2^shift)`, saturat la i8 (scara în virgulă fixă).
pub fn requantize(acc: i32, mult: i32, shift: u32) -> i8 {
    let v = i64::from(acc) * i64::from(mult);
    let r = if shift == 0 {
        v
    } else {
        (v + (1i64 << (shift - 1))) >> shift
    };
    r.clamp(i64::from(i8::MIN), i64::from(i8::MAX)) as i8
}

/// ReLU pe acumulatori.
pub fn relu_i32(v: &mut [i32]) {
    for x in v {
        *x = (*x).max(0);
    }
}

/// Indicele valorii maxime (primul, la egalitate).
pub fn argmax_i32(v: &[i32]) -> Option<usize> {
    let mut best: Option<(usize, i32)> = None;
    for (i, &x) in v.iter().enumerate() {
        if best.is_none_or(|(_, b)| x > b) {
            best = Some((i, x));
        }
    }
    best.map(|(i, _)| i)
}

/// Generator determinist (LCG) pentru datele autotestului.
fn lcg(state: &mut u32) -> i8 {
    *state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
    (*state >> 24) as i8
}

/// Autotestul nucleelor: un strat 64×128 → ReLU → recuantizare → al doilea strat 16×64 →
/// argmax. Întoarce suma de control FNV-1a a tuturor rezultatelor intermediare. Valoarea
/// e fixată de testele pe host ([`SELF_TEST`]); aceeași valoare calculată în inelul 3
/// dovedește că nucleele funcționează corect pe DJENNER.
pub fn self_test() -> u64 {
    let mut s = 0x1234_5678u32;
    let mut w1 = [0i8; 64 * 128];
    let mut w2 = [0i8; 16 * 64];
    let mut x = [0i8; 128];
    for v in w1.iter_mut().chain(w2.iter_mut()).chain(x.iter_mut()) {
        *v = lcg(&mut s);
    }
    let mut h1 = [0i32; 64];
    matvec_i8(&w1, 64, 128, &x, &mut h1);
    relu_i32(&mut h1);
    let mut q = [0i8; 64];
    for (o, &a) in q.iter_mut().zip(h1.iter()) {
        *o = requantize(a, 3, 12);
    }
    let mut h2 = [0i32; 16];
    matvec_i8(&w2, 16, 64, &q, &mut h2);
    let top = argmax_i32(&h2).unwrap_or(0) as i32;
    let mut f = 0xcbf2_9ce4_8422_2325u64;
    for v in h1.iter().chain(h2.iter()).chain(core::iter::once(&top)) {
        for b in v.to_le_bytes() {
            f ^= u64::from(b);
            f = f.wrapping_mul(0x0100_0000_01b3);
        }
    }
    f
}

/// Valoarea corectă a [`self_test`] (verificată pe host față de o implementare de referință).
pub const SELF_TEST: u64 = 0x1fe9_3bb3_8861_c858;

/// Operații int8 (înmulțire + adunare) ale unui [`self_test`].
pub const SELF_TEST_OPS: u64 = 64 * 128 + 16 * 64;

/// Furnizorul CPU nativ: nucleele există și sunt verificate; un model nativ nu.
pub struct NativeCpu {
    /// Rezultatul autotestului rulat pe sistemul curent.
    pub self_test: u64,
}

impl InferenceProvider for NativeCpu {
    fn info(&self) -> ProviderInfo {
        let ok = self.self_test == SELF_TEST;
        ProviderInfo {
            kind: BackendKind::Cpu,
            status: BackendStatus::NotImplemented,
            verified: false,
            location: Location::Local,
            provider: "cpu-nativ".into(),
            node: "local".into(),
            detail: format!(
                "nuclee int8 {} (autotest {:016x}); niciun model nativ încărcat — inferența \
                 nativă nu este implementată",
                if ok { "verificate" } else { "GREȘITE" },
                self.self_test
            ),
        }
    }
    fn infer(&mut self, _: &AIRequest<'_>) -> Result<Inference, InferError> {
        Err(InferError::NotImplemented(
            "niciun model nativ încărcat (backend-ul CPU nativ are doar nucleele de calcul)".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dot_ref(a: &[i8], b: &[i8]) -> i64 {
        a.iter()
            .zip(b)
            .map(|(&x, &y)| i64::from(x) * i64::from(y))
            .sum()
    }

    #[test]
    fn produs_scalar_si_matvec_fata_de_referinta() {
        let mut s = 7u32;
        for len in [0usize, 1, 3, 4, 5, 63, 64, 1000] {
            let a: alloc::vec::Vec<i8> = (0..len).map(|_| lcg(&mut s)).collect();
            let b: alloc::vec::Vec<i8> = (0..len).map(|_| lcg(&mut s)).collect();
            assert_eq!(i64::from(dot_i8(&a, &b)), dot_ref(&a, &b), "lungimea {len}");
        }
        // Cazul extrem: acumulatorul nu depășește i32.
        let a = alloc::vec![i8::MIN; DOT_MAX];
        assert_eq!(i64::from(dot_i8(&a, &a)), 128 * 128 * DOT_MAX as i64);
        let w = [1i8, 2, 3, 4, 5, 6];
        let mut out = [0i32; 2];
        matvec_i8(&w, 2, 3, &[1, 0, -1], &mut out);
        assert_eq!(out, [-2, -2]);
    }

    #[test]
    fn recuantizare_relu_argmax() {
        assert_eq!(requantize(1000, 1, 3), 125); // 1000/8 = 125
        assert_eq!(requantize(1004, 1, 3), 126); // rotunjire
        assert_eq!(requantize(100_000, 1, 0), 127); // saturare
        assert_eq!(requantize(-100_000, 1, 4), -128);
        let mut v = [-5, 3, 0, 9, 9];
        relu_i32(&mut v);
        assert_eq!(v, [0, 3, 0, 9, 9]);
        assert_eq!(argmax_i32(&v), Some(3));
        assert_eq!(argmax_i32(&[]), None);
    }

    /// Aceeași rețea, calculată independent (i64, bucle naive, rotunjire separată).
    fn self_test_ref() -> u64 {
        let mut s = 0x1234_5678u32;
        let mut all = alloc::vec![0i8; 64 * 128 + 16 * 64 + 128];
        for v in all.iter_mut() {
            *v = lcg(&mut s);
        }
        let (w1, rest) = all.split_at(64 * 128);
        let (w2, x) = rest.split_at(16 * 64);
        let h1: alloc::vec::Vec<i64> = (0..64)
            .map(|r| dot_ref(&w1[r * 128..(r + 1) * 128], x).max(0))
            .collect();
        let q: alloc::vec::Vec<i8> = h1
            .iter()
            .map(|&a| ((a * 3 + 2048).div_euclid(4096)).clamp(-128, 127) as i8)
            .collect();
        let h2: alloc::vec::Vec<i64> = (0..16)
            .map(|r| dot_ref(&w2[r * 64..(r + 1) * 64], &q))
            .collect();
        let mut top = 0;
        for i in 1..16 {
            if h2[i] > h2[top] {
                top = i;
            }
        }
        let mut f = 0xcbf2_9ce4_8422_2325u64;
        for v in h1
            .iter()
            .chain(h2.iter())
            .chain(core::iter::once(&(top as i64)))
        {
            for b in (*v as i32).to_le_bytes() {
                f ^= u64::from(b);
                f = f.wrapping_mul(0x0100_0000_01b3);
            }
        }
        f
    }

    #[test]
    fn autotestul_are_valoarea_fixata() {
        assert_eq!(self_test_ref(), SELF_TEST, "referința independentă diferă");
        let v = self_test();
        assert_eq!(v, self_test(), "determinist");
        assert_eq!(
            v, SELF_TEST,
            "valoarea autotestului s-a schimbat: {v:#018x}"
        );
        let p = NativeCpu { self_test: v };
        let i = p.info();
        assert!(i.detail.contains("verificate") && !i.usable());
        assert!(NativeCpu { self_test: 1 }.info().detail.contains("GREȘITE"));
    }
}
