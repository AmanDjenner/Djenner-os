//! Apeluri de sistem invalide: fiecare trebuie refuzat cu codul corect, fără
//! să afecteze kernelul. Codul de ieșire = numărul primului caz greșit (0 = toate corecte).
#![no_std]
#![no_main]

use djenner_rt::abi::error::ErrorCode;
use djenner_rt::abi::syscall::Syscall;
use djenner_rt::raw_syscall;

djenner_rt::entry!(main);

fn err(r: (u64, u64)) -> Option<ErrorCode> {
    ErrorCode::from_raw(r.0 as u32)
}

fn main() -> i64 {
    let log = Syscall::Log.number();
    let cases: [(u64, [u64; 6], ErrorCode); 9] = [
        (0x99, [0; 6], ErrorCode::Unsupported),
        // pointer în memoria kernelului
        (
            log,
            [3, 7, 0xFFFF_FFFF_8000_0000, 16, 0, 0],
            ErrorCode::InvalidArgument,
        ),
        // pointer nemapat în spațiul utilizator
        (
            log,
            [3, 7, 0x0000_5000_0000_0000, 16, 0, 0],
            ErrorCode::InvalidArgument,
        ),
        // lungime care trece peste capătul spațiului utilizator
        (
            log,
            [3, 7, 0x0000_7FFF_FFFF_F000, 0x10_0000, 0, 0],
            ErrorCode::InvalidArgument,
        ),
        // nivel de jurnal inexistent
        (
            log,
            [77, 7, main as *const () as u64, 4, 0, 0],
            ErrorCode::InvalidArgument,
        ),
        (
            Syscall::HandleClose.number(),
            [77, 0, 0, 0, 0, 0],
            ErrorCode::InvalidHandle,
        ),
        (
            Syscall::HandleInspect.number(),
            [0, 0, 0, 0, 0, 0],
            ErrorCode::InvalidHandle,
        ),
        (
            Syscall::MemoryMap.number(),
            [0, 0, 1, 0, 0, 0],
            ErrorCode::InvalidArgument,
        ),
        // eliberarea paginilor de cod nu este permisă
        (
            Syscall::MemoryUnmap.number(),
            [0x40_0000, 4096, 0, 0, 0, 0],
            ErrorCode::InvalidArgument,
        ),
    ];
    for (i, (n, args, want)) in cases.iter().enumerate() {
        let got = err(raw_syscall(*n, *args));
        if got != Some(*want) {
            djenner_rt::logf!("cazul {i}: așteptam {:?}, am primit {:?}", want, got);
            return i as i64 + 1;
        }
    }
    djenner_rt::log("toate apelurile invalide au fost refuzate corect");
    0
}
