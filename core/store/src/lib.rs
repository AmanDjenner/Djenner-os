//! Stocarea DJENNER OS (ADR-0013): sistemul de fișiere **DJFS** și **lanțul de hash-uri** al
//! jurnalului persistent. Fără `std`; dispozitivul de blocuri e o trăsătură, deci totul se
//! testează pe host cu un disc în memorie.
#![no_std]

extern crate alloc;

pub mod chain;
pub mod crc;
pub mod fs;

pub use fs::{BLOCK, BlockDevice, Fs, FsError, MemDisk, Probe};
