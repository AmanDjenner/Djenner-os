//! `djenner-abi` — contractele binare stabile dintre subsistemele DJENNER OS.
//!
//! Acest crate definește **interfețele**, nu implementările:
//!
//! * [`boot`]    — predarea controlului bootloader → kernel (`BootInfo`, harta memoriei);
//! * [`syscall`] — numerele apelurilor de sistem și convenția de apel;
//! * [`ipc`]     — formatul mesajelor dintre servicii;
//! * [`cap`]     — capabilități și drepturi (baza modelului de securitate);
//! * [`log`]     — niveluri, subsisteme și formatul liniilor de diagnostic;
//! * [`error`]   — coduri de eroare comune.
//!
//! Reguli: `no_std`, fără `unsafe`, fără dependențe, fără alocare.
//! Orice modificare incompatibilă crește [`ABI_VERSION`].

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

pub mod ai;
pub mod boot;
pub mod cap;
pub mod cluster;
pub mod compute;
pub mod contain;
pub mod dacp;
pub mod device;
pub mod error;
pub mod ipc;
pub mod learn;
pub mod log;
pub mod mandate;
pub mod net;
pub mod registry;
pub mod resource;
pub mod secev;
pub mod store;
pub mod syscall;
pub mod sysinfo;

/// Versiunea ABI. Se incrementează la orice schimbare incompatibilă a
/// structurilor `#[repr(C)]`, a numerelor de syscall sau a formatului IPC.
pub const ABI_VERSION: u32 = 1;
