//! `djenner-sec` — fundația Cyber Defense Engine (ADR-0012), comună kernelului și serviciilor:
//!
//! * [`chain`]    — lanțul SHA-256 al jurnalului de securitate (`SecRecord`), sigilii, verificare;
//! * [`rules`]    — detectoarele deterministe (fără AI), pe ferestre de timp;
//! * [`incident`] — incidentele, scorul de risc și politica de răspuns (doar reversibil automat);
//! * [`ledger`]   — registrul persistent al stării incidentelor (închideri, fals pozitive);
//! * [`profile`]  — detecția comportamentală pe profiluri (tip de agent, proces), D16 și D17.
//!
//! `no_std` + `alloc`, testat pe host (T1).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod chain;
pub mod incident;
pub mod ledger;
pub mod profile;
pub mod rules;
