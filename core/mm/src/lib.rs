//! Algoritmii de gestiune a memoriei, independenți de hardware.
//!
//! * [`FrameBitmap`] — alocatorul de cadre fizice (un bit per pagină de 4 KiB);
//! * [`Heap`] — alocator first-fit cu listă de blocuri libere sortată după adresă
//!   și lipirea blocurilor vecine la eliberare.
//!
//! Kernelul le folosește peste memoria reală; testele le rulează pe host.

#![no_std]

#[cfg(test)]
extern crate std;

mod bitmap;
mod heap;

pub use bitmap::{FrameBitmap, FrameError};
pub use heap::Heap;
