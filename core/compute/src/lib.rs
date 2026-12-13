//! Abstracția de calcul AI a DJENNER OS (ADR-0015).
//!
//! * [`provider`]: trăsătura `InferenceProvider` și `Router`-ul cu cădere pe CPU;
//! * [`cpu`]: backend-ul CPU nativ — nuclee de calcul întregi (int8 × int8 → i32), fără
//!   virgulă mobilă (programele din inelul 3 nu au SSE; kernelul nu salvează starea FPU);
//! * [`cluster`]: `ResourceManager` — registrul nodurilor și plasarea (cloud hibrid).
//!
//! Nimic de aici nu depinde de un motor anume (llama.cpp, vLLM): furnizorii implementează
//! trăsătura, iar agenții văd doar `AIRequest` / `AIResponse`.
#![no_std]

extern crate alloc;

pub mod cluster;
pub mod cpu;
pub mod provider;
