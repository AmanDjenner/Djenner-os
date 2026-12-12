# ADR-0001: Rust stable, targeturi bare-metal standard

* Stare: acceptat · Data: 2026-12-12

## Context
Kernelul trebuie scris în Rust. Multe tutoriale folosesc nightly (`build-std`,
`x86-interrupt` ABI), ceea ce face build-urile instabile.

## Decizie
* Folosim doar **Rust stable** (`rust-toolchain.toml`).
* Kernel: target `x86_64-unknown-none` (tier 2, `core`/`alloc` precompilate).
* Bootloader: target `x86_64-unknown-uefi` (tier 2).
* Stub-urile de întrerupere se scriu cu funcții `naked` + `asm!` (stabile din Rust 1.88), nu cu ABI-ul `x86-interrupt`.
* Codul comun (`core/abi`) este `no_std`, fără `unsafe` și fără dependențe, testat pe host.
* `kernel/` și `boot/` au workspace-uri Cargo proprii, fiecare cu targetul fixat în `.cargo/config.toml`.

## Consecințe
+ Build reproductibil, fără dependență de nightly.
− Puțin mai mult asm scris manual pentru intrarea în întreruperi.

## Verificare
`cargo build -p djenner-abi --target x86_64-unknown-none` și `--target x86_64-unknown-uefi`
au trecut cu rustc 1.100.1 (2026-12-12).
