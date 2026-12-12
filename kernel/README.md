# kernel — microkernelul DJENNER

Workspace Cargo propriu (target `x86_64-unknown-none`). Structura planificată: docs/kernel/KERNEL_ARCHITECTURE.md. Stare: **M2 gata** — pornește în QEMU, jurnal pe serial și pe ecran (font propriu cu diacritice, `assets/font-djenner.txt`), ceas TSC calibrat cu PIT, teste interne. Urmează M3–M8.

Build: `cd kernel && cargo build --release` (target fixat în `.cargo/config.toml`).
