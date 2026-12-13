#!/usr/bin/env bash
# Verificările T1 + T2 + T4 (docs/TESTING.md). Rulează în Docker, CI sau Git Bash.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

echo "== format =="
cargo fmt --all -- --check
echo "== clippy =="
cargo clippy --workspace --all-targets -- -D warnings
echo "== teste pe host =="
cargo test --workspace
echo "== build cross (no_std) =="
cargo build -p djenner-abi --target x86_64-unknown-none
cargo build -p djenner-mm --target x86_64-unknown-none
cargo build -p djenner-store --target x86_64-unknown-none
cargo build -p djenner-compute --target x86_64-unknown-none
cargo build -p djenner-abi --target x86_64-unknown-uefi
echo "== bootloader UEFI =="
(cd boot && cargo fmt -- --check && cargo clippy --release -- -D warnings && cargo build --release)
echo "== programe spațiu utilizator =="
(cd user && cargo fmt --all -- --check && cargo clippy --release --workspace -- -D warnings && cargo build --release)
echo "== kernel =="
(cd kernel && cargo fmt -- --check && cargo clippy --release -- -D warnings \
  && cargo clippy --release --features qemu-exit,hold-screen -- -D warnings && cargo build --release)
echo "REZULTAT: toate verificările au trecut"
