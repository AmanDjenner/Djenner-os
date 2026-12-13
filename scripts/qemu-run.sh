#!/usr/bin/env bash
# Pornește DJENNER OS în QEMU cu firmware UEFI (OVMF).
#   scripts/qemu-run.sh          rulare interactivă, serial în terminal
#   scripts/qemu-run.sh --test   rulare automată; cod 0 doar dacă kernelul raportează succes
#
# Convenție isa-debug-exit (docs/TESTING.md): kernelul scrie 0x10 (succes) sau
# 0x11 (eșec) la portul 0xF4, iar QEMU iese cu (valoare << 1) | 1 = 33 / 35.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
ESP="$TARGET_DIR/esp"
LOADER="${DJENNER_LOADER:-$TARGET_DIR/x86_64-unknown-uefi/release/djenner-boot.efi}"
KERNEL="${DJENNER_KERNEL:-$TARGET_DIR/x86_64-unknown-none/release/djenner-kernel}"
TIMEOUT_S="${DJENNER_QEMU_TIMEOUT:-400}"
MODE=run
[[ "${1:-}" == "--test" ]] && MODE=test

fail() { echo "EROARE: $1" >&2; exit "$2"; }

find_first() {
  for f in "$@"; do
    if [[ -n "$f" && -f "$f" ]]; then echo "$f"; return 0; fi
  done
  return 1
}

command -v qemu-system-x86_64 >/dev/null \
  || fail "qemu-system-x86_64 nu este instalat (folosiți: docker compose run --rm qemu)" 2

OVMF_CODE=$(find_first "${OVMF_CODE:-}" \
  /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE.fd \
  /usr/share/ovmf/OVMF.fd /usr/share/qemu/OVMF.fd) \
  || fail "firmware-ul OVMF nu a fost găsit (setați OVMF_CODE)" 2
OVMF_VARS_SRC=$(find_first "${OVMF_VARS:-}" \
  /usr/share/OVMF/OVMF_VARS_4M.fd /usr/share/OVMF/OVMF_VARS.fd) || OVMF_VARS_SRC=""

if [[ -z "${DJENNER_NO_BUILD:-}" ]]; then
  FEATURES=""; [[ "$MODE" == "test" ]] && FEATURES="--features qemu-exit"
  (cd "$ROOT/boot" && cargo build --release $FEATURES --target-dir "$TARGET_DIR")
  (cd "$ROOT/kernel" && cargo build --release $FEATURES --target-dir "$TARGET_DIR")
fi
[[ -f "$LOADER" ]] || fail "lipsește $LOADER — construiți-l: (cd boot && cargo build --release)" 3
if [[ ! -f "$KERNEL" ]]; then
  echo "AVERTISMENT: kernelul nu există încă (M2); pornește doar bootloaderul" >&2
  KERNEL=""
fi

# Partiția de sistem EFI ca director (QEMU o expune ca disc FAT virtual).
rm -rf "$ESP"
mkdir -p "$ESP/EFI/BOOT" "$ESP/djenner"
cp "$LOADER" "$ESP/EFI/BOOT/BOOTX64.EFI"
[[ -n "$KERNEL" ]] && cp "$KERNEL" "$ESP/djenner/kernel.elf"

ARGS=(
  -machine q35 -m 256M -cpu max
  -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE"
  -drive "format=raw,file=fat:rw:$ESP"
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
  -no-reboot
)
source "$ROOT/scripts/qemu-net.sh"
ARGS+=("${NET_ARGS[@]}")
# Testele pornesc implicit cu un disc de date gol; scripts/persist-test.sh îl păstrează.
[[ "$MODE" == "test" ]] && : "${DJENNER_DISK_FRESH:=1}"
source "$ROOT/scripts/qemu-disk.sh"
ARGS+=("${DISK_ARGS[@]}")
if [[ -n "$OVMF_VARS_SRC" ]]; then
  cp "$OVMF_VARS_SRC" "$TARGET_DIR/ovmf-vars.fd"
  ARGS+=(-drive "if=pflash,format=raw,file=$TARGET_DIR/ovmf-vars.fd")
fi

if [[ "$MODE" == "run" ]]; then
  exec qemu-system-x86_64 "${ARGS[@]}" -serial stdio
fi

LOG="$TARGET_DIR/qemu-serial.log"
rc=0
timeout "$TIMEOUT_S" qemu-system-x86_64 "${ARGS[@]}" -display none -serial "file:$LOG" || rc=$?
echo "--- serial ($LOG) ---"
cat "$LOG" 2>/dev/null || true
case "$rc" in
  33) echo "REZULTAT: teste QEMU reușite"; exit 0 ;;
  35) fail "kernelul a raportat eșecul testelor" 1 ;;
  124) fail "timeout după ${TIMEOUT_S}s" 1 ;;
  *) fail "QEMU a ieșit cu codul $rc (posibil triple fault)" 1 ;;
esac
