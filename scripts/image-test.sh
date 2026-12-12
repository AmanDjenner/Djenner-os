#!/usr/bin/env bash
# Testul M9 (IMG-01): construiește imaginea de test și o pornește în QEMU în
# două feluri — ca CD (cum o vede Proxmox) și ca disc brut (cum arată un stick
# USB scris cu imaginea). Ambele trebuie să termine testele kernelului cu succes.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
ISO="$TARGET_DIR/image/djenner-os-test.iso"
TIMEOUT_S="${DJENNER_QEMU_TIMEOUT:-400}"

"$ROOT/scripts/make-image.sh" --test

OVMF_CODE=""
for f in /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE.fd /usr/share/ovmf/OVMF.fd; do
  [[ -f "$f" ]] && { OVMF_CODE="$f"; break; }
done
[[ -n "$OVMF_CODE" ]] || { echo "EROARE: OVMF lipsește" >&2; exit 2; }

source "$ROOT/scripts/qemu-net.sh"
run() {
  local label="$1"; shift
  local log="$TARGET_DIR/image/serial-$label.log"
  local rc=0
  timeout "$TIMEOUT_S" qemu-system-x86_64 -machine q35 -m 256M -cpu max \
    -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE" \
    "$@" "${NET_ARGS[@]}" \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -no-reboot -display none -serial "file:$log" || rc=$?
  local summary
  summary=$(grep -E "toate cele [0-9]+ teste trec|teste eșuează" "$log" | tail -1 || true)
  if [[ "$rc" == 33 ]]; then
    echo "IMG-01 [$label]: trece — ${summary#*svc: }"
  else
    echo "IMG-01 [$label]: EȘUEAZĂ (cod QEMU $rc)"; tail -20 "$log"; return 1
  fi
}

run cd -cdrom "$ISO"
run disc-brut -drive "format=raw,file=$ISO,if=virtio"
echo "REZULTAT: imaginea pornește ca CD și ca disc brut"
