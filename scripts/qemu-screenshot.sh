#!/usr/bin/env bash
# Construiește bootloaderul, îl pornește în QEMU + OVMF și salvează o captură a
# ecranului în docs/img/djenner-boot.png, plus ieșirea serială în docs/img/djenner-boot.txt.
# Se rulează în containerul de dezvoltare:  docker compose run --rm dev bash scripts/qemu-screenshot.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
OUT="$ROOT/docs/img"
DELAY_S="${DJENNER_SCREENSHOT_DELAY:-12}"
mkdir -p "$OUT"

echo "== build djenner-boot + djenner-kernel =="
(cd "$ROOT/boot" && cargo build --release --features qemu-exit --target-dir "$TARGET_DIR")
(cd "$ROOT/kernel" && cargo build --release --features qemu-exit,hold-screen --target-dir "$TARGET_DIR")
EFI="$TARGET_DIR/x86_64-unknown-uefi/release/djenner-boot.efi"
KERNEL="$TARGET_DIR/x86_64-unknown-none/release/djenner-kernel"

ESP="$TARGET_DIR/esp-screenshot"
rm -rf "$ESP" && mkdir -p "$ESP/EFI/BOOT" "$ESP/djenner"
cp "$EFI" "$ESP/EFI/BOOT/BOOTX64.EFI"
cp "$KERNEL" "$ESP/djenner/kernel.elf"
cp /usr/share/OVMF/OVMF_VARS_4M.fd "$TARGET_DIR/ovmf-vars-shot.fd"

MON="$TARGET_DIR/qemu-monitor.sock"
rm -f "$MON"
echo "== pornire QEMU =="
qemu-system-x86_64 -machine q35 -m 256M -cpu max -vga std -display none -no-reboot -net none \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive "if=pflash,format=raw,file=$TARGET_DIR/ovmf-vars-shot.fd" \
  -drive "format=raw,file=fat:rw:$ESP" \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -serial "file:$OUT/djenner-boot.txt" \
  -monitor "unix:$MON,server,nowait" &
QEMU_PID=$!

python3 - "$MON" "$DELAY_S" "$TARGET_DIR/screen.ppm" "$OUT/djenner-boot.png" <<'PY'
import socket, sys, time, zlib, struct, os
mon, delay, ppm, png = sys.argv[1], float(sys.argv[2]), sys.argv[3], sys.argv[4]
time.sleep(delay)
s = socket.socket(socket.AF_UNIX); s.connect(mon); time.sleep(0.3); s.recv(4096)
s.sendall(f"screendump {ppm}\n".encode()); time.sleep(1.5); s.close()
data = open(ppm, "rb").read()
# PPM binar (P6): antet "P6\n<w> <h>\n<max>\n" urmat de RGB.
parts = data.split(b"\n", 3)
w, h = map(int, parts[1].split()); rgb = parts[3]
raw = b"".join(b"\x00" + rgb[y*w*3:(y+1)*w*3] for y in range(h))
chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
open(png, "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                      + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))
print(f"captura: {png} ({w}x{h})")
PY

rc=0; wait "$QEMU_PID" || rc=$?
echo "QEMU a ieșit cu codul $rc (33 = toate testele kernelului trec)"
[[ "$rc" == 33 ]]
