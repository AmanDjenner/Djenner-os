#!/usr/bin/env bash
# Construiește imaginea bootabilă DJENNER OS (M9).
#
#   scripts/make-image.sh          imagine normală: la final kernelul se oprește
#                                  (hlt) și lasă jurnalul pe ecran
#   scripts/make-image.sh --test   imagine de test: închide QEMU cu codul testelor
#                                  (isa-debug-exit) — NU pentru hardware real
#
# Rezultat: target/image/djenner-os.iso — ISO UEFI hibrid (El Torito + GPT),
# care pornește ca CD (QEMU, Proxmox) sau scris pe un stick USB.
# Scrierea pe un stick USB NU este făcută de acest script: e o operație pe
# discuri reale și cere aprobarea explicită a administratorului.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
OUT="$TARGET_DIR/image"
FEATURES=""
NAME="djenner-os"
if [[ "${1:-}" == "--test" ]]; then
  FEATURES="--features qemu-exit"
  NAME="djenner-os-test"
fi

for tool in mkfs.fat mmd mcopy xorriso; do
  command -v "$tool" >/dev/null || { echo "EROARE: lipsește $tool (folosiți containerul dev)" >&2; exit 2; }
done

(cd "$ROOT/boot" && cargo build --release $FEATURES --target-dir "$TARGET_DIR")
(cd "$ROOT/kernel" && cargo build --release $FEATURES --target-dir "$TARGET_DIR")
LOADER="$TARGET_DIR/x86_64-unknown-uefi/release/djenner-boot.efi"
KERNEL="$TARGET_DIR/x86_64-unknown-none/release/djenner-kernel"

rm -rf "$OUT/$NAME.d"
mkdir -p "$OUT/$NAME.d/iso"
ESP="$OUT/$NAME.d/iso/esp.img"

# Partiția de sistem EFI: FAT de 16 MiB cu încărcătorul și kernelul.
mkfs.fat -C -n DJENNER "$ESP" 16384 >/dev/null
mmd -i "$ESP" ::/EFI ::/EFI/BOOT ::/djenner
mcopy -i "$ESP" "$LOADER" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$ESP" "$KERNEL" ::/djenner/kernel.elf

xorriso -as mkisofs -quiet \
  -o "$OUT/$NAME.iso" \
  -R -J -V DJENNER_OS \
  -e esp.img -no-emul-boot \
  -isohybrid-gpt-basdat \
  "$OUT/$NAME.d/iso"
rm -rf "$OUT/$NAME.d"

(cd "$OUT" && sha256sum "$NAME.iso" > "$NAME.iso.sha256")
echo "imagine: $OUT/$NAME.iso ($(du -h "$OUT/$NAME.iso" | cut -f1))"
cat "$OUT/$NAME.iso.sha256"
