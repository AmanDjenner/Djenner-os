# Discul de date DJENNER (ADR-0013), inclus de scripturile QEMU: `source`.
#
# Un fișier imagine brut, atașat ca disc virtio-blk la adresa PCI fixă 00:06 (înaintea
# oricărui alt disc virtio, ex. imaginea „disc-brut” de pornire). Serviciul `stocare` îl
# formatează DJFS doar dacă e gol; un disc cu alt conținut nu e atins.
#
#   DJENNER_DISK=<cale>       imaginea (implicit: $TARGET_DIR/djenner-date-test.img)
#   DJENNER_DISK_FRESH=1      golește imaginea înainte de pornire (testele obișnuite)
#   DJENNER_DISK_MB=64        mărimea unei imagini noi
#   DJENNER_NO_DISK=1         pornește fără disc de date
DISK_ARGS=()
if [[ -z "${DJENNER_NO_DISK:-}" ]]; then
  DISK_IMG="${DJENNER_DISK:-${TARGET_DIR:-target}/djenner-date-test.img}"
  mkdir -p "$(dirname "$DISK_IMG")"
  if [[ "${DJENNER_DISK_FRESH:-}" == "1" ]]; then
    rm -f "$DISK_IMG"
  fi
  if [[ ! -f "$DISK_IMG" ]]; then
    truncate -s "${DJENNER_DISK_MB:-64}M" "$DISK_IMG"
  fi
  DISK_ARGS=(
    -drive "if=none,id=date,format=raw,file=$DISK_IMG"
    -device virtio-blk-pci,drive=date,addr=0x6
  )
fi
