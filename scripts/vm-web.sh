#!/usr/bin/env bash
# Pornește DJENNER OS interactiv (imaginea normală, cu consola de administrare)
# și îi publică ecranul în browser prin noVNC: http://localhost:6080/vnc.html
# QEMU ascultă VNC doar în container (127.0.0.1:5900); websockify îl expune pe
# portul 6080, pe care docker-compose îl leagă doar de 127.0.0.1 pe host.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"

"$ROOT/scripts/make-image.sh"

OVMF_CODE=/usr/share/OVMF/OVMF_CODE_4M.fd
[[ -f "$OVMF_CODE" ]] || OVMF_CODE=/usr/share/OVMF/OVMF_CODE.fd

# În rețeaua `lab`, ecranul e servit de containerul `novnc`; altfel, de websockify local.
VNC_LISTEN="${DJENNER_VNC_LISTEN:-127.0.0.1}"
if [[ "$VNC_LISTEN" == "127.0.0.1" ]]; then
  websockify --web /usr/share/novnc 0.0.0.0:6080 127.0.0.1:5900 >/dev/null 2>&1 &
  WS=$!
  trap 'kill $WS 2>/dev/null || true' EXIT
fi

echo "DJENNER OS pornește. Deschideți: http://localhost:6080/vnc.html?autoconnect=1&resize=scale"
echo "Jurnalul serial apare mai jos. Comanda „oprire” din consolă închide mașina virtuală."
source "$ROOT/scripts/qemu-net.sh"
# Discul de date persistent al mașinii interactive (păstrat între reporniri).
DJENNER_DISK="${DJENNER_DISK:-$ROOT/data/djenner-date.img}" source "$ROOT/scripts/qemu-disk.sh"
qemu-system-x86_64 -machine q35 -m 512M -cpu max \
  -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE" \
  -cdrom "$TARGET_DIR/image/djenner-os.iso" \
  -vnc "$VNC_LISTEN:0" -serial stdio \
  -monitor unix:/tmp/djenner-monitor,server,nowait \
  "${NET_ARGS[@]}" "${DISK_ARGS[@]}"
