# Rețeaua laboratorului DJENNER (ADR-0010), inclusă de scripturile QEMU: `source`.
#
# Rețea „user” (slirp): mașina virtuală primește 10.0.2.15 prin DHCP (ruta 10.0.2.2,
# DNS 10.0.2.3) și niciun port al ei nu e publicat.
#
# * În laborator (DJENNER_LAB=1: containerul rulează în rețeaua Docker internă `lab`,
#   fără rută spre internet), slirp folosește DNS-ul containerului: numele serviciilor
#   locale (ex. `llm`) se rezolvă, iar internetul rămâne inaccesibil.
# * În afara laboratorului: restrict=on — mașina virtuală nu poate contacta nimic.
# * Excepții explicite (o conexiune = un proces pornit de QEMU):
#     10.0.2.100:8080 → serviciul `llm` (llama.cpp);
#     10.0.2.101:7    → ecou TCP local (`cat`), pentru testele TCP.
# DJENNER_NO_NET=1 pornește fără placă de rețea.
NET_ARGS=()
if [[ -z "${DJENNER_NO_NET:-}" ]]; then
  _fwd="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/fwd.py"
  _restrict=on
  [[ "${DJENNER_LAB:-}" == "1" ]] && _restrict=off
  NET_ARGS=(
    -netdev "user,id=n0,restrict=$_restrict,guestfwd=tcp:10.0.2.100:8080-cmd:python3 $_fwd ${DJENNER_LLM_HOST:-llm} ${DJENNER_LLM_PORT:-8080},guestfwd=tcp:10.0.2.101:7-cmd:cat"
    -device virtio-net-pci,netdev=n0
  )
fi
