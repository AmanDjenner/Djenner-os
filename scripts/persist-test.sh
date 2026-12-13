#!/usr/bin/env bash
# Testul de persistență după repornire (PER-01, ADR-0013/0014): două porniri complete ale
# suitei de teste pe ACELAȘI disc de date, cu o corupere deliberată între ele.
#
#   pornirea 1: disc nou → formatare DJFS, date de test, memoria agenților salvată;
#   între porniri: un bloc al fișierului sistem/test/corupt modificat brut (CRC greșit) și
#                  o înregistrare a jurnalului modificată cu CRC-urile recalculate;
#   pornirea 2: datele și memoria agenților recuperate; ambele corupții detectate.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
IMG="$TARGET_DIR/persist-test.img"
fail() { echo "PER-01: EȘUEAZĂ — $1" >&2; exit 1; }

boot() {
  local n="$1" fresh="$2" log="$TARGET_DIR/persist-$1.log"
  echo "== pornirea $n =="
  if ! DJENNER_DISK="$IMG" DJENNER_DISK_FRESH="$fresh" "$ROOT/scripts/qemu-run.sh" --test >"$log" 2>&1; then
    tail -30 "$log"; fail "suita de teste a eșuat la pornirea $n"
  fi
  grep -E "toate cele [0-9]+ teste trec" "$log" | tail -1
}

expect() {
  local log="$TARGET_DIR/persist-$1.log" what="$2" pattern="$3"
  if grep -qE "$pattern" "$log"; then
    echo "  ✓ $what"
  else
    fail "pornirea $1: $what (lipsește: $pattern)"
  fi
}

boot 1 1
expect 1 "disc nou formatat DJFS" "stocare: disc gol; îl formatez DJFS"
expect 1 "prima pornire de pe disc" "pornirea nr\. 1 de pe acest disc"
expect 1 "agent nou fără memorie" "agent_ai: memorie persistentă goală"

echo "== corupere deliberată =="
python3 "$ROOT/scripts/djfs-tamper.py" flip "$IMG" "STO-MARCAJ-CORUPTIE"
python3 "$ROOT/scripts/djfs-tamper.py" jurnal "$IMG"

DJENNER_NO_BUILD=1 boot 2 0
expect 2 "a doua pornire de pe același disc" "pornirea nr\. 2 de pe acest disc"
expect 2 "datele de sistem recuperate" "STO-05: datele pornirii 1 recuperate după repornire"
expect 2 "memoria agentului recuperată (conversația)" "STO-05: .*memorie recuperată după repornire: [0-9]+ episoade, [0-9]+ fapte, [1-9][0-9]* replici"
expect 2 "experiența agentului AI recuperată (episoade)" "agent_ai: memorie recuperată după repornire: [1-9][0-9]* episoade"
expect 2 "bloc corupt detectat (CRC), citire refuzată" "STO-05: corupție detectată în sistem/test/corupt"
expect 2 "jurnal modificat cu CRC recalculat: lanțul SHA-256 rupt" "INTEGRITATEA JURNALULUI COMPROMISĂ: jurnal: înregistrarea 2 .*hash-ul nu corespunde"
expect 2 "jurnal nou, verificat după carantină" "STO-06: jurnal: lanț verificat"
echo "REZULTAT: PER-01 trece — persistență după repornire și integritate verificate"
