#!/usr/bin/env bash
# Testul de persistență după repornire (PER-01, ADR-0013/0014): două porniri complete ale
# suitei de teste pe ACELAȘI disc de date, cu o corupere deliberată între ele.
#
#   pornirea 1: disc nou → formatare DJFS, date de test, memoria agenților salvată;
#   între porniri: un bloc al fișierului sistem/test/corupt modificat brut (CRC greșit),
#                  o înregistrare a jurnalului modificată cu CRC-urile recalculate și
#                  jurnalul de securitate (ADR-0012) atacat în două feluri: trunchiat pe o
#                  copie (detectabil doar cu sigiliul final de pe serial, de verificatorul
#                  extern scripts/djfs-sec.py) și modificat la mijloc cu CRC-uri recalculate
#                  (detectat la montare de lanțul SHA-256, segmentul pus în carantină);
#   pornirea 2: datele și memoria agenților recuperate; toate corupțiile detectate.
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

refute() {
  local log="$TARGET_DIR/persist-$1.log" what="$2" pattern="$3"
  if grep -qE "$pattern" "$log"; then
    grep -E "$pattern" "$log" | head -3
    fail "pornirea $1: $what"
  else
    echo "  ✓ $1: nu apare: $what"
  fi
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
refute 1 "copia pe disc a jurnalului de securitate s-a oprit" "jurnalul de securitate nu mai poate fi scris pe disc"
expect 1 "disc nou formatat DJFS" "stocare: disc gol; îl formatez DJFS"
expect 1 "prima pornire de pe disc" "pornirea nr\. 1 de pe acest disc"
expect 1 "agent nou fără memorie" "agent_ai: memorie persistentă goală"
expect 1 "registrul incidentelor nou" "registrul incidentelor: registru nou"

echo "== jurnalul de securitate: verificatorul extern =="
python3 "$ROOT/scripts/djfs-sec.py" verifica "$IMG" "$TARGET_DIR/persist-1.log" \
  || fail "copia intactă a jurnalului de securitate nu se verifică cu sigiliile de pe serial"
grep -qE "SIGILIU pornire=1 seq=[0-9]+ hash=[0-9a-f]{64} \(oprire\)" "$TARGET_DIR/persist-1.log" \
  || fail "sigiliul final „oprire” lipsește de pe serial"
echo "  ✓ copia intactă: lanț valid, sigiliul final prezent pe disc"
cp "$IMG" "$IMG.trunchiat"
python3 "$ROOT/scripts/djfs-sec.py" trunchiaza "$IMG.trunchiat" 2
if python3 "$ROOT/scripts/djfs-sec.py" verifica "$IMG.trunchiat" "$TARGET_DIR/persist-1.log"; then
  fail "trunchierea jurnalului de securitate nu a fost detectată de sigiliul final"
fi
rm -f "$IMG.trunchiat"
echo "  ✓ trunchierea (consistentă pentru DJFS și pentru lanț) detectată de sigiliul de pe serial"

echo "== corupere deliberată =="
python3 "$ROOT/scripts/djfs-tamper.py" flip "$IMG" "STO-MARCAJ-CORUPTIE"
python3 "$ROOT/scripts/djfs-tamper.py" jurnal "$IMG"
python3 "$ROOT/scripts/djfs-sec.py" modifica "$IMG" 5
if python3 "$ROOT/scripts/djfs-sec.py" verifica "$IMG" >/dev/null; then
  fail "verificatorul extern nu a detectat modificarea jurnalului de securitate"
fi

DJENNER_NO_BUILD=1 boot 2 0
expect 2 "a doua pornire de pe același disc" "pornirea nr\. 2 de pe acest disc"
expect 2 "datele de sistem recuperate" "STO-05: datele pornirii 1 recuperate după repornire"
expect 2 "memoria agentului recuperată (conversația)" "STO-05: .*memorie recuperată după repornire: [0-9]+ episoade, [0-9]+ fapte, [1-9][0-9]* replici"
expect 2 "experiența agentului AI recuperată (episoade)" "agent_ai: memorie recuperată după repornire: [1-9][0-9]* episoade"
expect 2 "bloc corupt detectat (CRC), citire refuzată" "STO-05: corupție detectată în sistem/test/corupt"
expect 2 "jurnal modificat cu CRC recalculat: lanțul SHA-256 rupt" "INTEGRITATEA JURNALULUI COMPROMISĂ: jurnal: înregistrarea 2 .*hash-ul nu corespunde"
expect 2 "jurnal nou, verificat după carantină" "STO-06: jurnal: lanț verificat"
expect 2 "jurnal de securitate modificat cu CRC recalculat: detectat la montare" "JURNALUL DE SECURITATE PERSISTENT A FOST MODIFICAT: .*înregistrarea [0-9]+"
expect 2 "constatarea kernelului despre copia modificată (risc ridicat)" "JURNALUL DE SECURITATE DE PE DISC A FOST MODIFICAT: .*carantină"
expect 2 "jurnal de securitate nou, verificat după carantină" "SEC-05: jurnal de securitate: lanț verificat"
expect 2 "incidentele închise ale pornirii 1 păstrate (închis, fals pozitiv)" "INC-02: incidentele pornirii 1 păstrate după repornirea sistemului: [1-9][0-9]* confirmate, [1-9][0-9]* fals pozitive"
python3 "$ROOT/scripts/djfs-sec.py" verifica "$IMG" "$TARGET_DIR/persist-2.log" \
  || fail "jurnalul de securitate al pornirii 2 nu se verifică extern"
echo "  ✓ jurnalul de securitate al pornirii 2: verificat extern, sigiliul final pe disc"
refute 2 "copia pe disc a jurnalului de securitate s-a oprit" "jurnalul de securitate nu mai poate fi scris pe disc"
echo "REZULTAT: PER-01 trece — persistență după repornire și integritate verificate"
