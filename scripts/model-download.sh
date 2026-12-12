#!/usr/bin/env bash
# Descarcă modelul local implicit pentru serviciul `llm` (llama.cpp) în ./models.
# Modelul nu intră în git. Alt model: DJENNER_MODEL=<fișier.gguf> și URL-ul lui ca argument.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
URL="${1:-https://huggingface.co/Qwen/Qwen2.5-3B-Instruct-GGUF/resolve/main/qwen2.5-3b-instruct-q4_k_m.gguf}"
OUT="$ROOT/models/$(basename "$URL")"
mkdir -p "$ROOT/models"
if [[ -s "$OUT" ]]; then echo "există deja: $OUT"; exit 0; fi
curl -fL --retry 3 -C - -o "$OUT.part" "$URL"
mv "$OUT.part" "$OUT"
echo "descărcat: $OUT ($(du -h "$OUT" | cut -f1))"
