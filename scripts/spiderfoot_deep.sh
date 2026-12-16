#!/usr/bin/env bash
# Optional SpiderFoot deep scan for Osinterax.
#
# This is NOT part of the interactive scan path: SpiderFoot full/passive scans
# are slow (minutes) and noisy. It runs in the background by default and writes
# raw SpiderFoot JSON for manual review.
#
# Examples:
#   ./scripts/spiderfoot_deep.sh -t username octocat
#   ./scripts/spiderfoot_deep.sh -t email -u investigate user@example.com
#   ./scripts/spiderfoot_deep.sh -t username -m sfp_accounts -f octocat
#   ./scripts/spiderfoot_deep.sh --list-types | less
set -euo pipefail

SF_HOME="${SPIDERFOOT_HOME:-$HOME/.local/share/osinterax-tools/spiderfoot-master}"
SF_PY="${SPIDERFOOT_PYTHON:-$HOME/.local/share/osinterax-tools/venv-sf/bin/python}"
SF="$SF_HOME/sf.py"
OUT_DIR="${SPIDERFOOT_OUT_DIR:-$HOME/.local/share/osinterax-tools/scans}"

TARGET=""
SF_TYPE=""
USE_CASE="passive"
MODULES=""
THREADS=""
FOREGROUND=0
LIST_TYPES=0
LIST_MODULES=0

usage() {
  cat <<'EOF'
Kullanim: spiderfoot_deep.sh [secenekler] HEDEF

Hedef tipleri (-t):
  username | email | phone | name | ip | domain
  (veya dogrudan SpiderFoot tipi: USERNAME, EMAILADDR, PHONE_NUMBER, HUMAN_NAME,
   IP_ADDRESS, DOMAIN_NAME, ...)

Secenekler:
  -t, --type TYPE       Hedef tipi (zorunlu)
  -u, --use-case UC     passive | investigate | footprint | all  (varsayilan: passive)
  -m, --modules LIST    Virgullu modul listesi (orn. sfp_accounts,sfp_gravatar)
  -f, --foreground      Arka planda degil, bitene kadar bekle
      --threads N       Maksimum eszamanli modul sayisi
      --out-dir DIR     Cikti dizini (varsayilan: ~/.local/share/osinterax-tools/scans)
      --list-types      SpiderFoot hedef/event tiplerini listele ve cik
      --list-modules    SpiderFoot modullerini listele ve cik
  -h, --help            Bu yardimi goster

Not: -m verilirse -u yok sayilir. Cikti JSON + log olarak yazilir; tarama
tamamlaninca JSON'u gozden gecirin. Sonuclar hamdir, dogrulama gerektirir.
EOF
}

need_value() {
  if [ $# -lt 2 ] || [ -z "$2" ]; then
    echo "Hata: $1 icin deger gerekli." >&2
    exit 2
  fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    -t|--type) need_value "$@"; SF_TYPE="$2"; shift 2 ;;
    -u|--use-case) need_value "$@"; USE_CASE="$2"; shift 2 ;;
    -m|--modules) need_value "$@"; MODULES="$2"; shift 2 ;;
    -f|--foreground) FOREGROUND=1; shift ;;
    --threads) need_value "$@"; THREADS="$2"; shift 2 ;;
    --out-dir) need_value "$@"; OUT_DIR="$2"; shift 2 ;;
    --list-types) LIST_TYPES=1; shift ;;
    --list-modules) LIST_MODULES=1; shift ;;
    --) shift; [ $# -gt 0 ] && TARGET="$1" && shift; break ;;
    -*) echo "Bilinmeyen secenek: $1" >&2; usage >&2; exit 2 ;;
    *) TARGET="$1"; shift ;;
  esac
done

if [ ! -f "$SF" ] || [ ! -x "$SF_PY" ]; then
  echo "Hata: SpiderFoot bulunamadi." >&2
  echo "  sf.py : $SF" >&2
  echo "  python: $SF_PY" >&2
  echo "SPIDERFOOT_HOME / SPIDERFOOT_PYTHON ile yollari ayarlayabilirsiniz." >&2
  exit 1
fi

if [ "$LIST_TYPES" -eq 1 ]; then
  exec "$SF_PY" "$SF" -T
fi
if [ "$LIST_MODULES" -eq 1 ]; then
  exec "$SF_PY" "$SF" -M
fi

if [ -z "$TARGET" ] || [ -z "$SF_TYPE" ]; then
  echo "Hata: hedef ve tip (-t) gerekli." >&2
  usage >&2
  exit 2
fi

case "${SF_TYPE,,}" in
  username|user) SF_TYPE="USERNAME" ;;
  email|mail) SF_TYPE="EMAILADDR" ;;
  phone|tel) SF_TYPE="PHONE_NUMBER" ;;
  name|human) SF_TYPE="HUMAN_NAME" ;;
  ip) SF_TYPE="IP_ADDRESS" ;;
  domain) SF_TYPE="DOMAIN_NAME" ;;
  *) SF_TYPE="${SF_TYPE^^}" ;;
esac

case "${USE_CASE,,}" in
  passive|investigate|footprint|all) USE_CASE="${USE_CASE,,}" ;;
  *) echo "Hata: gecersiz use-case: $USE_CASE" >&2; exit 2 ;;
esac

mkdir -p "$OUT_DIR"
STAMP="$(date +%Y%m%d_%H%M%S)"
SAFE="$(printf '%s' "$TARGET" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-60)"
BASE="$OUT_DIR/${SAFE}_${STAMP}"
JSON="$BASE.json"
LOG="$BASE.log"
PIDFILE="$BASE.pid"

CMD=("$SF_PY" "$SF" -s "$TARGET" -t "$SF_TYPE" -o json -q)
if [ -n "$MODULES" ]; then
  CMD+=(-m "$MODULES")
else
  CMD+=(-u "$USE_CASE")
fi
if [ -n "$THREADS" ]; then
  CMD+=(-max-threads "$THREADS")
fi

echo "SpiderFoot derin tarama"
echo "  hedef : $TARGET ($SF_TYPE)"
if [ -n "$MODULES" ]; then
  echo "  modul : $MODULES"
else
  echo "  kullanim: $USE_CASE"
fi
echo "  cikti : $JSON"
echo "  log   : $LOG"

if [ "$FOREGROUND" -eq 1 ]; then
  rc=0
  "${CMD[@]}" > "$JSON" 2> "$LOG" || rc=$?
  echo "bitti (rc=$rc)"
  if [ "$rc" -eq 0 ] && [ -s "$JSON" ]; then
    echo "JSON hazir: $JSON"
  else
    echo "UYARI: JSON bos/gecersiz olabilir; log: $LOG" >&2
  fi
  exit "$rc"
fi

nohup "${CMD[@]}" > "$JSON" 2> "$LOG" </dev/null &
pid=$!
echo "$pid" > "$PIDFILE"
echo "arka planda basladi (pid=$pid)"
echo "  takip : tail -f \"$LOG\""
echo "  durum : kill -0 $pid && echo calisiyor"
echo "  pid   : $PIDFILE"
