#!/usr/bin/env bash
# Install gophoner into the user-local Osinterax tools directory.
# License: PolyForm Internal Use 1.0.0 (see the upstream LICENSE file).
set -euo pipefail

VERSION="${GOPHONER_VERSION:-1.0.0}"
DEST="${GOPHONER_DIR:-$HOME/.local/share/osinterax-tools/gophoner}"
ARCH="$(uname -m)"

if [ "$ARCH" != "x86_64" ]; then
  echo "Hata: bu betik yalnizca linux amd64 icin hazir (mevcut: $ARCH)." >&2
  exit 1
fi

URL="https://github.com/M4elstr0m/gophoner/releases/download/v${VERSION}/gophoner_${VERSION}_linux_amd64.tar.gz"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "Indiriliyor: $URL"
curl -fsSL -o "$TMP/gophoner.tar.gz" "$URL"
tar -xzf "$TMP/gophoner.tar.gz" -C "$TMP"

mkdir -p "$DEST"
install -m 0755 "$TMP/gophoner" "$DEST/gophoner"
for f in LICENSE README.md; do
  [ -f "$TMP/$f" ] && install -m 0644 "$TMP/$f" "$DEST/$f"
done

"$DEST/gophoner" --version
echo "Kuruldu: $DEST/gophoner"
echo "Istegesen .env icine: GOPHONER_PATH=$DEST/gophoner"
