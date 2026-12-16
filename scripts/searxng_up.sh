#!/usr/bin/env bash
# Start a local SearXNG instance (self-hosted meta search) for Osinterax.
set -euo pipefail

NAME="${SEARXNG_NAME:-osinterax-searxng}"
PORT="${SEARXNG_PORT:-8080}"
IMAGE="${SEARXNG_IMAGE:-searxng/searxng:latest}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SETTINGS_DIR="$HERE/searxng"
SECRET_FILE="$SETTINGS_DIR/.secret_key"

if ! command -v docker >/dev/null 2>&1; then
  echo "Hata: docker bulunamadi." >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "Hata: docker daemon calismiyor (sudo systemctl start docker)." >&2
  exit 1
fi

mkdir -p "$SETTINGS_DIR"
if [ ! -s "$SECRET_FILE" ]; then
  { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; echo; } > "$SECRET_FILE"
  chmod 600 "$SECRET_FILE"
fi
SECRET="$(cat "$SECRET_FILE")"

if docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
  # restart (not start) so Docker refreshes /etc/resolv.conf after Wi-Fi/DNS changes
  docker restart "$NAME" >/dev/null
else
  docker run -d --name "$NAME" --restart unless-stopped \
    -p "127.0.0.1:${PORT}:8080" \
    -v "$SETTINGS_DIR:/etc/searxng:ro" \
    -e "SEARXNG_SECRET=$SECRET" \
    -e "SEARXNG_BASE_URL=http://127.0.0.1:${PORT}/" \
    "$IMAGE" >/dev/null
fi

echo "SearXNG baslatildi: http://127.0.0.1:${PORT}"
echo "JSON testi: curl -s 'http://127.0.0.1:${PORT}/search?q=test&format=json' | head -c 200"
echo ""
echo "Panele eklemek icin .env dosyasina ekleyin:"
echo "  SEARXNG_URL=http://127.0.0.1:${PORT}"
echo "Durdurmak icin: docker stop $NAME"
