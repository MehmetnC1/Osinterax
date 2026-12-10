#!/usr/bin/env bash
# Ensure a user-scoped Ollama server on OLLAMA_HOST (default 127.0.0.1:11435)
# uses the models stored in ~/.ollama (the system service uses another user's dir).
HOSTPORT="${OLLAMA_HOST:-127.0.0.1:11435}"   # e.g. 127.0.0.1:11435
URL="http://${HOSTPORT}"
if curl -s "$URL/api/tags" >/dev/null 2>&1; then
  echo "Ollama already up at $URL"
else
  systemd-run --user --unit=ollama-osint --setenv="OLLAMA_HOST=${HOSTPORT}" --collect ollama serve
  for i in $(seq 1 30); do
    sleep 0.5
    curl -s "$URL/api/tags" >/dev/null 2>&1 && { echo "Ollama started at $URL"; exit 0; }
  done
  echo "Failed to start Ollama at $URL" >&2; exit 1
fi
