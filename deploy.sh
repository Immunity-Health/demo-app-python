#!/usr/bin/env bash
# Rebuild the containers from the current working tree and (re)start them detached.
# Usage: ./deploy.sh
#
# Container engine: podman by default, docker if podman isn't installed.
# Force one with CONTAINER_ENGINE=docker ./deploy.sh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

if [ ! -f .env ]; then
  echo "Missing .env — copy docker.env.example to .env and fill it in first." >&2
  exit 1
fi

ENGINE="${CONTAINER_ENGINE:-}"
if [ -z "$ENGINE" ]; then
  if command -v podman >/dev/null 2>&1; then ENGINE=podman
  elif command -v docker >/dev/null 2>&1; then ENGINE=docker
  else echo "Neither podman nor docker is installed." >&2; exit 1
  fi
fi
COMPOSE=("$ENGINE" compose)

echo "==> Building containers with $ENGINE"
"${COMPOSE[@]}" build

echo "==> Starting containers (detached)"
"${COMPOSE[@]}" up -d --remove-orphans

echo "==> Status"
"${COMPOSE[@]}" ps
echo "App: http://localhost:$(grep -E '^HTTP_PORT=' .env | tail -1 | cut -d= -f2 | grep . || echo 8080)/"
echo "Logs: ${COMPOSE[*]} logs -f backend"
