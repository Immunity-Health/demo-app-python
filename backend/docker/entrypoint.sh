#!/bin/sh
# Backend container entrypoint: optionally runs migrations, then execs the CMD.
#
#   RUN_MIGRATIONS  "true" (default) / "false" — run `manage.py migrate --noinput`
#                   before starting the server.
set -eu

if [ "${RUN_MIGRATIONS:-true}" = "true" ]; then
  echo "[entrypoint] Running database migrations..." >&2
  python manage.py migrate --noinput
fi

exec "$@"
