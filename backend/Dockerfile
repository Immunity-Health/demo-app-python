# syntax=docker/dockerfile:1

FROM docker.io/library/python:3.12-alpine AS builder

WORKDIR /app

# Build deps needed to compile the `cryptography` package on musl (removed from final image)
RUN apk add --no-cache build-base libffi-dev openssl-dev cargo rust

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt "uvicorn[standard]"


FROM docker.io/library/python:3.12-alpine AS runtime

RUN apk add --no-cache libffi openssl \
    && addgroup -S app && adduser -S app -G app

WORKDIR /app

COPY --from=builder /install /usr/local
COPY . .

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DJANGO_SETTINGS_MODULE=config.settings

# /data holds the SQLite file (SQLITE_PATH) when MYSQL_DATABASE isn't set; mount
# a volume here to keep data across container re-creation.
RUN mkdir /data \
    && chmod +x /app/docker/entrypoint.sh \
    && chown -R app:app /app /data

USER app

ENV SQLITE_PATH=/data/db.sqlite3

EXPOSE 8000

# entrypoint.sh runs migrations (unless RUN_MIGRATIONS=false), then execs the CMD.
ENTRYPOINT ["/app/docker/entrypoint.sh"]
CMD ["uvicorn", "config.asgi:application", "--host", "0.0.0.0", "--port", "8000", "--workers", "3"]
