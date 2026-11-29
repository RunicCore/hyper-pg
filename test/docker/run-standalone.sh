#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

RUN_NATIVE=0
NATIVE_BIN=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --native)
      RUN_NATIVE=1
      if [ "$#" -ge 2 ] && [ "${2:0:1}" != "-" ]; then
        NATIVE_BIN="$2"
        shift 2
      else
        shift 1
      fi
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

CERT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hyperpg-certs-XXXXXX")"
UNIX_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hyperpg-unix-XXXXXX")"
chmod 777 "$UNIX_DIR"

CONTAINER_NAME="hyperpg-standalone-$$"

cleanup() {
  docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  rm -rf "$CERT_DIR" "$UNIX_DIR"
}
trap cleanup EXIT

"$SCRIPT_DIR/gen-certs.sh" "$CERT_DIR"

docker run -d \
  --name "$CONTAINER_NAME" \
  -p 127.0.0.1:15432:5432 \
  -e POSTGRES_PASSWORD=hyperpg_secret \
  -e POSTGRES_DB=hyperpg_test \
  -e POSTGRES_INITDB_ARGS="--auth-host=scram-sha-256 --auth-local=trust" \
  -v "$CERT_DIR:/certs-ro:ro" \
  -v "$UNIX_DIR:/var/run/postgresql" \
  -v "$SCRIPT_DIR/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" \
  -v "$SCRIPT_DIR/init-standalone.sql:/docker-entrypoint-initdb.d/01-init.sql:ro" \
  postgres:17 \
  sh -c "mkdir -p /tmp/pgcerts && cp /certs-ro/server.crt /certs-ro/server.key /certs-ro/ca.crt /tmp/pgcerts/ && chown -R postgres:postgres /tmp/pgcerts && chmod 600 /tmp/pgcerts/server.key && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/pgcerts/server.crt -c ssl_key_file=/tmp/pgcerts/server.key -c ssl_ca_file=/tmp/pgcerts/ca.crt -c hba_file=/etc/postgresql/pg_hba.conf -c listen_addresses='*'" >/dev/null

echo "Waiting for PostgreSQL 17 standalone container ($CONTAINER_NAME)..."
READY=0
for _ in $(seq 1 60); do
  if docker exec "$CONTAINER_NAME" pg_isready -U postgres -d hyperpg_test >/dev/null 2>&1; then
    if docker exec "$CONTAINER_NAME" psql -U postgres -d hyperpg_test -tAc "SELECT 1" >/dev/null 2>&1; then
      READY=1
      break
    fi
  fi
  sleep 0.5
done

if [ "$READY" -ne 1 ]; then
  echo "PostgreSQL 17 standalone container failed to become ready" >&2
  docker logs "$CONTAINER_NAME" >&2 || true
  exit 1
fi

export PG_URL="postgres://postgres:hyperpg_secret@127.0.0.1:15432/hyperpg_test?sslmode=disable"
export PG_TLS_URL="postgres://postgres:hyperpg_secret@127.0.0.1:15432/hyperpg_test?sslmode=require"
export PG_TLS_CA="$CERT_DIR/ca.crt"
export PG_TLS_CERT="$CERT_DIR/client.crt"
export PG_TLS_KEY="$CERT_DIR/client.key"
export PG_UNIX_DIR="$UNIX_DIR"
export PG_MD5_URL="postgres://pgmd5:md5_secret@127.0.0.1:15432/hyperpg_test?sslmode=disable"

cd "$REPO_ROOT"
node --test "test/integration/standalone.test.ts"

if [ "$RUN_NATIVE" -eq 1 ]; then
  if [ -n "$NATIVE_BIN" ]; then
    "$NATIVE_BIN"
  elif [ -n "${HYPERPG_NATIVE_SMOKE_BIN:-}" ]; then
    "$HYPERPG_NATIVE_SMOKE_BIN"
  else
    echo "Native flag set without binary path; set --native <bin> or HYPERPG_NATIVE_SMOKE_BIN" >&2
    exit 1
  fi
fi
