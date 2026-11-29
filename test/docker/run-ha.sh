#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

NET_NAME="hyperpg-ha-net-$$"
PRIMARY_NAME="hyperpg-primary-$$"
STANDBY_NAME="hyperpg-standby-$$"
HA_TMP="$(mktemp -d "${TMPDIR:-/tmp}/hyperpg-ha-XXXXXX")"

cleanup() {
  docker rm -f "$STANDBY_NAME" "$PRIMARY_NAME" >/dev/null 2>&1 || true
  docker network rm "$NET_NAME" >/dev/null 2>&1 || true
  rm -rf "$HA_TMP" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cat > "$HA_TMP/pg_hba.conf" <<'HBA'
local all all trust
local replication all trust
host replication replicator 0.0.0.0/0 scram-sha-256
host replication replicator ::/0 scram-sha-256
host all all 0.0.0.0/0 scram-sha-256
host all all ::/0 scram-sha-256
HBA
chmod 644 "$HA_TMP/pg_hba.conf"

docker network create "$NET_NAME" >/dev/null

docker run -d \
  --name "$PRIMARY_NAME" \
  --network "$NET_NAME" \
  -p 127.0.0.1:15433:5432 \
  -v "$HA_TMP/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" \
  -e POSTGRES_PASSWORD=hyperpg_secret \
  -e POSTGRES_DB=hyperpg_test \
  postgres:17 \
  postgres \
  -c hba_file=/etc/postgresql/pg_hba.conf \
  -c wal_level=replica \
  -c max_wal_senders=5 \
  -c max_replication_slots=5 \
  -c hot_standby=on \
  -c listen_addresses='*' >/dev/null

echo "Waiting for PostgreSQL 17 primary ($PRIMARY_NAME)..."
PRIMARY_READY=0
for _ in $(seq 1 60); do
  if docker exec "$PRIMARY_NAME" pg_isready -h 127.0.0.1 -U postgres -d hyperpg_test >/dev/null 2>&1; then
    if docker exec "$PRIMARY_NAME" psql -U postgres -d hyperpg_test -tAc "SELECT 1" >/dev/null 2>&1; then
      PRIMARY_READY=1
      break
    fi
  fi
  sleep 0.5
done

if [ "$PRIMARY_READY" -ne 1 ]; then
  echo "PostgreSQL 17 primary failed to become ready" >&2
  docker logs "$PRIMARY_NAME" >&2 || true
  exit 1
fi

docker exec -i "$PRIMARY_NAME" psql -U postgres -d hyperpg_test -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE replicator WITH REPLICATION LOGIN PASSWORD 'repl_secret';
CREATE ROLE ro_user LOGIN PASSWORD 'ro_secret';
ALTER ROLE ro_user SET default_transaction_read_only = on;
GRANT ALL PRIVILEGES ON DATABASE hyperpg_test TO ro_user;
GRANT ALL ON SCHEMA public TO ro_user;
SQL

docker run -d \
  --name "$STANDBY_NAME" \
  --network "$NET_NAME" \
  --entrypoint sh \
  -p 127.0.0.1:15434:5432 \
  -v "$HA_TMP/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" \
  postgres:17 \
  -c "rm -rf /var/lib/postgresql/data/* && PGPASSWORD=repl_secret gosu postgres pg_basebackup -h '$PRIMARY_NAME' -p 5432 -U replicator -D /var/lib/postgresql/data -Fp -Xs -P -R && chmod 700 /var/lib/postgresql/data && exec gosu postgres postgres -c hba_file=/etc/postgresql/pg_hba.conf -c hot_standby=on -c listen_addresses='*'" >/dev/null

echo "Waiting for PostgreSQL 17 streaming standby ($STANDBY_NAME)..."
STANDBY_READY=0
for _ in $(seq 1 60); do
  IN_REC="$(docker exec "$STANDBY_NAME" psql -U postgres -d hyperpg_test -tAc "SELECT pg_is_in_recovery()" 2>/dev/null || true)"
  if [ "$IN_REC" = "t" ]; then
    STANDBY_READY=1
    break
  fi
  sleep 0.5
done

if [ "$STANDBY_READY" -ne 1 ]; then
  echo "PostgreSQL 17 standby failed to enter streaming recovery" >&2
  docker logs "$STANDBY_NAME" >&2 || true
  exit 1
fi

export PG_PRIMARY_URL="postgres://postgres:hyperpg_secret@127.0.0.1:15433/hyperpg_test?sslmode=disable"
export PG_STANDBY_URL="postgres://postgres:hyperpg_secret@127.0.0.1:15434/hyperpg_test?sslmode=disable"
export PG_RO_PRIMARY_URL="postgres://ro_user:ro_secret@127.0.0.1:15433/hyperpg_test?sslmode=disable"

cd "$REPO_ROOT"
node --test "test/integration/ha.test.ts"
