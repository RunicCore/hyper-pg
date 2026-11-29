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
        echo "Missing binary path after --native" >&2
        exit 1
      fi
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

CERT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hyperpg-conf-certs-XXXXXX")"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hyperpg-conf-work-XXXXXX")"

NET_NAME="hyperpg-conf-net-$$"
PG_TLS="hyperpg-conf-pg-tls-$$"
PG_NOTLS="hyperpg-conf-pg-notls-$$"
PG_WRONGHOST="hyperpg-conf-pg-wronghost-$$"
PG_EXPIRED="hyperpg-conf-pg-expired-$$"
PGBOUNCER="hyperpg-conf-pgbouncer-$$"

cleanup() {
  docker rm -f "$PGBOUNCER" "$PG_EXPIRED" "$PG_WRONGHOST" "$PG_NOTLS" "$PG_TLS" >/dev/null 2>&1 || true
  docker network rm "$NET_NAME" >/dev/null 2>&1 || true
  rm -rf "$CERT_DIR" "$WORK_DIR"
}
trap cleanup EXIT

"$SCRIPT_DIR/gen-certs.sh" "$CERT_DIR"
chmod 644 "$CERT_DIR"/*.crt "$CERT_DIR"/*.key

cat > "$WORK_DIR/pg_hba.conf" <<'EOF'
# Conformance pg_hba.conf (mTLS, MD5, trust, SCRAM-SHA-256)
local     all             all                                     trust
hostssl   all             pgmtls          0.0.0.0/0               cert
hostssl   all             pgmtls          ::/0                    cert
hostssl   all             pgmd5           0.0.0.0/0               md5
hostssl   all             pgmd5           ::/0                    md5
hostssl   all             pgtrust         0.0.0.0/0               trust
hostssl   all             pgtrust         ::/0                    trust
host      all             pgtrust         0.0.0.0/0               trust
host      all             pgtrust         ::/0                    trust
host      all             pgmd5           0.0.0.0/0               md5
host      all             pgmd5           ::/0                    md5
host      all             all             0.0.0.0/0               scram-sha-256
host      all             all             ::/0                    scram-sha-256
EOF

cat > "$WORK_DIR/init-conformance.sql" <<'EOF'
CREATE ROLE pgmtls LOGIN;
CREATE ROLE pgtrust LOGIN;

SET password_encryption = 'md5';
CREATE ROLE pgmd5 LOGIN PASSWORD 'md5_secret';

SET password_encryption = 'scram-sha-256';

GRANT ALL PRIVILEGES ON DATABASE hyperpg_test TO pgmtls, pgmd5, pgtrust;
GRANT ALL ON SCHEMA public TO pgmtls, pgmd5, pgtrust;
EOF

cat > "$WORK_DIR/pgbouncer.ini" <<'EOF'
[databases]
hyperpg_test = host=pg-tls port=5432 dbname=hyperpg_test

[pgbouncer]
listen_addr = 0.0.0.0
listen_port = 5432
pool_mode = transaction
max_prepared_statements = 0
auth_type = scram-sha-256
auth_file = /etc/pgbouncer/userlist.txt
default_pool_size = 4
max_client_conn = 100
admin_users = postgres
EOF

cat > "$WORK_DIR/userlist.txt" <<'EOF'
"postgres" "hyperpg_secret"
EOF

chmod 644 "$WORK_DIR/pg_hba.conf" "$WORK_DIR/init-conformance.sql" "$WORK_DIR/pgbouncer.ini" "$WORK_DIR/userlist.txt"

docker network create "$NET_NAME" >/dev/null

# 1. pg-tls (ssl=on, server.crt, roles pgmd5/pgtrust/pgmtls) -> 127.0.0.1:15532
docker run -d \
  --name "$PG_TLS" \
  --network "$NET_NAME" \
  --network-alias pg-tls \
  -p 127.0.0.1:15532:5432 \
  -e POSTGRES_PASSWORD=hyperpg_secret \
  -e POSTGRES_DB=hyperpg_test \
  -e POSTGRES_INITDB_ARGS="--auth-host=scram-sha-256 --auth-local=trust" \
  -v "$CERT_DIR:/certs-ro:ro" \
  -v "$WORK_DIR/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" \
  -v "$WORK_DIR/init-conformance.sql:/docker-entrypoint-initdb.d/01-init.sql:ro" \
  postgres:17 \
  sh -c "mkdir -p /tmp/pgcerts && cp /certs-ro/server.crt /certs-ro/server.key /certs-ro/ca.crt /tmp/pgcerts/ && chown -R postgres:postgres /tmp/pgcerts && chmod 600 /tmp/pgcerts/server.key && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/pgcerts/server.crt -c ssl_key_file=/tmp/pgcerts/server.key -c ssl_ca_file=/tmp/pgcerts/ca.crt -c hba_file=/etc/postgresql/pg_hba.conf -c listen_addresses='*'" >/dev/null

# 2. pg-notls (ssl=off) -> 127.0.0.1:15533
docker run -d \
  --name "$PG_NOTLS" \
  --network "$NET_NAME" \
  --network-alias pg-notls \
  -p 127.0.0.1:15533:5432 \
  -e POSTGRES_PASSWORD=hyperpg_secret \
  -e POSTGRES_DB=hyperpg_test \
  -e POSTGRES_INITDB_ARGS="--auth-host=scram-sha-256 --auth-local=trust" \
  -v "$WORK_DIR/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" \
  -v "$WORK_DIR/init-conformance.sql:/docker-entrypoint-initdb.d/01-init.sql:ro" \
  postgres:17 \
  postgres -c ssl=off -c hba_file=/etc/postgresql/pg_hba.conf -c listen_addresses='*' >/dev/null

# 3. pg-wronghost (ssl=on, wrong.crt) -> 127.0.0.1:15534
docker run -d \
  --name "$PG_WRONGHOST" \
  --network "$NET_NAME" \
  --network-alias pg-wronghost \
  -p 127.0.0.1:15534:5432 \
  -e POSTGRES_PASSWORD=hyperpg_secret \
  -e POSTGRES_DB=hyperpg_test \
  -e POSTGRES_INITDB_ARGS="--auth-host=scram-sha-256 --auth-local=trust" \
  -v "$CERT_DIR:/certs-ro:ro" \
  -v "$WORK_DIR/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" \
  postgres:17 \
  sh -c "mkdir -p /tmp/pgcerts && cp /certs-ro/wrong.crt /certs-ro/wrong.key /certs-ro/ca.crt /tmp/pgcerts/ && chown -R postgres:postgres /tmp/pgcerts && chmod 600 /tmp/pgcerts/wrong.key && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/pgcerts/wrong.crt -c ssl_key_file=/tmp/pgcerts/wrong.key -c ssl_ca_file=/tmp/pgcerts/ca.crt -c hba_file=/etc/postgresql/pg_hba.conf -c listen_addresses='*'" >/dev/null

# 4. pg-expired (ssl=on, expired.crt) -> 127.0.0.1:15535
docker run -d \
  --name "$PG_EXPIRED" \
  --network "$NET_NAME" \
  --network-alias pg-expired \
  -p 127.0.0.1:15535:5432 \
  -e POSTGRES_PASSWORD=hyperpg_secret \
  -e POSTGRES_DB=hyperpg_test \
  -e POSTGRES_INITDB_ARGS="--auth-host=scram-sha-256 --auth-local=trust" \
  -v "$CERT_DIR:/certs-ro:ro" \
  -v "$WORK_DIR/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" \
  postgres:17 \
  sh -c "mkdir -p /tmp/pgcerts && cp /certs-ro/expired.crt /certs-ro/expired.key /certs-ro/ca.crt /tmp/pgcerts/ && chown -R postgres:postgres /tmp/pgcerts && chmod 600 /tmp/pgcerts/expired.key && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/pgcerts/expired.crt -c ssl_key_file=/tmp/pgcerts/expired.key -c ssl_ca_file=/tmp/pgcerts/ca.crt -c hba_file=/etc/postgresql/pg_hba.conf -c listen_addresses='*'" >/dev/null

wait_pg() {
  local name="$1"
  local ready=0
  for _ in $(seq 1 80); do
    if docker exec "$name" pg_isready -U postgres -d hyperpg_test >/dev/null 2>&1; then
      if docker exec "$name" psql -U postgres -d hyperpg_test -tAc "SELECT 1" >/dev/null 2>&1; then
        ready=1
        break
      fi
    fi
    sleep 0.5
  done
  if [ "$ready" -ne 1 ]; then
    echo "Container $name failed to become ready" >&2
    docker logs "$name" >&2 || true
    exit 1
  fi
}

echo "Waiting for PostgreSQL 17 conformance containers..."
wait_pg "$PG_TLS"
wait_pg "$PG_NOTLS"
wait_pg "$PG_WRONGHOST"
wait_pg "$PG_EXPIRED"

# 5. pgbouncer (transaction pooling, max_prepared_statements = 0) -> 127.0.0.1:16432
docker run -d \
  --name "$PGBOUNCER" \
  --network "$NET_NAME" \
  --network-alias pgbouncer \
  -p 127.0.0.1:16432:5432 \
  --entrypoint pgbouncer \
  -v "$WORK_DIR/pgbouncer.ini:/etc/pgbouncer/pgbouncer.ini:ro" \
  -v "$WORK_DIR/userlist.txt:/etc/pgbouncer/userlist.txt:ro" \
  edoburu/pgbouncer:latest \
  /etc/pgbouncer/pgbouncer.ini >/dev/null

echo "Waiting for PgBouncer ($PGBOUNCER)..."
PGB_READY=0
for _ in $(seq 1 60); do
  if docker exec "$PG_TLS" psql "postgres://postgres:hyperpg_secret@pgbouncer:5432/hyperpg_test?sslmode=disable" -tAc "SELECT 1" >/dev/null 2>&1; then
    PGB_READY=1
    break
  fi
  sleep 0.5
done

if [ "$PGB_READY" -ne 1 ]; then
  echo "PgBouncer container failed to become ready" >&2
  docker logs "$PGBOUNCER" >&2 || true
  exit 1
fi

export CONF_PG_TLS_PORT=15532
export CONF_PG_NOTLS_PORT=15533
export CONF_PG_WRONGHOST_PORT=15534
export CONF_PG_EXPIRED_PORT=15535
export CONF_PGBOUNCER_PORT=16432
export CONF_CERT_DIR="$CERT_DIR"

cd "$REPO_ROOT"
node --test "test/conformance/tls-scram-pgbouncer.test.ts"

if [ "$RUN_NATIVE" -eq 1 ]; then
  "$NATIVE_BIN"
fi
