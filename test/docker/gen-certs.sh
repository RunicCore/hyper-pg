#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ] || [ -z "$1" ]; then
  echo "Usage: $0 <output-dir>" >&2
  exit 1
fi

OUT_DIR="$1"
mkdir -p "$OUT_DIR"

# 1. Self-signed CA
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout "$OUT_DIR/ca.key" \
  -out "$OUT_DIR/ca.crt" \
  -subj "/CN=hyperpg-test-ca" >/dev/null 2>&1

# 2. Server cert with SAN DNS:localhost,IP:127.0.0.1
cat > "$OUT_DIR/server.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF

openssl req -newkey rsa:2048 -nodes \
  -keyout "$OUT_DIR/server.key" \
  -out "$OUT_DIR/server.csr" \
  -subj "/CN=localhost" >/dev/null 2>&1

openssl x509 -req -days 365 \
  -in "$OUT_DIR/server.csr" \
  -CA "$OUT_DIR/ca.crt" \
  -CAkey "$OUT_DIR/ca.key" \
  -CAcreateserial \
  -extfile "$OUT_DIR/server.ext" \
  -out "$OUT_DIR/server.crt" >/dev/null 2>&1

chmod 600 "$OUT_DIR/server.key"

# 3. Client cert (CN=pgmtls) for mTLS authentication
cat > "$OUT_DIR/client.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
EOF

openssl req -newkey rsa:2048 -nodes \
  -keyout "$OUT_DIR/client.key" \
  -out "$OUT_DIR/client.csr" \
  -subj "/CN=pgmtls" >/dev/null 2>&1

openssl x509 -req -days 365 \
  -in "$OUT_DIR/client.csr" \
  -CA "$OUT_DIR/ca.crt" \
  -CAkey "$OUT_DIR/ca.key" \
  -CAcreateserial \
  -extfile "$OUT_DIR/client.ext" \
  -out "$OUT_DIR/client.crt" >/dev/null 2>&1

chmod 600 "$OUT_DIR/client.key"

# 4. Wrong-hostname server cert (CN=wrong.example.com) for verify-full vs verify-ca testing
cat > "$OUT_DIR/wrong.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:wrong.example.com
EOF

openssl req -newkey rsa:2048 -nodes \
  -keyout "$OUT_DIR/wrong.key" \
  -out "$OUT_DIR/wrong.csr" \
  -subj "/CN=wrong.example.com" >/dev/null 2>&1

openssl x509 -req -days 365 \
  -in "$OUT_DIR/wrong.csr" \
  -CA "$OUT_DIR/ca.crt" \
  -CAkey "$OUT_DIR/ca.key" \
  -CAcreateserial \
  -extfile "$OUT_DIR/wrong.ext" \
  -out "$OUT_DIR/wrong.crt" >/dev/null 2>&1

chmod 600 "$OUT_DIR/wrong.key"

rm -f "$OUT_DIR"/*.csr "$OUT_DIR"/*.ext "$OUT_DIR"/*.srl
echo "Generated test TLS certificates in $OUT_DIR"
