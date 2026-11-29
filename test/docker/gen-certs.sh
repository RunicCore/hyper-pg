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

# 5. Separate untrusted self-signed CA for negative verify-ca testing
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout "$OUT_DIR/untrusted-ca.key" \
  -out "$OUT_DIR/untrusted-ca.crt" \
  -subj "/CN=hyperpg-untrusted-ca" >/dev/null 2>&1

chmod 600 "$OUT_DIR/untrusted-ca.key"

# 6. Expired server cert (2020-01-01 to 2020-01-02) signed by ca.crt via ephemeral openssl ca dir
CA_TMP_DIR="$OUT_DIR/.ca-expired-tmp"
mkdir -p "$CA_TMP_DIR/newcerts"
: > "$CA_TMP_DIR/index.txt"
echo "1001" > "$CA_TMP_DIR/serial"

cat > "$CA_TMP_DIR/ca.cnf" <<EOF
[ca]
default_ca = CA_default

[CA_default]
dir = $CA_TMP_DIR
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
serial = \$dir/serial
default_md = sha256
policy = policy_anything
x509_extensions = v3_expired
unique_subject = no

[policy_anything]
commonName = supplied

[v3_expired]
basicConstraints = CA:FALSE
keyUsage = digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
EOF

openssl req -newkey rsa:2048 -nodes \
  -keyout "$OUT_DIR/expired.key" \
  -out "$OUT_DIR/expired.csr" \
  -subj "/CN=localhost" >/dev/null 2>&1

openssl ca -config "$CA_TMP_DIR/ca.cnf" \
  -cert "$OUT_DIR/ca.crt" \
  -keyfile "$OUT_DIR/ca.key" \
  -in "$OUT_DIR/expired.csr" \
  -out "$OUT_DIR/expired.crt" \
  -startdate 20200101000000Z \
  -enddate 20200102000000Z \
  -batch -notext >/dev/null 2>&1

chmod 600 "$OUT_DIR/expired.key"

rm -rf "$CA_TMP_DIR"
rm -f "$OUT_DIR"/*.csr "$OUT_DIR"/*.ext "$OUT_DIR"/*.srl
echo "Generated test TLS certificates in $OUT_DIR"
