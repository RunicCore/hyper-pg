#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cd "$ROOT_DIR"

npm run build
TARBALL="$(npm pack --pack-destination "$TMP_DIR" | tail -n 1)"

CONSUMER_DIR="$TMP_DIR/consumer"
PKG_DIR="$CONSUMER_DIR/node_modules/hyper-pg"
mkdir -p "$PKG_DIR"
tar -xzf "$TMP_DIR/$TARBALL" -C "$PKG_DIR" --strip-components=1

# (a) Verify zero relative .ts specifiers remain in dist/**/*.d.ts
node -e '
import { readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"

function walk(dir, acc) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name)
    if (e.isDirectory()) walk(p, acc)
    else if (e.isFile() && e.name.endsWith(".d.ts")) acc.push(p)
  }
}

const files = []
walk(process.argv[1], files)
if (files.length === 0) {
  throw new Error("No .d.ts files found in unpacked dist/")
}
for (const f of files) {
  const src = readFileSync(f, "utf8")
  let i = 0
  while (i < src.length) {
    const ch = src.charCodeAt(i)
    if (ch === 39 || ch === 34) {
      const q = ch
      const start = i + 1
      i += 1
      while (i < src.length) {
        if (src.charCodeAt(i) === 92) { i += 2; continue }
        if (src.charCodeAt(i) === q) break
        i += 1
      }
      const lit = src.slice(start, i)
      if ((lit.startsWith("./") || lit.startsWith("../")) && lit.endsWith(".ts") && !lit.endsWith(".d.ts")) {
        throw new Error(`Relative .ts specifier found in ${f}: ${lit}`)
      }
    }
    i += 1
  }
}
console.log(`Checked ${files.length} .d.ts files: 0 relative .ts specifiers`)
' "$PKG_DIR/dist"

# (b) Verify LICENSE is present in unpacked tarball
test -f "$PKG_DIR/LICENSE"

# (c) Verify Node 24 runtime ESM import of hyper-pg and hyper-pg/sql with zero @hyperts/* installed
cat > "$CONSUMER_DIR/package.json" <<'EOF'
{
  "name": "hyper-pg-pack-consumer",
  "private": true,
  "type": "module"
}
EOF

(
  cd "$CONSUMER_DIR"
  node -e '
import * as core from "hyper-pg"
import * as sql from "hyper-pg/sql"

if (typeof core.PgClient !== "function") throw new Error("Missing PgClient")
if (typeof core.PgPool !== "function") throw new Error("Missing PgPool")
if (typeof core.TypeRegistry !== "function") throw new Error("Missing TypeRegistry")
if (typeof core.createPgSqlDriver !== "function") throw new Error("Missing createPgSqlDriver")
if (typeof sql.createPgSqlDb !== "function") throw new Error("Missing createPgSqlDb")
if (typeof sql.PgSqlDatabase !== "function") throw new Error("Missing PgSqlDatabase")
console.log("ESM runtime import check passed (zero @hyperts/* installed)")
'
)

# (d) Verify tsc --module nodenext --moduleResolution nodenext --strict --skipLibCheck false --noEmit
mkdir -p "$CONSUMER_DIR/node_modules/@types"
ln -sfn "$ROOT_DIR/node_modules/@types/node" "$CONSUMER_DIR/node_modules/@types/node"

cat > "$CONSUMER_DIR/check-core.ts" <<'EOF'
import { PgClient, PgPool, TypeRegistry, type PgPoolConfig, type QueryResult } from 'hyper-pg'
import { createPgSqlDb, PgSqlDatabase, type PgSqlDb, type SqlQuery } from 'hyper-pg/sql'

const cfg: PgPoolConfig = { host: '127.0.0.1', port: 5432, ssl: { mode: 'disable' } }
const pool: PgPool = new PgPool(cfg)
const db: PgSqlDb = createPgSqlDb(pool)
const reg: TypeRegistry = new TypeRegistry()
const q: SqlQuery = { name: 'ping', text: 'SELECT 1', writes: false }
void PgClient
void PgSqlDatabase
void reg
void db.forEachRow(q, [], (_row) => {})
const _checkQuery: Promise<QueryResult> | undefined = undefined
void _checkQuery
EOF

cat > "$CONSUMER_DIR/tsconfig.core.json" <<'EOF'
{
  "compilerOptions": {
    "target": "ES2023",
    "lib": ["ES2023", "ESNext.Disposable"],
    "module": "NodeNext",
    "moduleResolution": "NodeNext",
    "strict": true,
    "skipLibCheck": false,
    "noEmit": true,
    "types": ["node"]
  },
  "files": ["check-core.ts"]
}
EOF

(cd "$CONSUMER_DIR" && "$ROOT_DIR/node_modules/.bin/tsc" -p tsconfig.core.json)

# Link optional @hyperts/{di,schema,threads} peers and verify subpath type declarations
mkdir -p "$CONSUMER_DIR/node_modules/@hyperts"
ln -sfn "$ROOT_DIR/node_modules/@hyperts/di" "$CONSUMER_DIR/node_modules/@hyperts/di"
ln -sfn "$ROOT_DIR/node_modules/@hyperts/schema" "$CONSUMER_DIR/node_modules/@hyperts/schema"
ln -sfn "$ROOT_DIR/node_modules/@hyperts/threads" "$CONSUMER_DIR/node_modules/@hyperts/threads"

cat > "$CONSUMER_DIR/check-subpaths.ts" <<'EOF'
import { PgRealmHandle, realmConfigToPoolConfig, type RealmPgConfig } from 'hyper-pg/realms'
import { PG_POOL, PgModule, ManagedPgLifecycle } from 'hyper-pg/di'
import { typedQuery, typedOne, typedMaybeOne, PgBytesSerde, type PgBytes } from 'hyper-pg/schema'

const rcfg: RealmPgConfig = { host: '127.0.0.1', port: 5432, sslMode: 'disable' }
const pcfg = realmConfigToPoolConfig(rcfg)
void PgRealmHandle
void PG_POOL
void PgModule
void ManagedPgLifecycle
void typedQuery
void typedOne
void typedMaybeOne
void PgBytesSerde
void pcfg
type _CheckBytes = PgBytes
EOF

cat > "$CONSUMER_DIR/tsconfig.subpaths.json" <<'EOF'
{
  "compilerOptions": {
    "target": "ES2023",
    "lib": ["ES2023", "ESNext.Disposable"],
    "module": "NodeNext",
    "moduleResolution": "NodeNext",
    "allowImportingTsExtensions": true,
    "strict": true,
    "skipLibCheck": false,
    "noEmit": true,
    "types": ["node"]
  },
  "files": ["check-subpaths.ts"]
}
EOF

(cd "$CONSUMER_DIR" && "$ROOT_DIR/node_modules/.bin/tsc" -p tsconfig.subpaths.json)

echo "VERIFY_PACK_OK"
