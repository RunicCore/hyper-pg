# hyper-pg

Full-featured PostgreSQL wire protocol v3.0 client written in strict TypeScript for **HyperTS native** and **Node.js 24+**. Zero `libpq` C dependency, zero third-party runtime packages, zero module-level heap state in core, a standalone `hyper-pg/sql` adapter (`createPgSqlDb` / `PgSqlDatabase`), and pay-only-for-what-you-reach optional subpaths (`./realms`, `./di`, `./schema`).

## Features

- **Wire v3.0 codec & streaming framing:** O(n) length-prefixed decoder with idle buffer shrinking, `#simd` (`U8x16.findByte`) C-string & PG array lexing, reusable zero-alloc `WireWriteCursor` (`TextEncoder.encodeInto`), and `cork()`/`uncork()` write batching.
- **Universal `await using` disposal:** Idempotent `[Symbol.asyncDispose]()` on `PgClient`, `PgPool`, `PgTransaction`, `PgCursor`, `CopyStream`, `PgListener`, `PgSqlDatabase`, and `PgRealmHandle`.
- **TLS & authentication:** All 5 `sslmode` levels (`disable`, `prefer`, `require`, `verify-ca`, `verify-full`), STARTTLS (`postgres`) and PostgreSQL 17 direct ALPN (`direct`), `SCRAM-SHA-256`, `SCRAM-SHA-256-PLUS` with ASN.1 DER X.509 channel binding and SASLprep, `MD5`, and opt-in cleartext.
- **Binary + text type codecs:** Instance-owned `TypeRegistry` with full binary and text codecs (`int8` as `bigint`, exact `numeric` with `±Infinity`/`NaN`, `timestamptz` with `±infinity` and opt-in `micros` mode, `bytea`, `uuid`, `inet`/`cidr`, `interval`, `json`/`jsonb`, and multi-dimensional arrays).
- **Extended query engine:** FIFO command serialization, safe 1-RTT text cache-miss / binary cache-hit LRU prepared statement cache, zero-matrix `forEachRow()` streaming callback, explicit `prepare()`, `simple()` multi-statement DDL, concurrent-read `pipeline()`, and cached-plan invalidation retry.
- **Transactions & cancellation:** Scoped `PgTransaction` with post-settle handle invalidation, nested `savepoint()`, `transactionWithRetry()` for SQLSTATE `40001`/`40P01`, and out-of-band `CancelRequest` via `AbortSignal` and `queryTimeoutMs`.
- **Streaming & pub/sub:** Named portal `PgCursor`, backpressure-aware `copyIn()` / `copyOut()`, and dedicated reconnecting `PgListener` (`LISTEN`/`NOTIFY`).
- **Pooling & HA:** Single-realm `PgPool` with unref'd idle shrinking, jittered `maxLifetimeMs` replenishment, release hygiene (`ROLLBACK`, `RESET ALL`, `DISCARD ALL`), PgBouncer transaction-pooling mode, and all 6 libpq `targetSessionAttrs` multi-host HA modes.
- **Official SQL adapter & optional HyperTS subpaths:** Standalone `hyper-pg/sql` (`createPgSqlDb` / `PgSqlDatabase`), core `createPgSqlDriver()` / `createHyperSqlCompatClient()`, plus optional `hyper-pg/realms`, `hyper-pg/di`, and `hyper-pg/schema`.

## Runtime Compatibility (Node.js vs HyperTS)

Core `hyper-pg` has **zero runtime dependencies** and builds and runs in plain Node.js without installing any `@hyperts/*` packages. The optional subpaths and native compilation require their matching `@hyperts/*` peer packages:

| Entrypoint / Feature | Plain Node.js (no `@hyperts/*`) | HyperTS Native | Notes |
| --- | --- | --- | --- |
| `hyper-pg` (`PgClient`, `PgPool`, `PgTransaction`, `PgCursor`, `copyIn`/`copyOut`, `PgListener`, `TypeRegistry`, `createPgSqlDriver`, `createHyperSqlCompatClient`, 6-mode HA, TLS/ALPN/SCRAM, PgBouncer) | **Yes** | **Yes** | Uses built-in `node:*` modules in Node (`dist/index.js`) and `@hyperts/sys/*` under `"native"` builds. |
| `hyper-pg/sql` (`createPgSqlDb`, `PgSqlDatabase`, `PgSqlDb`, `PgSqlTx`, `PgSqlPipeline`) | **Yes** | **Yes** | Zero `@hyperts/*` dependencies; works identically in Node.js 24+ and HyperTS native. |
| `hyper-pg/realms` (`PgRealmHandle`) | **HyperTS only** | **Yes** | Requires `@hyperts/threads` (`realmLocal`, `freeze`/`build`, `serve`). Designed for HyperTS multi-threaded worker realms. |
| `hyper-pg/di` (`PgModule`, `PG_POOL`, `ManagedPgLifecycle`) | Requires `@hyperts/di` | **Yes** | Optional peer dependency `@hyperts/di`. |
| `hyper-pg/schema` (`typedQuery`, `typedOne`, `typedMaybeOne`, `PgBytes`) | Requires `@hyperts/schema` + explicit `plan` | **Yes** (auto `plan`) | Omitting the 5th `plan` argument relies on the **HyperTS compiler** to synthesize `PlanOf<TRow>` at compile time. In plain Node.js without the HyperTS compiler, pass an explicit `PlanOf<TRow>` as the 5th argument. |
| Standalone native binary (`hyperts build`) | **HyperTS only** | **Yes** | Requires `@hyperts/compiler` and `@hyperts/sys`. |

## Installation

```bash
npm install hyper-pg
```

Requires Node.js `>=24` (or HyperTS native). Core `hyper-pg` and `hyper-pg/sql` have **zero runtime dependencies** and require no `@hyperts/*` packages.

## Quick Start

### Single Client (`PgClient`), `forEachRow()` & `await using` Disposal

```ts
import { PgClient, pgInt4, pgText } from 'hyper-pg'

await using client = await PgClient.connect({
  url: 'postgres://app:secret@127.0.0.1:5432/mydb?sslmode=prefer',
})

const res = await client.query(
  'SELECT id, name FROM users WHERE id = $1 AND role = $2',
  [pgInt4(42), pgText('admin')],
)
for (const row of res.rows) {
  console.log(row.get('id'), row.get('name'))
}

// Zero-matrix synchronous row streaming (also available on PgPool, PgTransaction, PgExclusiveSession, PgSqlDb, and PgRealmHandle)
await client.forEachRow('SELECT id, name FROM users LIMIT $1', [100], (row) => {
  console.log(row[0], row[1])
})
// Automatically calls client.close() on scope exit (idempotent)
```

### Connection Pool (`PgPool`), Transactions, Savepoints & Retries

```ts
import { PgPool } from 'hyper-pg'

const pool = new PgPool({
  url: 'postgres://app:secret@127.0.0.1:5432/mydb',
  min: 2,
  max: 10,
  idleTimeoutMs: 30_000,
  maxLifetimeMs: 3_600_000,
  acquireTimeoutMs: 5_000,
})

try {
  await pool.transactionWithRetry(
    async (tx) => {
      await tx.query('UPDATE accounts SET balance = balance - $1 WHERE id = $2', [100, 1])
      await tx.savepoint(async (sp) => {
        await sp.query('INSERT INTO audit_log(action) VALUES ($1)', ['debit'])
      })
      await tx.query('UPDATE accounts SET balance = balance + $1 WHERE id = $2', [100, 2])
    },
    { isolationLevel: 'serializable', maxAttempts: 5 },
  )
} finally {
  await pool.close()
}
```

### Pipelining

```ts
const results = await pool.pipeline([
  { sql: 'SELECT count(*) AS total FROM users' },
  { sql: 'SELECT id, email FROM users WHERE active = $1 LIMIT 10', params: [true] },
])

for (const item of results) {
  if (item.kind === 'ok') {
    console.log(item.result.rows)
  } else if (item.kind === 'err') {
    console.error(item.error.code, item.error.message)
  }
}
```

### Streaming Cursors

```ts
await pool.transaction(async (tx) => {
  await using cursor = await tx.cursor(
    'SELECT id, payload FROM events WHERE created_at >= $1',
    [new Date('2026-01-01T00:00:00Z')],
    { batchSize: 500 },
  )
  for await (const batch of cursor) {
    console.log('processed batch:', batch.length)
  }
})
```

### COPY IN / COPY OUT

```ts
import { PgClient, copyIn, copyOut } from 'hyper-pg'

await using client = await PgClient.connect({ url: 'postgres://app:secret@127.0.0.1:5432/mydb' })
const encoder = new TextEncoder()
const copyRes = await copyIn(
  client,
  'COPY metrics(ts, value) FROM STDIN WITH (FORMAT csv)',
  [encoder.encode('2026-01-01T00:00:00Z,42\n'), encoder.encode('2026-01-01T00:01:00Z,43\n')],
)
console.log('copied rows:', copyRes.rowCount)

await using stream = copyOut(client, 'COPY metrics TO STDOUT WITH (FORMAT csv)')
for await (const chunk of stream) {
  console.log('chunk bytes:', chunk.length)
}
```

### Dedicated LISTEN / NOTIFY

```ts
import { PgListener } from 'hyper-pg'

await using listener = new PgListener({
  url: 'postgres://app:secret@127.0.0.1:5432/mydb',
  reconnect: true,
})

await listener.connect()
await listener.listen('job_events')

for await (const ev of listener.events()) {
  if (ev.kind === 'notification') {
    console.log(ev.channel, ev.payload)
    break
  } else if (ev.kind === 'reconnected') {
    console.log('re-subscribed:', ev.channels)
  }
}
```

### Multi-Host HA & PgBouncer

```ts
import { PgPool } from 'hyper-pg'

// Primary + Standby failover (all 6 libpq targetSessionAttrs modes supported)
const haPool = new PgPool({
  url: 'postgresql://app:secret@pg-primary:5432,pg-standby:5432/mydb?target_session_attrs=read-write',
  max: 16,
})

// PgBouncer transaction pooling (automatically uses unnamed prepared statements)
const bouncerPool = new PgPool({
  url: 'postgres://app:secret@127.0.0.1:6432/mydb',
  pgbouncerMode: true,
  max: 32,
})
```

### HyperTS Multi-Realm (`hyper-pg/realms`) *(Requires `@hyperts/threads`)*

```ts
import { build, freeze, realmLocal, serve } from '@hyperts/threads'
import { PgRealmHandle, type RealmPgConfig } from 'hyper-pg/realms'

const cfg = freeze(
  build((): RealmPgConfig => ({
    url: 'postgres://app:secret@127.0.0.1:5432/mydb',
    max: 4,
  })),
)
const db = realmLocal(() => new PgRealmHandle(cfg))

const server = await serve({ port: 8080, realms: 4 }, async () => {
  const res = await db.get().pool().query('SELECT now() AS ts')
  return new Response(String(res.rows[0]?.get('ts')))
})
// On server.close(), each realm automatically calls [Symbol.asyncDispose]() -> pool.close()
```

### Dependency Injection (`hyper-pg/di`) *(Requires `@hyperts/di`)*

```ts
import { Module, start } from '@hyperts/di'
import type { PgPool } from 'hyper-pg'
import { PG_POOL, PgModule } from 'hyper-pg/di'

class AppModule {}
Module({
  imports: [PgModule.forRoot({ url: 'postgres://app:secret@127.0.0.1:5432/mydb', max: 8 })],
})(AppModule)

const container = await start(AppModule)
const pool = container.get<PgPool>(PG_POOL)
await pool.query('SELECT 1')
await container.close() // closes pool via ManagedPgLifecycle.onApplicationShutdown()
```

### Typed Schema Queries (`hyper-pg/schema`) *(Requires `@hyperts/schema`; auto-plan requires HyperTS compiler)*

```ts
import { typedOne, type PgBytes } from 'hyper-pg/schema'

interface Account {
  readonly id: bigint
  readonly email: string
  readonly createdAt: Date
  readonly keyHash: PgBytes
}

// HyperTS compiler fills the 5th `plan` argument automatically at build time.
// In plain Node.js (without the HyperTS compiler), pass an explicit PlanOf<Account> as the 5th argument.
const account = await typedOne<Account>(
  pool,
  'SELECT id, email, created_at AS "createdAt", key_hash AS "keyHash" FROM accounts WHERE id = $1',
  [42n],
)
```

### Using Optional Subpaths Together *(HyperTS Framework)*

Because `PgPool`, `PgClient`, `PgTransaction`, and `PgRealmHandle` all implement `PgQueryable`, the optional subpaths compose directly.

#### DI + Schema (single-realm service)

```ts
import { Module, describeClass, start } from '@hyperts/di'
import type { PgPool } from 'hyper-pg'
import { PG_POOL, PgModule } from 'hyper-pg/di'
import { typedOne, typedQuery } from 'hyper-pg/schema'

interface Account {
  readonly id: bigint
  readonly email: string
  readonly balance: string
}

class AccountRepo {
  private readonly pool: PgPool
  constructor(pool: PgPool) {
    this.pool = pool
  }

  getById(id: bigint): Promise<Account> {
    return typedOne<Account>(
      this.pool,
      'SELECT id, email, balance FROM accounts WHERE id = $1',
      [id],
    )
  }

  listTop(limit: number): Promise<Account[]> {
    return typedQuery<Account>(
      this.pool,
      'SELECT id, email, balance FROM accounts ORDER BY id LIMIT $1',
      [limit],
    )
  }
}
describeClass(AccountRepo, { params: [PG_POOL] })

class AppModule {}
Module({
  imports: [PgModule.forRoot({ url: 'postgres://app:secret@127.0.0.1:5432/mydb', max: 10 })],
  providers: [AccountRepo],
})(AppModule)

const container = await start(AppModule)
try {
  const repo = container.get<AccountRepo>(AccountRepo)
  const account = await repo.getById(1n)
  console.log(account.email)
} finally {
  await container.close() // ManagedPgLifecycle drains and closes PgPool automatically
}
```

#### Realms + Schema (multi-realm HyperTS server)

```ts
import { build, freeze, realmLocal, serve } from '@hyperts/threads'
import { PgRealmHandle, type RealmPgConfig } from 'hyper-pg/realms'
import { typedMaybeOne } from 'hyper-pg/schema'

interface UserRow {
  readonly id: bigint
  readonly name: string
}

// Share immutable config across worker realms (4 connections per realm)
const cfg = freeze(
  build((): RealmPgConfig => ({
    url: 'postgres://app:secret@127.0.0.1:5432/mydb',
    max: 4,
    pgbouncerMode: true,
  })),
)
const db = realmLocal(() => new PgRealmHandle(cfg))

const server = await serve({ port: 8080, realms: 4 }, async () => {
  // PgRealmHandle implements PgQueryable, so it plugs straight into hyper-pg/schema
  const user = await typedMaybeOne<UserRow>(
    db.get(),
    'SELECT id, name FROM users WHERE id = $1',
    [1n],
  )
  return new Response(user !== undefined ? user.name : 'not found')
})
// If you also use @hyperts/di inside each realm, bind { provide: PG_POOL, useFactory: () => db.get().pool() }
```

### Official SQL Adapter (`hyper-pg/sql`) *(Works in both Node.js and HyperTS)*

```ts
import { createPgSqlDb } from 'hyper-pg/sql'

await using db = createPgSqlDb({
  url: 'postgres://app:secret@127.0.0.1:5432/mydb',
  max: 10,
})

const qUser = { name: 'get_user', text: 'SELECT id, name FROM users WHERE id = $1', writes: false }
const user = await db.one(qUser, [1n])
await db.forEachRow(qUser, [1n], (row) => {
  console.log(row[0], row[1])
})
```

### `@exprtlabs/hyper-sql` Driver Seam (`PgSqlDriver`) *(Works in both Node.js and HyperTS)*

```ts
import { createHyperSqlCompatClient, createPgSqlDriver } from 'hyper-pg'

const driver = createPgSqlDriver(pool)
const rows = await driver.queryRows('SELECT id, name FROM users WHERE active = $1', [true])
const exec = await driver.exec('UPDATE users SET active = false WHERE id = $1', [99])

// Drop-in compat client for hyper-sql postgres(client) adapter
const compat = createHyperSqlCompatClient(pool)
const res = await compat.query({ text: 'SELECT 1', values: [], rowMode: 'array' })
```

## Benchmarks

Measured head-to-head against `node-postgres` (`pg` `8.23.1`) on the same live Docker PostgreSQL 17 container (`sslmode=disable`, Apple Silicon macOS, Node.js `v24.21.0`, HyperTS `--release`, 3-round medians at load `{3.25, 2.73, 2.30}`):

| Workload | `pg` `8.23.1` (Node 24) | `hyper-pg` (Node 24) | `hyper-pg` (HyperTS Native `--release`) |
| --- | ---: | ---: | ---: |
| **1. Sequential prepared (5,000 queries)** | 814 ms *(6,143 ops/s)* | 794 ms *(6,297 ops/s, **1.03x**)* | **778 ms** *(6,427 ops/s, **1.05x**)* |
| **2. Pipelined / Batch 50×100 (5,000 queries)** | 783 ms *(6,386 ops/s)* | 27 ms *(185,185 ops/s, **29x** vs `pg`)* | **20 ms** *(250,000 ops/s, **39x** vs `pg`)* |
| **3. Decode wide rows (10,000 × 7 cols, `rowMode: 'array'`)** | 13 ms *(769k rows/s)* | **11 ms** *(909k rows/s, **1.18x**)* | 17 ms *(588k rows/s)* |
| **Total wall time** (`/usr/bin/time -p`, median) | 1.66 s | 0.96 s *(**1.73x**)* | **0.82 s** *(**2.02x** faster than `pg`)* |
| **Total client CPU (user + sys, median)** | 0.23 s + 0.11 s = **0.34 s** | 0.35 s + 0.07 s = **0.42 s** | **0.05 s + 0.05 s = 0.10 s** *(**4.6x** less user CPU, **3.4x** less total CPU than `pg`)* |

Notes:
- **Sequential 5k** is ~85% Docker loopback TCP RTT + PostgreSQL server latency.
- **Pipelined 50×100**: `hyper-pg` sends true PostgreSQL v3.0 wire pipelines (`client.pipeline()`); `pg` has no wire pipelining and serializes queued `Promise.all` queries internally.
- **Wide rows** decode `int4`, `int8`, `numeric`, `text`, `uuid`, `timestamptz`, and `bool`. `hyper-pg` decodes binary wire frames in-place into `BigInt`, base-10000 `numeric`, formatted `uuid`, and `Date`, whereas `pg` returns `int8`, `numeric`, and `uuid` as raw text strings.

Run the benchmark locally against any PostgreSQL server:

```bash
# Node 24
PG_URL="postgres://postgres:postgres@127.0.0.1:5432/postgres?sslmode=disable" \
  node bench/bench-node.ts

# HyperTS Native (--release)
mkdir -p .hyperts
printf '{"extends":"../tsconfig.json","include":[],"files":["../bench/bench-native.ts"]}\n' > .hyperts/tsconfig.bench.json
npx hyperts build .hyperts/tsconfig.bench.json --out .hyperts/hyperpg-bench --release
PG_URL="postgres://postgres:postgres@127.0.0.1:5432/postgres?sslmode=disable" \
  .hyperts/hyperpg-bench/app-release
```

## Development & Test Commands

```bash
# Build standalone core dist/ (requires zero @hyperts/* packages)
npm run build:core

# Build all 5 entrypoints (core, sql, realms, di, schema)
npm run build

# Verify packed npm tarball (ESM runtime import + nodenext consumer typecheck)
npm run verify:pack

# Dual strict typecheck (HyperTS native conditions + Node 24)
npm run typecheck

# In-process unit test suite
npm test

# Offline conformance suite (libpq URI, 1-byte TCP fragmentation fuzz, libpq_pipeline)
npm run test:conformance

# Live Docker PostgreSQL 17 standalone, HA, and 5-container TLS/SCRAM/PgBouncer conformance suites
./test/docker/run-standalone.sh
./test/docker/run-ha.sh
./test/docker/run-conformance.sh
```

See [API.md](./API.md) for the complete public API reference, configuration tables, OID type mappings, and structured error code catalog.
