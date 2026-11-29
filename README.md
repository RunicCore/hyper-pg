# hyper-pg

Full-featured PostgreSQL wire protocol v3.0 client written in strict TypeScript for **HyperTS native** and **Node.js 24+**. Zero `libpq` C dependency, zero third-party runtime packages, zero module-level heap state in core, and pay-only-for-what-you-reach optional subpaths (`./realms`, `./di`, `./schema`).

## Features

- **Wire v3.0 codec & streaming framing:** O(n) length-prefixed decoder with idle buffer shrinking, C-string NUL validation, and `cork()`/`uncork()` owned write batching.
- **TLS & authentication:** All 5 `sslmode` levels (`disable`, `prefer`, `require`, `verify-ca`, `verify-full`), STARTTLS (`postgres`) and PostgreSQL 17 direct ALPN (`direct`), `SCRAM-SHA-256`, `SCRAM-SHA-256-PLUS` with ASN.1 DER X.509 channel binding and SASLprep, `MD5`, and opt-in cleartext.
- **Binary + text type codecs:** Instance-owned `TypeRegistry` with full binary and text codecs (`int8` as `bigint`, exact `numeric` with `±Infinity`/`NaN`, `timestamptz` with `±infinity` and opt-in `micros` mode, `bytea`, `uuid`, `inet`/`cidr`, `interval`, `json`/`jsonb`, and multi-dimensional arrays).
- **Extended query engine:** FIFO command serialization, safe 1-RTT text cache-miss / binary cache-hit LRU prepared statement cache, explicit `prepare()`, `simple()` multi-statement DDL, concurrent-read `pipeline()`, and cached-plan invalidation retry.
- **Transactions & cancellation:** Scoped `PgTransaction` with post-settle handle invalidation, nested `savepoint()`, `transactionWithRetry()` for SQLSTATE `40001`/`40P01`, and out-of-band `CancelRequest` via `AbortSignal` and `queryTimeoutMs`.
- **Streaming & pub/sub:** Named portal `PgCursor`, backpressure-aware `copyIn()` / `copyOut()`, and dedicated reconnecting `PgListener` (`LISTEN`/`NOTIFY`).
- **Pooling & HA:** Single-realm `PgPool` with idle shrinking, jittered `maxLifetimeMs` replenishment, release hygiene (`ROLLBACK`, `RESET ALL`, `DISCARD ALL`), PgBouncer transaction-pooling mode, and all 6 libpq `targetSessionAttrs` multi-host HA modes.
- **Optional HyperTS subpaths & SQL seam:** `hyper-pg/realms`, `hyper-pg/di`, `hyper-pg/schema`, plus core `createPgSqlDriver()` / `createHyperSqlCompatClient()` for `@exprtlabs/hyper-sql`.

## Installation & Local Linking

`hyper-pg` is a private ESM TypeScript package targeting Node.js `>=24` and HyperTS native. Conditional package `#imports` (`#net`, `#tls`, `#crypto`, `#url`, `#buffer`) resolve automatically to `@hyperts/sys/*` under `"native"` builds and to `node:*` under Node.js 24+.

```bash
# Link local @hyperts/* workspace packages and TypeScript into node_modules
./scripts/link-deps.sh
```

## Quick Start

### Single Client (`PgClient`)

```ts
import { PgClient, pgInt4, pgText } from 'hyper-pg'

const client = await PgClient.connect({
  url: 'postgres://app:secret@127.0.0.1:5432/mydb?sslmode=prefer',
})

try {
  const res = await client.query(
    'SELECT id, name FROM users WHERE id = $1 AND role = $2',
    [pgInt4(42), pgText('admin')],
  )
  for (const row of res.rows) {
    console.log(row.get('id'), row.get('name'))
  }
} finally {
  await client.close()
}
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
  const cursor = await tx.cursor(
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

const client = await PgClient.connect({ url: 'postgres://app:secret@127.0.0.1:5432/mydb' })
try {
  const encoder = new TextEncoder()
  const copyRes = await copyIn(
    client,
    'COPY metrics(ts, value) FROM STDIN WITH (FORMAT csv)',
    [encoder.encode('2026-01-01T00:00:00Z,42\n'), encoder.encode('2026-01-01T00:01:00Z,43\n')],
  )
  console.log('copied rows:', copyRes.rowCount)

  for await (const chunk of copyOut(client, 'COPY metrics TO STDOUT WITH (FORMAT csv)')) {
    console.log('chunk bytes:', chunk.length)
  }
} finally {
  await client.close()
}
```

### Dedicated LISTEN / NOTIFY

```ts
import { PgListener } from 'hyper-pg'

const listener = new PgListener({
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
await listener.close()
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

### HyperTS Multi-Realm (`hyper-pg/realms`)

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

### Dependency Injection (`hyper-pg/di`)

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

### Typed Schema Queries (`hyper-pg/schema`)

```ts
import { typedOne, type PgBytes } from 'hyper-pg/schema'

interface Account {
  readonly id: bigint
  readonly email: string
  readonly createdAt: Date
  readonly keyHash: PgBytes
}

// HyperTS fills the trailing `plan` argument at build time (Node callers can pass an explicit PlanOf<Account>)
const account = await typedOne<Account>(
  pool,
  'SELECT id, email, created_at AS "createdAt", key_hash AS "keyHash" FROM accounts WHERE id = $1',
  [42n],
)
```

### `@exprtlabs/hyper-sql` Driver Seam (`PgSqlDriver`)

```ts
import { createHyperSqlCompatClient, createPgSqlDriver } from 'hyper-pg'

const driver = createPgSqlDriver(pool)
const rows = await driver.queryRows('SELECT id, name FROM users WHERE active = $1', [true])
const exec = await driver.exec('UPDATE users SET active = false WHERE id = $1', [99])

// Drop-in compat client for hyper-sql postgres(client) adapter
const compat = createHyperSqlCompatClient(pool)
const res = await compat.query({ text: 'SELECT 1', values: [], rowMode: 'array' })
```

## Development & Test Commands

```bash
# Dual strict typecheck (HyperTS native conditions + Node 24 exactOptionalPropertyTypes)
npm run typecheck

# In-process unit test suite (Node 24+)
npm test

# Docker PostgreSQL 17 integration suite
npm run test:integration
```

See [API.md](./API.md) for the complete public API reference, configuration tables, OID type mappings, and structured error code catalog.
