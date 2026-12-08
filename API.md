# hyper-pg API Reference

Complete public API reference for `hyper-pg` core (`hyper-pg`), the official SQL adapter (`hyper-pg/sql`), and optional subpaths (`hyper-pg/realms`, `hyper-pg/di`, `hyper-pg/schema`).

## Table of Contents

1. [Configuration & Connection URIs](#1-configuration--connection-uris)
2. [`PgClient` (Core Connection & Queries)](#2-pgclient-core-connection--queries)
3. [`PgPool` & Multi-Host HA](#3-pgpool--multi-host-ha)
4. [Transactions, Savepoints & Retries](#4-transactions-savepoints--retries)
5. [Streaming Cursors (`PgCursor`)](#5-streaming-cursors-pgcursor)
6. [COPY Streams (`copyIn`, `copyOut`)](#6-copy-streams-copyin-copyout)
7. [Dedicated LISTEN / NOTIFY (`PgListener`)](#7-dedicated-listen--notify-pglistener)
8. [Type System, OIDs & Typed Parameters](#8-type-system-oids--typed-parameters)
9. [Official SQL Adapter (`hyper-pg/sql`) & Driver Seam](#9-official-sql-adapter-hyper-pgsql--driver-seam)
10. [Optional Subpath: `hyper-pg/realms`](#10-optional-subpath-hyper-pgrealms)
11. [Optional Subpath: `hyper-pg/di`](#11-optional-subpath-hyper-pgdi)
12. [Optional Subpath: `hyper-pg/schema`](#12-optional-subpath-hyper-pgschema)
13. [Structured Error Hierarchy & Error Code Catalog](#13-structured-error-hierarchy--error-code-catalog)

## 1. Configuration & Connection URIs

Exported from `hyper-pg`: `parseConnectionUrl`, `resolveClientConfig`, `resolvePoolConfig`, `quoteIdentifier`, `validateNoNul`.

### `PgClientConfig`

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `url` | `string` | `undefined` | libpq URI (`postgres://` or `postgresql://`), including multi-host `h1:5432,h2:5433`, IPv6 `[::1]:5432`, and Unix socket paths. |
| `host` | `string` | `'127.0.0.1'` | Single TCP host or Unix domain socket directory/path (starting with `/`). |
| `port` | `number` | `5432` | TCP port (`1..65535`). |
| `hosts` | `readonly PgHostEndpoint[]` | `undefined` | Explicit ordered list of `{ kind: 'tcp', host, port }` or `{ kind: 'unix', path }` endpoints. |
| `user` | `string` | `'postgres'` | PostgreSQL role name. |
| `password` | `string` | `undefined` | Password for SCRAM-SHA-256(-PLUS), MD5, or cleartext auth. |
| `database` | `string` | `user` | Target database name. |
| `ssl` | `SslConfig` | `{ mode: 'prefer' }` | Tagged TLS configuration (`disable`, `prefer`, `require`, `verify-ca`, `verify-full`) with optional `negotiation: 'postgres' \| 'direct'`, `ca`, `cert`, `key`, `servername`. |
| `channelBinding` | `'disable' \| 'prefer' \| 'require'` | `'prefer'` | SCRAM-SHA-256-PLUS `tls-server-end-point` channel binding policy. |
| `targetSessionAttrs` | `'any' \| 'read-write' \| 'read-only' \| 'primary' \| 'standby' \| 'prefer-standby'` | `'any'` | libpq 6-mode multi-host selection rule. |
| `applicationName` | `string` | `undefined` | Sent as `application_name` in `StartupMessage`. |
| `options` | `string` | `undefined` | Sent as `options` in `StartupMessage`. |
| `connectTimeoutMs` | `number` | `10_000` | TCP/TLS/startup timeout in ms (`0` disables). |
| `queryTimeoutMs` | `number` | `0` | Default per-query timeout in ms (`0` disables). |
| `cancelGraceMs` | `number` | `2_000` | Grace window waiting for `57014` + `ReadyForQuery` after out-of-band `CancelRequest`. |
| `maxMessageBytes` | `number` | `536_870_912` | Maximum incoming wire frame size (default 512 MiB). |
| `preparedStatements` | `{ kind: 'lru'; max: number } \| { kind: 'unnamed' }` | `{ kind: 'lru', max: 512 }` | Extended query statement caching mode. |
| `allowCleartextOverPlaintext` | `boolean` | `false` | Must be `true` to allow `AuthenticationCleartextPassword` on non-TLS TCP. |
| `int8AsNumber` | `boolean` | `false` | Decode `int8` as JS `number`, throwing `2004` on safe-integer overflow. |
| `timestamptzMode` | `'date' \| 'micros' \| 'string'` | `'date'` | Decode `timestamptz` as `Date \| 'infinity' \| '-infinity'`, raw `bigint` microseconds, or canonical UTC ISO-8601 `string` (`YYYY-MM-DDTHH:MM:SS[.ffffff]Z`). |

### `PgPoolConfig` (extends `PgClientConfig`)

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `min` | `number` | `0` | Minimum idle/warm connections (`0 <= min <= max`). |
| `max` | `number` | `10` | Maximum concurrent connections (`>= 1`). |
| `idleTimeoutMs` | `number` | `30_000` | Shrink idle connections down to `min` after idle duration (`0` disables). |
| `maxLifetimeMs` | `number` | `3_600_000` | Retire connections at ±10% jittered lifetime and replenish to `min` (`0` disables). |
| `acquireTimeoutMs` | `number` | `5_000` | Maximum wait time for `pool.acquire()` (`0` disables). |
| `resetOnRelease` | `'none' \| 'discard-all' \| 'reset-all'` | `'none'` | Hygiene SQL run before returning a clean connection to idle. |
| `pgbouncerMode` | `boolean` | `false` | Enables PgBouncer transaction-pooling mode (defaults `preparedStatements` to `{ kind: 'unnamed' }`; incompatible with `lru` or `discard-all`). |

```ts
import { parseConnectionUrl, resolvePoolConfig } from 'hyper-pg'

const parsed = parseConnectionUrl(
  'postgresql://app:pw@db1:5432,db2:5433/prod?sslmode=verify-full&sslnegotiation=direct&target_session_attrs=read-write',
)
const resolved = resolvePoolConfig({ url: 'postgres://app:pw@127.0.0.1:5432/prod', min: 2, max: 8 })
```

## 2. `PgClient` (Core Connection & Queries)

```ts
import { PgClient } from 'hyper-pg'

const client = await PgClient.connect({ host: '127.0.0.1', port: 5432, user: 'postgres', database: 'app' })

// Extended query (1-RTT text on cache miss, 1-RTT binary on cache hit)
const res = await client.query('SELECT id, title FROM posts WHERE author_id = $1', [7], {
  timeoutMs: 3_000,
  rowMode: 'both', // 'map' | 'array' | 'both' (default)
})

// Synchronous zero-matrix streaming row callback (`row` is reused across rows — do not retain it after `onRow` returns)
await client.forEachRow('SELECT id, title FROM posts WHERE author_id = $1', [7], (row) => {
  console.log(row[0], row[1])
})

// Simple query protocol (multi-statement DDL/migrations)
const ddl = await client.simple('CREATE TEMP TABLE t(id int); INSERT INTO t VALUES (1);')

// Explicit 2-RTT prepared statement (binary decoding from the very first execute)
const stmt = await client.prepare('SELECT id, payload FROM events WHERE id = $1')
const first = await stmt.execute([100])
await stmt.close()

// Concurrent-read wire pipelining
const piped = await client.pipeline([
  { sql: 'SELECT 1 AS a' },
  { sql: 'SELECT $1::int AS b', params: [2] },
])

// Pre-warm custom enum/extension OIDs on an idle connection
await client.registerTypes(['order_status'])

await client.close()
```

### `PgClient` Properties, Events, Exclusive Sessions & Wire Encoding

- `client.txStatus`: `'I' | 'T' | 'E'` (idle, in transaction, failed transaction)
- `client.backendPid` / `client.backendSecretKey`: server cancellation credentials
- `client.isConnected` / `client.isClosed`
- `client.parameterStatuses` / `client.getParameterStatus(name)`
- `client.onNotice(listener)`, `client.onNotification(listener)`, `client.onError(listener)` (each returns an unsubscribe function)
- `client.acquireExclusiveSession()` / `client.withExclusiveSession(fn)`: exclusive FIFO session (`PgExclusiveSession`) exposing `query`, `forEachRow`, `simple`, `pipeline`, raw frame I/O, and cancellation.
- `client.sendCancelRequest()`, `client.clearPreparedCache()`, `client.destroy(err?)`, `client[Symbol.asyncDispose]()` (idempotent `await using` support)
- Internal hot-path writes use a reusable `WireWriteCursor` (`TextEncoder.encodeInto` into a growing scratch `Uint8Array`), and wire C-string / PG text-array scans use `#simd` (`U8x16.findByte` via `@hyperts/simd` on HyperTS native and scalar fallback on Node 24).

## 3. `PgPool` & Multi-Host HA

Exported from `hyper-pg`: `PgPool`, `connectWithHa`, `verifySessionAttrs`.

```ts
import { PgPool } from 'hyper-pg'

const pool = new PgPool({
  hosts: [
    { kind: 'tcp', host: 'pg-1.internal', port: 5432 },
    { kind: 'tcp', host: 'pg-2.internal', port: 5432 },
  ],
  targetSessionAttrs: 'prefer-standby',
  user: 'readonly',
  database: 'analytics',
  min: 1,
  max: 8,
})

await pool.warmup()
console.log(pool.stats) // { total, idle, active, waiting, closed }

// Convenience methods acquire, execute, and release automatically:
await pool.query('SELECT $1::int4 AS n', [1])
await pool.forEachRow('SELECT id, name FROM users', [], (row) => {
  console.log(row[0], row[1])
})
await pool.simple('SELECT 1; SELECT 2;')
await pool.pipeline([{ sql: 'SELECT 1' }, { sql: 'SELECT 2' }])
await pool.registerTypes(['order_status'])

const borrowed = await pool.acquire({ timeoutMs: 2_000 })
try {
  await borrowed.client.query('SELECT 1')
} finally {
  borrowed.release() // pass `true` to force-destroy the socket
}

await pool.close(5_000) // drainTimeoutMs (default 5000)
```

### Shared Realm-Local `TypeRegistry`

Each `PgPool` instance owns a single realm-local `TypeRegistry` (configured with the pool's `int8AsNumber` and `timestamptzMode`) and passes it to `connectWithHa(config, signal, connector, registry)` and `PgClient.connect(config, endpointIndex, signal, registry)` so all pooled connections share one registry without per-connection registry duplication or `registerTypes()` replay. Custom `HostConnector` implementations that omit the optional 4th `registry` argument remain backward-compatible: `PgPool` detects `client.registry !== poolRegistry` and replays `registerTypes()` entries onto the client's registry automatically.

### Multi-Host `targetSessionAttrs` Modes

| Mode | Selection Rule |
| --- | --- |
| `'any'` | First reachable host. |
| `'read-write'` | `in_hot_standby === 'off'` and `default_transaction_read_only === 'off'` (via PG 14+ `ParameterStatus`, else `SHOW transaction_read_only` is `'off'`). |
| `'read-only'` | `in_hot_standby === 'on'` or `default_transaction_read_only === 'on'` (via PG 14+ `ParameterStatus`, else `SHOW transaction_read_only` is `'on'`). |
| `'primary'` | `in_hot_standby === 'off'` (via PG 14+ `ParameterStatus`, else `SELECT pg_is_in_recovery()` is `false`). |
| `'standby'` | `in_hot_standby === 'on'` (or `pg_is_in_recovery() === true`). |
| `'prefer-standby'` | Pass 1 tries all hosts as `'standby'`; Pass 2 falls back to `'any'`. |

## 4. Transactions, Savepoints & Retries

Exported from `hyper-pg`: `PgTransaction`, `runTransaction`, `runTransactionWithRetry`, `buildBeginSql`, `isRetryableTxError`.

`PgTransaction` exposes `query()`, `forEachRow()`, `simple()`, `pipeline()`, `cursor()`, `copyIn()`, `copyOut()`, `savepoint()`, `commit(opts?)`, `rollback(opts?)`, and idempotent `[Symbol.asyncDispose]()` (rolling back automatically if still active on scope exit, or resolving cleanly if already committed/rolled back).

```ts
import { PgClient, runTransaction, runTransactionWithRetry } from 'hyper-pg'

await using client = await PgClient.connect({ url: 'postgres://postgres@127.0.0.1:5432/app' })

await runTransaction(
  client,
  async (tx) => {
    await tx.query('INSERT INTO orders(total) VALUES ($1)', [500])
    try {
      await tx.savepoint(async (sp) => {
        await sp.query('INSERT INTO coupons(code) VALUES ($1)', ['DUPLICATE'])
      })
    } catch {
      // Savepoint rolled back; outer transaction remains healthy
    }
  },
  { isolationLevel: 'repeatable read', readOnly: false, deferrable: false },
)
// Any leaked `tx` handle throws PgConnectionError (1005) after settlement.
```

`pool.transaction(fn, opts)` and `pool.transactionWithRetry(fn, opts)` wrap acquiring a pooled connection, running `runTransaction` / `runTransactionWithRetry` (retrying SQLSTATE `40001` and `40P01` with jittered exponential backoff), and releasing the connection. `PgPool` also implements `[Symbol.asyncDispose]()` (`await using pool = new PgPool(...)`).

## 5. Streaming Cursors (`PgCursor`)

Exported from `hyper-pg`: `PgCursor`, `openCursor`. `PgCursor` implements idempotent `[Symbol.asyncDispose]()` (`close()`).

```ts
await pool.transaction(async (tx) => {
  await using cursor = await tx.cursor('SELECT id, data FROM huge_table ORDER BY id', [], {
    batchSize: 1_000,
    rowMode: 'both',
  })
  for await (const rows of cursor) {
    for (const row of rows) {
      console.log(row.get('id'))
    }
    if (rows.length < 1_000) break
  }
})
```

## 6. COPY Streams (`CopyStream`, `copyIn`, `copyOut`)

Exported from `hyper-pg`: `CopyStream`, `copyIn`, `copyInOnSession`, `copyOut`, `copyOutOnSession`. `copyOut()` / `copyOutOnSession()` return a `CopyStream` implementing `AsyncIterableIterator<Uint8Array>`, `close()`, and idempotent `[Symbol.asyncDispose]()`.

```ts
import { PgClient, copyIn, copyOut } from 'hyper-pg'

await using client = await PgClient.connect({ url: 'postgres://postgres@127.0.0.1:5432/app' })

async function* generateCsv(): AsyncIterable<Uint8Array> {
  const enc = new TextEncoder()
  for (let i = 0; i < 10; i++) {
    yield enc.encode(`${i},row-${i}\n`)
  }
}

const stats = await copyIn(client, 'COPY items(id, name) FROM STDIN WITH (FORMAT csv)', generateCsv(), {
  chunkLimitBytes: 65_536,
})
console.log(stats.command, stats.rowCount)

const ac = new AbortController()
await using stream = copyOut(client, 'COPY items TO STDOUT WITH (FORMAT csv)', {
  maxBufferChunks: 32,
  signal: ac.signal,
})
for await (const chunk of stream) {
  console.log(chunk.byteLength)
}
```

`tx.copyIn(...)` and `tx.copyOut(...)` are also available inside an active `PgTransaction`.

## 7. Dedicated LISTEN / NOTIFY (`PgListener`)

Exported from `hyper-pg`: `PgListener`. `PgListener` implements idempotent `[Symbol.asyncDispose]()` (`close()`).

```ts
import { PgListener } from 'hyper-pg'

await using listener = new PgListener({
  url: 'postgres://postgres@127.0.0.1:5432/app',
  maxBuffer: 1_024,
  onOverflow: 'drop-oldest', // or 'error'
  reconnect: true,
  reconnectBaseDelayMs: 100,
  reconnectMaxDelayMs: 10_000,
})

const off = listener.onNotification((n) => {
  console.log(`[pid=${n.processId}] ${n.channel}: ${n.payload}`)
})

await listener.connect()
await listener.listen('orders')
await listener.notify('orders', '{"id":1}')
await listener.unlisten('orders')
off()
```

Note: `PgListener` rejects `pgbouncerMode: true` at construction with `PgConnectionError (1006)`. Channel names are validated for non-empty UTF-8 `<= 63` bytes and zero NUL bytes before identifier quoting.

## 8. Type System, OIDs & Typed Parameters

Exported from `hyper-pg`: `TypeRegistry`, `createPgHelpers`, `pgInt2`, `pgInt4`, `pgInt8`, `pgFloat4`, `pgFloat8`, `pgBool`, `pgText`, `pgNumeric`, `pgJson`, `pgJsonb`, `pgUuid`, `pgBytea`, `pgDate`, `pgTimestamp`, `pgTimestamptz`, `pgInterval`, `pgArray`, `pgCustom`, `elementOidOfArray`, `arrayOidOfElement`, and all `OID_*` constants.

### Built-in OID Type Mapping

| PostgreSQL Type | Scalar OID | Array OID | Decoded TypeScript Type |
| --- | --- | --- | --- |
| `bool` | `16` (`OID_BOOL`) | `1000` (`OID_BOOL_ARRAY`) | `boolean` |
| `bytea` | `17` (`OID_BYTEA`) | `1001` (`OID_BYTEA_ARRAY`) | `Uint8Array` |
| `char` / `name` | `18` / `19` | — | `string` |
| `int8` | `20` (`OID_INT8`) | `1016` (`OID_INT8_ARRAY`) | `bigint` (or `number` with `int8AsNumber: true`) |
| `int2` / `int4` / `oid` | `21` / `23` / `26` | `1005` / `1007` / `1028` | `number` |
| `text` / `bpchar` / `varchar` | `25` / `1042` / `1043` | `1009` / `1014` / `1015` | `string` |
| `json` / `jsonb` | `114` / `3802` | `199` / `3807` | `string` (raw UTF-8 JSON) |
| `float4` / `float8` | `700` / `701` | `1021` / `1022` | `number` (incl. `NaN`, `±Infinity`) |
| `cidr` / `inet` | `650` / `869` | `651` / `1041` | `string` |
| `date` / `time` / `timestamp` / `timetz` | `1082` / `1083` / `1114` / `1266` | `1182` / `1183` / `1115` / `1270` | `string` (ISO 8601) |
| `timestamptz` | `1184` (`OID_TIMESTAMPTZ`) | `1185` (`OID_TIMESTAMPTZ_ARRAY`) | `Date \| 'infinity' \| '-infinity'` (`bigint` µs with `'micros'`, canonical UTC ISO-8601 `string` with `'string'`) |
| `interval` | `1186` (`OID_INTERVAL`) | `1187` (`OID_INTERVAL_ARRAY`) | `PgInterval` (`{ months, days, microseconds: bigint }`) |
| `numeric` | `1700` (`OID_NUMERIC`) | `1231` (`OID_NUMERIC_ARRAY`) | `string` (incl. `'NaN'`, `'Infinity'`, `'-Infinity'`) |
| `uuid` | `2950` (`OID_UUID`) | `2951` (`OID_UUID_ARRAY`) | `string` (canonical lowercase) |

```ts
import { OID_INT4_ARRAY, createPgHelpers } from 'hyper-pg'

const pg = createPgHelpers()
await pool.query(
  'INSERT INTO records(id, amount, payload, tags) VALUES ($1, $2, $3, $4)',
  [pg.int8(9007199254740993n), pg.numeric('12345.6789'), pg.jsonb('{"ok":true}'), pg.array(OID_INT4_ARRAY, [1, 2, 3])],
)
```

## 9. Official SQL Adapter (`hyper-pg/sql`) & Driver Seam

### Official Strict-Mode Adapter (`hyper-pg/sql`)

Exported from `hyper-pg/sql`: `createPgSqlDb`, `PgSqlDatabase`, and types `PgSqlDb`, `PgSqlTx`, `PgSqlPipeline`, `SqlQuery` (`Query`), `SqlQueryOptions`, `SqlValue`, `SqlOutput`, `SqlRunResult`.

`createPgSqlDb(target: PgPool | PgClient | PgPoolConfig): PgSqlDatabase` returns a concrete `PgSqlDatabase` implementing `PgSqlDb` (structurally matching `@exprtlabs/hyper-sql`'s `PgDb` interface with zero dependency on `hyper-sql`, and allowing generic `withConnection<T>`, `pipeline<T>`, and `transaction<T>` calls directly in strict HyperTS). It executes queries in `rowMode: 'array'`, requires `int8AsNumber: false` (`bigint`) and `timestamptzMode: 'date' | 'string'` (throwing `PgConnectionError (1006)` on `'micros'` or `int8AsNumber: true`), returns `res.rawRows` directly without copying when all result columns are direct `SqlOutput` scalar OIDs, and normalizes compound PostgreSQL values (`PgInterval` to text interval, arrays to PostgreSQL `{...}` text literals with `'t'`/`'f'` booleans). `PgSqlTx.commit(options?)` and `rollback(options?)` accept optional `SqlQueryOptions` (`{ signal }`). Passing a `PgPoolConfig` creates an owned `PgPool` (safe directly inside `realmLocal(() => createPgSqlDb(config))`) that closes when `db.close()` or `db[Symbol.asyncDispose]()` is called.

```ts
import { PgPool } from 'hyper-pg'
import { createPgSqlDb } from 'hyper-pg/sql'

const pool = new PgPool({ url: 'postgres://postgres@127.0.0.1:5432/app' })
const db = createPgSqlDb(pool)

const qUser = { name: 'get_user', text: 'SELECT id, email FROM users WHERE id = $1', writes: false }
const qUpdate = { name: 'touch_user', text: 'UPDATE users SET active = true WHERE id = $1', writes: true }

// Single queries
const rows = await db.all(qUser, [1n])
const maybeUser = await db.one(qUser, [1n]) // throws PgSchemaError (6003) if > 1 row
const { changes } = await db.run(qUpdate, [1n]) // throws PgProtocolError (2005) if rowCount === null
await db.forEachRow(qUser, [1n], (row) => {
  // `row` is reused across rows; do not retain a reference after the callback returns
  console.log(row[0], row[1])
})

// Scoped transaction (with nested savepoints and symmetric forEachRow)
await db.transaction(async (tx) => {
  await tx.run(qUpdate, [1n])
  await tx.forEachRow(qUser, [1n], (row) => {
    console.log(row[0], row[1])
  })
})

// Manual transaction handle (auto-rolls back on scope exit if uncommitted)
await using tx = await db.beginTransaction()
await tx.run(qUpdate, [1n])
await tx.commit()

// Pin ONE pooled connection across multiple sequential queries
await db.withConnection(async (conn) => {
  const u = await conn.one(qUser, [1n])
  if (u !== undefined) {
    await conn.run(qUpdate, [1n])
  }
})

// Wire-pipelined batch in a single network RTT
const [users, updated] = await db.pipeline(async (pipe) => {
  const p1 = pipe.all(qUser, [1n])
  const p2 = pipe.run(qUpdate, [1n])
  return Promise.all([p1, p2])
})
```

### Native SQL Driver Seam (`PgSqlDriver`)

Exported from `hyper-pg` and `hyper-pg/sql`: `createPgSqlDriver`, `createHyperSqlCompatClient`, and types `PgSqlDriver`, `PgSqlExecResult`, `HyperSqlCompatClient`, `HyperSqlCompatQueryConfig`, `HyperSqlCompatQueryResult`.

`createHyperSqlCompatClient(target)` validates `int8AsNumber: false` and `timestamptzMode: 'date' | 'string'` (throwing `PgConnectionError (1006)` otherwise), exposes `binaryMode: true`, accepts `values` (including `ArrayBufferView`), optional `binary`, and optional `signal`, and returns `SqlOutput`-normalized array rows.

```ts
import { PgPool, createHyperSqlCompatClient, createPgSqlDriver } from 'hyper-pg'

const pool = new PgPool({ url: 'postgres://postgres@127.0.0.1:5432/app' })
const driver = createPgSqlDriver(pool)

const rows = await driver.queryRows('SELECT id, email FROM users WHERE id = $1', [1])
const updated = await driver.exec('UPDATE users SET active = true WHERE id = $1', [1])
await driver.transaction(async (tx) => {
  await tx.exec('INSERT INTO audit(msg) VALUES ($1)', ['activated'])
})

const stmt = await driver.prepare('SELECT id FROM users WHERE email = $1')
try {
  const res = await stmt.execute(['alice@example.com'])
  console.log(res.rawRows)
} finally {
  await stmt.close()
}

const compat = createHyperSqlCompatClient(pool)
const compatRes = await compat.query({ text: 'SELECT 1', values: [], rowMode: 'array', binary: true })
```

## 10. Optional Subpath: `hyper-pg/realms` *(HyperTS Only — Requires `@hyperts/threads`)*

> **HyperTS access required:** This subpath imports `@hyperts/threads` and is designed for HyperTS multi-threaded worker realms (`realmLocal`, `freeze`/`build`, `serve`). Plain Node.js apps should use `PgPool` from core `hyper-pg` directly.

Exports `PgRealmHandle`, `realmConfigToPoolConfig`, and pure-data `RealmPgConfig` (safe for `freeze(build(...))`).

```ts
import { build, freeze, realmLocal, serve } from '@hyperts/threads'
import { PgRealmHandle, type RealmPgConfig } from 'hyper-pg/realms'

const cfg = freeze(
  build((): RealmPgConfig => ({
    url: 'postgres://app:secret@127.0.0.1:5432/mydb',
    sslMode: 'require',
    max: 4,
    preparedStatementsMax: 256,
  })),
)

const db = realmLocal(() => new PgRealmHandle(cfg))

const server = await serve({ port: 8080, realms: 4 }, async () => {
  const res = await db.get().pool().query('SELECT 1 AS ok')
  return new Response(String(res.rows[0]?.get('ok')))
})
```

- `PgRealmHandle.pool()` lazily constructs `PgPool` on first access inside each realm (zero I/O in `realmLocal` `make`) and throws `PgConnectionError (1005)` after disposal.
- Convenience methods `query()`, `forEachRow()`, `simple()`, `pipeline()`, and `queryScalar()` delegate directly to `this.pool()`.
- `PgRealmHandle[Symbol.asyncDispose]()` calls `close()` automatically on realm shutdown.

## 11. Optional Subpath: `hyper-pg/di` *(Requires `@hyperts/di`)*

> **Optional peer dependency:** Imports `@hyperts/di` only. Zero decorators and zero `bind<T>`. Exports `PG_POOL` (`Symbol.for('hyper-pg:pool')`), `PgModule`, and `ManagedPgLifecycle`.

```ts
import { Module, describeClass, start } from '@hyperts/di'
import type { PgPool } from 'hyper-pg'
import { PG_POOL, PgModule } from 'hyper-pg/di'

class UserRepo {
  private readonly pool: PgPool
  constructor(pool: PgPool) {
    this.pool = pool
  }
  async count(): Promise<bigint> {
    const res = await this.pool.query('SELECT count(*) AS c FROM users')
    const val = res.rows[0]?.get('c')
    return typeof val === 'bigint' ? val : 0n
  }
}
describeClass(UserRepo, { params: [PG_POOL] })

class AppModule {}
Module({
  imports: [PgModule.forRoot({ url: 'postgres://app:secret@127.0.0.1:5432/mydb', max: 8 })],
  providers: [UserRepo],
})(AppModule)

const container = await start(AppModule)
const repo = container.get<UserRepo>(UserRepo)
console.log(await repo.count())
await container.close() // closes PgPool via ManagedPgLifecycle.onApplicationShutdown()
```

## 12. Optional Subpath: `hyper-pg/schema` *(Requires `@hyperts/schema`; auto-plan requires HyperTS compiler)*

> **HyperTS compiler note:** Omitting the 5th `plan` argument (`typedQuery<T>(target, sql, params)`) relies on the **HyperTS compiler** to synthesize `PlanOf<T>` at compile time. In plain Node.js without the HyperTS compiler, pass an explicit `PlanOf<T>` built with `@hyperts/schema` as the 5th argument (or `typedQuery` throws `PgSchemaError` `6002`).

Imports `@hyperts/schema` only. Exports `PgBytesSerde`, `PgBytes`, `pgValueToWire`, `pgRowToWireObject`, `decodeResultRows`, `typedQuery`, `typedOne`, `typedMaybeOne`, and `PgQueryable`.

```ts
import { typedMaybeOne, typedOne, typedQuery, type PgBytes } from 'hyper-pg/schema'

interface SessionRow {
  readonly id: bigint
  readonly userId: bigint
  readonly expiresAt: Date
  readonly token: PgBytes
}

const sessions = await typedQuery<SessionRow>(
  pool,
  'SELECT id, user_id AS "userId", expires_at AS "expiresAt", token FROM sessions WHERE user_id = $1',
  [10n],
)
const exact = await typedOne<SessionRow>(
  pool,
  'SELECT id, user_id AS "userId", expires_at AS "expiresAt", token FROM sessions WHERE id = $1',
  [1n],
)
const optional = await typedMaybeOne<SessionRow>(
  pool,
  'SELECT id, user_id AS "userId", expires_at AS "expiresAt", token FROM sessions WHERE id = $1',
  [999n],
)
```

Wire conversions performed by `pgRowToWireObject`:
- `bigint` -> decimal string (`value.toString()`)
- `Date` -> ISO-8601 string (`value.toISOString()`)
- `Uint8Array` -> base64 string (paired with `PgBytesSerde` / `PgBytes`)
- `PgInterval` -> `{ months, days, microseconds }` (decimal string microseconds)
- Arrays -> recursively converted; prototype-polluting column names (`__proto__`, `constructor`, `prototype`) are ignored.

## 13. Structured Error Hierarchy & Error Code Catalog

Every error extends `PgError` (`readonly code: number`):

- `PgConnectionError` (`readonly endpoint: string | undefined`)
- `PgProtocolError`
- `PgTimeoutError` (`readonly timeoutMs: number`)
- `PgDatabaseError` (`sqlState`, `severity`, `severityLocalized`, `detail`, `hint`, `position`, `internalPosition`, `internalQuery`, `where`, `schema`, `table`, `column`, `dataType`, `constraint`, `file`, `line`, `routine`)
- `PgSchemaError` (`readonly issues: readonly unknown[]`)

### Complete Numeric Error Code Catalog

| Code | Constant | Class | Meaning |
| --- | --- | --- | --- |
| `1001` | `PG_ERR_CONNECT_FAILED` | `PgConnectionError` | TCP or Unix domain socket connection failed. |
| `1002` | `PG_ERR_CONNECTION_DROPPED` | `PgConnectionError` | Socket closed or errored unexpectedly mid-operation. |
| `1003` | `PG_ERR_TLS_FAILED` | `PgConnectionError` | TLS required/rejected, ALPN mismatch, or TLS requested on Unix socket. |
| `1004` | `PG_ERR_AUTH_FAILED` | `PgConnectionError` | Authentication failed, SCRAM verification failed, or unsupported auth method. |
| `1005` | `PG_ERR_CLOSED` | `PgConnectionError` | Client, pool, transaction handle, prepared statement, or realm handle is closed. |
| `1006` | `PG_ERR_INVALID_CONFIG` | `PgConnectionError` | Invalid connection URL, conflicting pool/PgBouncer options, or invalid bounds. |
| `1007` | `PG_ERR_NO_MATCHING_HOST` | `PgConnectionError` | No configured host satisfied `targetSessionAttrs`. |
| `2001` | `PG_ERR_INVALID_MESSAGE` | `PgProtocolError` | Malformed wire v3.0 message tag, length, or unterminated C-string. |
| `2002` | `PG_ERR_MALFORMED_VALUE` | `PgProtocolError` | Malformed binary/text column value or NUL byte in C-string parameter. |
| `2003` | `PG_ERR_MAX_MESSAGE_SIZE` | `PgProtocolError` | Incoming wire frame exceeded `maxMessageBytes`. |
| `2004` | `PG_ERR_INT8_OVERFLOW` | `PgProtocolError` | `int8` value outside JS safe integer range when `int8AsNumber: true`. |
| `2005` | `PG_ERR_UNEXPECTED_STATE` | `PgProtocolError` | Unexpected wire message, protocol state, or listener buffer overflow (`onOverflow: 'error'`). |
| `3001` | `PG_ERR_CONNECT_TIMEOUT` | `PgTimeoutError` | TCP, TLS, or startup exceeded `connectTimeoutMs`. |
| `3002` | `PG_ERR_QUERY_TIMEOUT` | `PgTimeoutError` | Query exceeded `queryTimeoutMs` / `opts.timeoutMs`. |
| `3003` | `PG_ERR_ACQUIRE_TIMEOUT` | `PgTimeoutError` | `pool.acquire()` exceeded `acquireTimeoutMs` / `opts.timeoutMs`. |
| `3004` | `PG_ERR_QUERY_CANCELED` | `PgTimeoutError` | Operation canceled via `AbortSignal`. |
| `4000` | `PG_ERR_DATABASE` | `PgDatabaseError` | General PostgreSQL `ERROR`. |
| `4001` | `PG_ERR_INTEGRITY_CONSTRAINT` | `PgDatabaseError` | Integrity constraint violation (`SQLSTATE 23xxx`). |
| `4002` | `PG_ERR_SERIALIZATION_OR_DEADLOCK` | `PgDatabaseError` | Serialization failure (`40001`) or deadlock detected (`40P01`). |
| `4003` | `PG_ERR_DB_CANCELED` | `PgDatabaseError` | Server-side query canceled (`SQLSTATE 57014`). |
| `4004` | `PG_ERR_SYNTAX_OR_ACCESS` | `PgDatabaseError` | Syntax error or access rule violation (`SQLSTATE 42xxx`). |
| `4005` | `PG_ERR_FATAL` | `PgDatabaseError` | Server `FATAL` or `PANIC` diagnostic. |
| `4006` | `PG_ERR_CACHED_PLAN_INVALIDATED` | `PgDatabaseError` | Cached plan invalidated (`SQLSTATE 0A000` / `RevalidateCachedQuery`). |
| `6001` | `PG_ERR_SCHEMA_ENCODE` | `PgSchemaError` | Schema parameter encoding validation failed. |
| `6002` | `PG_ERR_SCHEMA_DECODE` | `PgSchemaError` | Schema row decoding validation failed (check `err.issues`) or missing `plan`. |
| `6003` | `PG_ERR_SCHEMA_ROW_COUNT` | `PgSchemaError` | Unexpected row count in `typedOne` (not 1) or `typedMaybeOne` (> 1). |
