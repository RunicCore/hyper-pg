import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, type Server, type Socket } from 'node:net'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { Module, start } from '@hyperts/di'
import { PLAN_VERSION, type PlanOf } from '@hyperts/schema'
import { build, freeze } from '@hyperts/threads'
import { PgClient } from '../../src/client/client.ts'
import type { QueryOptions, QueryResult } from '../../src/client/types.ts'
import { PG_POOL, PgModule } from '../../src/di.ts'
import {
  PG_ERR_CLOSED,
  PG_ERR_SCHEMA_DECODE,
  PG_ERR_SCHEMA_ROW_COUNT,
  PgConnectionError,
  PgSchemaError,
} from '../../src/errors.ts'
import { PgPool } from '../../src/pool/pool.ts'
import {
  PgRealmHandle,
  realmConfigToPoolConfig,
  type RealmPgConfig,
} from '../../src/realms.ts'
import {
  PgBytesSerde,
  pgRowToWireObject,
  pgValueToWire,
  typedMaybeOne,
  typedOne,
  typedQuery,
  type PgBytes,
  type PgQueryable,
} from '../../src/schema.ts'
import {
  createHyperSqlCompatClient,
  createPgSqlDriver,
} from '../../src/sql-driver.ts'
import { OID_INT4, OID_TEXT } from '../../src/types/oids.ts'
import type { PgInterval, PgParam } from '../../src/types/values.ts'
import { concatChunks } from '../../src/wire/encoder.ts'
import type { PgFieldDescription, PgFormatCode, PgTxStatus } from '../../src/wire/messages.ts'

// ---------------------------------------------------------------------------
// Minimal Mock PG v3.0 server for PgSqlDriver & HyperSqlCompatClient tests
// ---------------------------------------------------------------------------

function writeI16(buf: Uint8Array, off: number, val: number): void {
  buf[off] = (val >>> 8) & 0xff
  buf[off + 1] = val & 0xff
}

function writeI32(buf: Uint8Array, off: number, val: number): void {
  buf[off] = (val >>> 24) & 0xff
  buf[off + 1] = (val >>> 16) & 0xff
  buf[off + 2] = (val >>> 8) & 0xff
  buf[off + 3] = val & 0xff
}

function readI32(buf: Uint8Array, off: number): number {
  return (
    ((buf[off] ?? 0) << 24) |
    ((buf[off + 1] ?? 0) << 16) |
    ((buf[off + 2] ?? 0) << 8) |
    (buf[off + 3] ?? 0)
  )
}

function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s)
}

function decodeUtf8(b: Uint8Array): string {
  return new TextDecoder().decode(b)
}

function cstr(s: string): Uint8Array {
  const b = utf8(s)
  const out = new Uint8Array(b.length + 1)
  out.set(b, 0)
  out[b.length] = 0
  return out
}

function frame(tag: string, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(1 + 4 + payload.length)
  out[0] = tag.charCodeAt(0)
  writeI32(out, 1, 4 + payload.length)
  out.set(payload, 5)
  return out
}

function msgAuthOk(): Uint8Array {
  const p = new Uint8Array(4)
  writeI32(p, 0, 0)
  return frame('R', p)
}

function msgReadyForQuery(status: PgTxStatus): Uint8Array {
  return frame('Z', new Uint8Array([status.charCodeAt(0)]))
}

function msgParseComplete(): Uint8Array {
  return frame('1', new Uint8Array(0))
}

function msgBindComplete(): Uint8Array {
  return frame('2', new Uint8Array(0))
}

function msgCloseComplete(): Uint8Array {
  return frame('3', new Uint8Array(0))
}

function msgNoData(): Uint8Array {
  return frame('n', new Uint8Array(0))
}

function msgParameterDescription(oids: readonly number[]): Uint8Array {
  const p = new Uint8Array(2 + oids.length * 4)
  writeI16(p, 0, oids.length)
  for (let i = 0; i < oids.length; i++) {
    writeI32(p, 2 + i * 4, oids[i] ?? 0)
  }
  return frame('t', p)
}

function msgRowDescription(
  cols: readonly {
    readonly name: string
    readonly typeOid: number
    readonly format?: PgFormatCode | undefined
  }[],
): Uint8Array {
  const parts: Uint8Array[] = []
  const countBuf = new Uint8Array(2)
  writeI16(countBuf, 0, cols.length)
  parts.push(countBuf)
  for (let i = 0; i < cols.length; i++) {
    const c = cols[i]
    if (c === undefined) continue
    parts.push(cstr(c.name))
    const meta = new Uint8Array(18)
    writeI32(meta, 0, 0)
    writeI16(meta, 4, i + 1)
    writeI32(meta, 6, c.typeOid)
    writeI16(meta, 10, -1)
    writeI32(meta, 12, -1)
    writeI16(meta, 16, c.format ?? 0)
    parts.push(meta)
  }
  return frame('T', concatChunks(parts))
}

function msgDataRow(cols: readonly (Uint8Array | null)[]): Uint8Array {
  const parts: Uint8Array[] = []
  const countBuf = new Uint8Array(2)
  writeI16(countBuf, 0, cols.length)
  parts.push(countBuf)
  for (let i = 0; i < cols.length; i++) {
    const col = cols[i]
    const lenBuf = new Uint8Array(4)
    if (col === null || col === undefined) {
      writeI32(lenBuf, 0, -1)
      parts.push(lenBuf)
    } else {
      writeI32(lenBuf, 0, col.length)
      parts.push(lenBuf, col)
    }
  }
  return frame('D', concatChunks(parts))
}

function msgCommandComplete(tag: string): Uint8Array {
  return frame('C', cstr(tag))
}

function readCStringAt(
  buf: Uint8Array,
  pos: number,
): { readonly value: string; readonly next: number } {
  const nul = buf.indexOf(0, pos)
  const end = nul === -1 ? buf.length : nul
  return { value: decodeUtf8(buf.subarray(pos, end)), next: end + 1 }
}

class FrontendFrameReader {
  private buf = new Uint8Array(0)
  private started = false

  push(chunk: Uint8Array): void {
    const next = new Uint8Array(this.buf.length + chunk.length)
    next.set(this.buf, 0)
    next.set(chunk, this.buf.length)
    this.buf = next
  }

  readStartup(): boolean {
    if (this.started || this.buf.length < 8) return false
    const len = readI32(this.buf, 0)
    if (this.buf.length < len) return false
    this.buf = this.buf.slice(len)
    this.started = true
    return true
  }

  nextMessage(): { readonly tag: string; readonly payload: Uint8Array } | null {
    if (!this.started || this.buf.length < 5) return null
    const tag = String.fromCharCode(this.buf[0] ?? 0)
    const len = readI32(this.buf, 1)
    if (this.buf.length < 1 + len) return null
    const payload = this.buf.slice(5, 1 + len)
    this.buf = this.buf.slice(1 + len)
    return { tag, payload }
  }
}

interface MockDriverServer {
  readonly port: number
  readonly executedSql: string[]
  close(): Promise<void>
}

async function startMockDriverServer(): Promise<MockDriverServer> {
  const sockets = new Set<Socket>()
  const executedSql: string[] = []

  const server: Server = createServer((sock) => {
    sockets.add(sock)
    sock.once('close', () => sockets.delete(sock))

    const reader = new FrontendFrameReader()
    const statements = new Map<string, string>()
    let txStatus: PgTxStatus = 'I'
    let boundStmt = ''
    let boundResultFormats: number[] = []

    const readI16 = (buf: Uint8Array, off: number): number =>
      (((buf[off] ?? 0) << 8) | (buf[off + 1] ?? 0)) & 0xffff

    sock.on('data', (chunk) => {
      reader.push(chunk)
      if (reader.readStartup()) {
        sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
      }

      while (true) {
        const msg = reader.nextMessage()
        if (msg === null) break

        if (msg.tag === 'P') {
          const stmt = readCStringAt(msg.payload, 0)
          const sql = readCStringAt(msg.payload, stmt.next).value
          statements.set(stmt.value, sql)
          boundStmt = stmt.value
          sock.write(msgParseComplete())
        } else if (msg.tag === 'D') {
          const name = readCStringAt(msg.payload, 1).value
          const sql = statements.get(name) ?? ''
          if (sql.startsWith('SELECT')) {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([
                  { name: 'id', typeOid: OID_INT4, format: 0 },
                  { name: 'label', typeOid: OID_TEXT, format: 0 },
                ]),
              ]),
            )
          } else {
            sock.write(concatChunks([msgParameterDescription([]), msgNoData()]))
          }
        } else if (msg.tag === 'B') {
          const portal = readCStringAt(msg.payload, 0)
          const stmt = readCStringAt(msg.payload, portal.next)
          boundStmt = stmt.value
          let pos = stmt.next
          const numParamFmts = readI16(msg.payload, pos)
          pos += 2 + numParamFmts * 2
          const numParams = readI16(msg.payload, pos)
          pos += 2
          for (let i = 0; i < numParams; i++) {
            const plen = readI32(msg.payload, pos)
            pos += 4
            if (plen > 0) pos += plen
          }
          const numResFmts = readI16(msg.payload, pos)
          pos += 2
          boundResultFormats = []
          for (let i = 0; i < numResFmts; i++) {
            boundResultFormats.push(readI16(msg.payload, pos))
            pos += 2
          }
          sock.write(msgBindComplete())
        } else if (msg.tag === 'E') {
          const sql = statements.get(boundStmt) ?? ''
          executedSql.push(sql)
          if (sql.startsWith('BEGIN')) {
            txStatus = 'T'
            sock.write(msgCommandComplete('BEGIN'))
          } else if (sql === 'COMMIT') {
            txStatus = 'I'
            sock.write(msgCommandComplete('COMMIT'))
          } else if (sql === 'ROLLBACK') {
            txStatus = 'I'
            sock.write(msgCommandComplete('ROLLBACK'))
          } else if (sql.startsWith('SAVEPOINT') || sql.startsWith('RELEASE') || sql.startsWith('ROLLBACK TO')) {
            sock.write(msgCommandComplete(sql.split(' ')[0] ?? 'SAVEPOINT'))
          } else if (sql.startsWith('UPDATE')) {
            sock.write(msgCommandComplete('UPDATE 3'))
          } else if (sql.startsWith('SELECT')) {
            const col0Fmt = boundResultFormats.length === 0 ? 0 : (boundResultFormats[0] ?? 0)
            const col0 = col0Fmt === 1 ? new Uint8Array([0, 0, 0, 42]) : utf8('42')
            sock.write(
              concatChunks([
                msgDataRow([col0, utf8('hello')]),
                msgCommandComplete('SELECT 1'),
              ]),
            )
          } else {
            sock.write(msgCommandComplete('OK'))
          }
        } else if (msg.tag === 'C') {
          const name = readCStringAt(msg.payload, 1).value
          statements.delete(name)
          sock.write(msgCloseComplete())
        } else if (msg.tag === 'S') {
          sock.write(msgReadyForQuery(txStatus))
        } else if (msg.tag === 'X') {
          sock.end()
        }
      }
    })
  })

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject)
      resolve()
    })
  })

  const addr = server.address()
  if (typeof addr !== 'object' || addr === null) {
    server.close()
    throw new Error('Expected TCP AddressInfo')
  }

  return {
    port: addr.port,
    executedSql,
    close(): Promise<void> {
      for (const s of sockets) {
        s.destroy()
      }
      return new Promise<void>((resolve) => server.close(() => resolve()))
    },
  }
}

// ---------------------------------------------------------------------------
// 1. hyper-pg/realms tests
// ---------------------------------------------------------------------------

describe('hyper-pg/realms (RealmPgConfig & PgRealmHandle)', () => {
  it('converts pure-data RealmPgConfig to PgPoolConfig without undefined-valued keys', () => {
    const sharedCfg = freeze(
      build((): RealmPgConfig => ({
        host: '127.0.0.1',
        port: 5432,
        user: 'app',
        database: 'mydb',
        sslMode: 'verify-full',
        sslNegotiation: 'direct',
        sslCa: '---CA---',
        min: 1,
        max: 4,
        preparedStatementsMax: 128,
        resetOnRelease: 'reset-all',
        int8AsNumber: true,
        timestamptzMode: 'micros',
      })),
    )

    const poolCfg = realmConfigToPoolConfig(sharedCfg)
    assert.equal(poolCfg.host, '127.0.0.1')
    assert.equal(poolCfg.port, 5432)
    assert.equal(poolCfg.user, 'app')
    assert.equal(poolCfg.database, 'mydb')
    assert.deepEqual(poolCfg.ssl, {
      mode: 'verify-full',
      negotiation: 'direct',
      ca: '---CA---',
    })
    assert.deepEqual(poolCfg.preparedStatements, { kind: 'lru', max: 128 })
    assert.equal(poolCfg.min, 1)
    assert.equal(poolCfg.max, 4)
    assert.equal(poolCfg.resetOnRelease, 'reset-all')
    assert.equal(poolCfg.int8AsNumber, true)
    assert.equal(poolCfg.timestamptzMode, 'micros')

    for (const [k, v] of Object.entries(poolCfg)) {
      assert.notEqual(v, undefined, `expected key ${k} not to be undefined`)
    }

    const bouncerCfg = realmConfigToPoolConfig({
      url: 'postgres://127.0.0.1:6432/mydb',
      pgbouncerMode: true,
    })
    assert.deepEqual(bouncerCfg.preparedStatements, { kind: 'unnamed' })

    const zeroPrepCfg = realmConfigToPoolConfig({
      host: '127.0.0.1',
      preparedStatementsMax: 0,
      sslMode: 'disable',
    })
    assert.deepEqual(zeroPrepCfg.preparedStatements, { kind: 'unnamed' })
    assert.deepEqual(zeroPrepCfg.ssl, { mode: 'disable' })
  })

  it('PgRealmHandle lazily constructs PgPool, disposes via Symbol.asyncDispose, and rejects after close (1005)', async () => {
    const cfg = freeze(
      build((): RealmPgConfig => ({
        host: '127.0.0.1',
        port: 5432,
        sslMode: 'disable',
        max: 2,
      })),
    )

    const handle = new PgRealmHandle(cfg)
    assert.equal(handle.isClosed, false)

    const p1 = handle.pool()
    const p2 = handle.pool()
    assert.equal(p1, p2)
    assert.equal(p1.isClosed, false)

    await handle[Symbol.asyncDispose]()
    assert.equal(handle.isClosed, true)
    assert.equal(p1.isClosed, true)

    // Idempotent second close
    await handle.close()

    assert.throws(
      () => handle.pool(),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_CLOSED,
    )
  })
})

// ---------------------------------------------------------------------------
// 2. hyper-pg/di tests
// ---------------------------------------------------------------------------

describe('hyper-pg/di (PgModule & ManagedPgLifecycle)', () => {
  it('starts a real @hyperts/di container, resolves PG_POOL, and closes pool on container.close()', async () => {
    class AppModule {}
    Module({
      imports: [
        PgModule.forRoot({
          host: '127.0.0.1',
          port: 5432,
          ssl: { mode: 'disable' },
          max: 3,
        }),
      ],
    })(AppModule)

    const container = await start(AppModule)
    const pool = container.get<PgPool>(PG_POOL)
    assert.ok(pool instanceof PgPool)
    assert.equal(pool.config.max, 3)
    assert.equal(pool.isClosed, false)

    await container.close()
    assert.equal(pool.isClosed, true)
  })
})

// ---------------------------------------------------------------------------
// 3. hyper-pg/schema tests
// ---------------------------------------------------------------------------

interface UserRow {
  readonly id: bigint
  readonly name: string
  readonly createdAt: Date
  readonly token: PgBytes
}

const USER_ROW_PLAN: PlanOf<UserRow> = {
  v: PLAN_VERSION,
  root: {
    k: 'object',
    fields: [
      { name: 'id', plan: { k: 'bigint' } },
      { name: 'name', plan: { k: 'string' } },
      { name: 'createdAt', plan: { k: 'date' } },
      {
        name: 'token',
        plan: {
          k: 'unknown',
          notes: [
            {
              pkg: '@hyperts/schema',
              sym: 'serdeNote',
              plan: { k: 'unknown' },
              value: () => PgBytesSerde,
            },
          ],
        },
      },
    ],
  },
  defs: {},
}

function makeField(name: string, typeOid: number): PgFieldDescription {
  return {
    name,
    tableOid: 0,
    columnAttr: 0,
    typeOid,
    typeSize: -1,
    typeModifier: -1,
    format: 0,
  }
}

class StubQueryable implements PgQueryable {
  private readonly result: QueryResult
  lastOpts: QueryOptions | undefined = undefined

  constructor(result: QueryResult) {
    this.result = result
  }

  query(_sql: string, _params?: readonly PgParam[], opts?: QueryOptions): Promise<QueryResult> {
    this.lastOpts = opts
    if (opts?.rowMode === 'map') {
      return Promise.resolve({
        ...this.result,
        rawRows: [],
      })
    }
    return Promise.resolve(this.result)
  }
}

describe('hyper-pg/schema (PgBytesSerde, pgRowToWireObject, typedQuery/One/MaybeOne)', () => {
  it('PgBytesSerde encodes Uint8Array to base64, decodes valid base64, and fails on invalid input', () => {
    const raw = new Uint8Array([0xde, 0xad, 0xbe, 0xef])
    const b64 = PgBytesSerde.encode(raw)
    assert.equal(b64, '3q2+7w==')

    const decoded = PgBytesSerde.decode(b64)
    assert.ok(decoded instanceof Uint8Array)
    assert.deepEqual(decoded, raw)

    const empty = PgBytesSerde.decode('')
    assert.ok(empty instanceof Uint8Array)
    assert.equal(empty.length, 0)

    const bad1 = PgBytesSerde.decode('not!valid')
    assert.equal(bad1 instanceof Uint8Array, false)
    if (!(bad1 instanceof Uint8Array)) {
      assert.deepEqual(bad1.params, { reason: 'invalid base64' })
    }

    const bad2 = PgBytesSerde.decode('abc')
    assert.equal(bad2 instanceof Uint8Array, false)

    const bad3 = PgBytesSerde.decode('=abc')
    assert.equal(bad3 instanceof Uint8Array, false)
  })

  it('pgValueToWire and pgRowToWireObject convert bigint, Date, Uint8Array, PgInterval, arrays, and block prototype keys', () => {
    const when = new Date('2026-05-01T12:34:56.789Z')
    const bytes = new Uint8Array([1, 2, 3])
    const interval: PgInterval = { months: 2, days: 3, microseconds: 4500000n }

    assert.equal(pgValueToWire(9007199254740993n), '9007199254740993')
    assert.equal(pgValueToWire(when), '2026-05-01T12:34:56.789Z')
    assert.equal(pgValueToWire(bytes), 'AQID')
    assert.deepEqual(pgValueToWire(interval), {
      months: 2,
      days: 3,
      microseconds: '4500000',
    })
    assert.deepEqual(pgValueToWire([1n, null, bytes]), ['1', null, 'AQID'])

    const fields: readonly PgFieldDescription[] = [
      makeField('id', 20),
      makeField('when', 1184),
      makeField('__proto__', 25),
      makeField('constructor', 25),
      makeField('prototype', 25),
    ]
    const wire = pgRowToWireObject(fields, [99n, when, 'evil', 'evil2', 'evil3'])
    assert.equal(wire['id'], '99')
    assert.equal(wire['when'], '2026-05-01T12:34:56.789Z')
    assert.equal(Object.hasOwn(wire, '__proto__'), false)
    assert.equal(Object.hasOwn(wire, 'constructor'), false)
    assert.equal(Object.hasOwn(wire, 'prototype'), false)
  })

  it('typedQuery, typedOne, and typedMaybeOne decode rows and throw PgSchemaError (6002 / 6003) on failures', async () => {
    const fields: readonly PgFieldDescription[] = [
      makeField('id', 20),
      makeField('name', 25),
      makeField('createdAt', 1184),
      makeField('token', 17),
    ]
    const ts = new Date('2026-05-01T00:00:00.000Z')
    const tok = new Uint8Array([10, 20, 30])

    const oneRowResult: QueryResult = {
      command: 'SELECT',
      rowCount: 1,
      fields,
      rows: [],
      rawRows: [[42n, 'Alice', ts, tok]],
    }
    const stub1 = new StubQueryable(oneRowResult)

    // Missing plan -> 6002
    await assert.rejects(
      () => typedQuery<UserRow>(stub1, 'SELECT 1'),
      (err: unknown) => err instanceof PgSchemaError && err.code === PG_ERR_SCHEMA_DECODE,
    )

    // typedQuery & typedOne & typedMaybeOne success
    const list = await typedQuery<UserRow>(stub1, 'SELECT 1', [], undefined, USER_ROW_PLAN)
    assert.equal(list.length, 1)
    assert.equal(list[0]?.id, 42n)
    assert.equal(list[0]?.name, 'Alice')
    assert.equal(list[0]?.createdAt.toISOString(), ts.toISOString())
    assert.deepEqual(list[0]?.token, tok)

    const single = await typedOne<UserRow>(stub1, 'SELECT 1', [], undefined, USER_ROW_PLAN)
    assert.equal(single.id, 42n)

    const maybe = await typedMaybeOne<UserRow>(stub1, 'SELECT 1', [], undefined, USER_ROW_PLAN)
    assert.equal(maybe?.name, 'Alice')

    // 0 rows: typedOne -> 6003, typedMaybeOne -> undefined
    const zeroResult: QueryResult = {
      command: 'SELECT',
      rowCount: 0,
      fields,
      rows: [],
      rawRows: [],
    }
    const stub0 = new StubQueryable(zeroResult)
    await assert.rejects(
      () => typedOne<UserRow>(stub0, 'SELECT 1', [], undefined, USER_ROW_PLAN),
      (err: unknown) => err instanceof PgSchemaError && err.code === PG_ERR_SCHEMA_ROW_COUNT,
    )
    assert.equal(
      await typedMaybeOne<UserRow>(stub0, 'SELECT 1', [], undefined, USER_ROW_PLAN),
      undefined,
    )

    // 2 rows: typedOne -> 6003, typedMaybeOne -> 6003
    const twoResult: QueryResult = {
      command: 'SELECT',
      rowCount: 2,
      fields,
      rows: [],
      rawRows: [
        [1n, 'A', ts, tok],
        [2n, 'B', ts, tok],
      ],
    }
    const stub2 = new StubQueryable(twoResult)
    await assert.rejects(
      () => typedOne<UserRow>(stub2, 'SELECT 1', [], undefined, USER_ROW_PLAN),
      (err: unknown) => err instanceof PgSchemaError && err.code === PG_ERR_SCHEMA_ROW_COUNT,
    )
    await assert.rejects(
      () => typedMaybeOne<UserRow>(stub2, 'SELECT 1', [], undefined, USER_ROW_PLAN),
      (err: unknown) => err instanceof PgSchemaError && err.code === PG_ERR_SCHEMA_ROW_COUNT,
    )

    // Invalid field type -> 6002 with populated issues
    const invalidResult: QueryResult = {
      command: 'SELECT',
      rowCount: 1,
      fields,
      rows: [],
      rawRows: [[42n, 12345, ts, tok]],
    }
    const stubInvalid = new StubQueryable(invalidResult)
    await assert.rejects(
      () => typedOne<UserRow>(stubInvalid, 'SELECT 1', [], undefined, USER_ROW_PLAN),
      (err: unknown) =>
        err instanceof PgSchemaError &&
        err.code === PG_ERR_SCHEMA_DECODE &&
        err.issues.length > 0,
    )

    // Caller passing { rowMode: 'map' } still succeeds because typedQuery overrides rowMode to 'array'
    const mapList = await typedQuery<UserRow>(stub1, 'SELECT 1', [], { rowMode: 'map' }, USER_ROW_PLAN)
    assert.equal(mapList.length, 1)
    assert.equal(mapList[0]?.id, 42n)
    assert.equal(stub1.lastOpts?.rowMode, 'array')

    const mapOne = await typedOne<UserRow>(stub1, 'SELECT 1', [], { rowMode: 'map' }, USER_ROW_PLAN)
    assert.equal(mapOne.name, 'Alice')
    assert.equal(stub1.lastOpts?.rowMode, 'array')
  })
})

// ---------------------------------------------------------------------------
// 4. PgSqlDriver & HyperSqlCompatClient tests
// ---------------------------------------------------------------------------

describe('PgSqlDriver & createHyperSqlCompatClient', () => {
  it('supports queryRows, exec, transaction (with nested savepoint), prepare, and compat client over PgPool and PgClient', async () => {
    const srv = await startMockDriverServer()
    const pool = new PgPool({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      max: 2,
    })

    try {
      const driver = createPgSqlDriver(pool)

      const rows = await driver.queryRows('SELECT 1')
      assert.deepEqual(rows, [[42, 'hello']])

      const execRes = await driver.exec('UPDATE items SET x = 1')
      assert.equal(execRes.command, 'UPDATE')
      assert.equal(execRes.rowCount, 3)

      const txVal = await driver.transaction(async (tx) => {
        const innerRows = await tx.queryRows('SELECT 1')
        assert.deepEqual(innerRows, [[42, 'hello']])
        return await tx.transaction(async (sp) => {
          const r = await sp.exec('UPDATE items SET x = 2')
          return r.rowCount
        })
      })
      assert.equal(txVal, 3)
      assert.equal(srv.executedSql.includes('BEGIN'), true)
      assert.equal(srv.executedSql.includes('COMMIT'), true)
      assert.equal(
        srv.executedSql.some((s) => s.startsWith('SAVEPOINT ')),
        true,
      )
      assert.equal(
        srv.executedSql.some((s) => s.startsWith('RELEASE SAVEPOINT ')),
        true,
      )

      const stmt = await driver.prepare('SELECT 1')
      try {
        const res = await stmt.execute()
        assert.deepEqual(res.rawRows, [[42, 'hello']])
      } finally {
        await stmt.close()
      }
      assert.equal(pool.stats.active, 0)

      const compat = createHyperSqlCompatClient(pool)
      const compatRes = await compat.query({
        text: 'SELECT 1',
        values: [],
        rowMode: 'array',
      })
      assert.deepEqual(compatRes.rows, [[42, 'hello']])
      assert.equal(compatRes.command, 'SELECT')
      assert.equal(compatRes.rowCount, 1)

      // Also verify direct PgClient adapter
      const client = await PgClient.connect({
        host: '127.0.0.1',
        port: srv.port,
        ssl: { mode: 'disable' },
      })
      try {
        const clientDriver = createPgSqlDriver(client)
        const cRows = await clientDriver.queryRows('SELECT 1')
        assert.deepEqual(cRows, [[42, 'hello']])
      } finally {
        await client.close()
      }
    } finally {
      await pool.close()
      await srv.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 5. Core & SQL boundary test (pay only for what you reach)
// ---------------------------------------------------------------------------

function extractModuleSpecifiers(source: string): string[] {
  const specs: string[] = []
  let i = 0
  while (i < source.length) {
    const fromIdx = source.indexOf('from ', i)
    if (fromIdx === -1) break
    let j = fromIdx + 5
    while (j < source.length && (source.charCodeAt(j) === 32 || source.charCodeAt(j) === 9)) {
      j += 1
    }
    const quote = source.charCodeAt(j)
    if (quote === 39 || quote === 34) {
      const end = source.indexOf(String.fromCharCode(quote), j + 1)
      if (end !== -1) {
        specs.push(source.slice(j + 1, end))
        i = end + 1
        continue
      }
    }
    i = fromIdx + 5
  }
  return specs
}

describe('Core & SQL module boundary', () => {
  it('src/index.ts and src/sql-driver.ts dependency graphs import ZERO @hyperts/*, @exprtlabs/*, or node:* modules', () => {
    const here = dirname(fileURLToPath(import.meta.url))
    const entries = [
      resolve(here, '../../src/index.ts'),
      resolve(here, '../../src/sql-driver.ts'),
    ]
    const visited = new Set<string>()
    const queue: string[] = [...entries]
    const forbiddenPrefixes = ['@hyperts/', '@exprtlabs/', 'node:']

    while (queue.length > 0) {
      const file = queue.shift()
      if (file === undefined || visited.has(file)) continue
      visited.add(file)

      const content = readFileSync(file, 'utf8')
      const specs = extractModuleSpecifiers(content)
      for (let i = 0; i < specs.length; i++) {
        const spec = specs[i]
        if (spec === undefined) continue
        for (let k = 0; k < forbiddenPrefixes.length; k++) {
          const badPrefix = forbiddenPrefixes[k]
          if (badPrefix !== undefined && spec.startsWith(badPrefix)) {
            assert.fail(`Core/SQL file ${file} must not import '${spec}'`)
          }
        }
        if (spec.startsWith('./') || spec.startsWith('../')) {
          const next = resolve(dirname(file), spec)
          if (!visited.has(next)) {
            queue.push(next)
          }
        }
      }
    }

    assert.ok(visited.size >= 15, `expected to walk core+sql graph, visited ${visited.size} files`)
  })
})
