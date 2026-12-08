import assert from 'node:assert/strict'
import { createServer, type Server, type Socket } from 'node:net'
import { describe, it } from 'node:test'
import { PgClient } from '../../src/client/client.ts'
import {
  PG_ERR_CLOSED,
  PG_ERR_INVALID_CONFIG,
  PG_ERR_QUERY_CANCELED,
  PG_ERR_SCHEMA_ROW_COUNT,
  PG_ERR_UNEXPECTED_STATE,
  PgConnectionError,
  PgDatabaseError,
  PgProtocolError,
  PgSchemaError,
  PgTimeoutError,
} from '../../src/errors.ts'
import { PgPool } from '../../src/pool/pool.ts'
import {
  createHyperSqlCompatClient,
  createPgSqlDb,
  type SqlOutput,
  type SqlQuery,
} from '../../src/sql-driver.ts'
import type { PgValue } from '../../src/types/values.ts'
import {
  OID_BOOL,
  OID_BOOL_ARRAY,
  OID_BYTEA,
  OID_BYTEA_ARRAY,
  OID_FLOAT8_ARRAY,
  OID_INT4,
  OID_INT4_ARRAY,
  OID_INT8,
  OID_INT8_ARRAY,
  OID_INTERVAL,
  OID_INTERVAL_ARRAY,
  OID_JSON,
  OID_JSONB,
  OID_JSONB_ARRAY,
  OID_TEXT,
  OID_TEXT_ARRAY,
  OID_TIMESTAMPTZ,
  OID_TIMESTAMPTZ_ARRAY,
} from '../../src/types/oids.ts'
import { concatChunks } from '../../src/wire/encoder.ts'
import type { PgFormatCode, PgTxStatus } from '../../src/wire/messages.ts'

// ---------------------------------------------------------------------------
// Minimal wire helpers for in-process mock PostgreSQL v3.0 server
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

function readI16(buf: Uint8Array, off: number): number {
  const v = ((buf[off] ?? 0) << 8) | (buf[off + 1] ?? 0)
  return (v & 0x8000) !== 0 ? v - 0x10000 : v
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

function msgError(sqlState: string, message: string): Uint8Array {
  return frame(
    'E',
    concatChunks([
      new Uint8Array([86]),
      cstr('ERROR'),
      new Uint8Array([67]),
      cstr(sqlState),
      new Uint8Array([77]),
      cstr(message),
      new Uint8Array([0]),
    ]),
  )
}

function readCStringAt(
  buf: Uint8Array,
  pos: number,
): { readonly value: string; readonly next: number } {
  const nul = buf.indexOf(0, pos)
  const end = nul === -1 ? buf.length : nul
  return { value: decodeUtf8(buf.subarray(pos, end)), next: end + 1 }
}

function int4Bin(val: number): Uint8Array {
  const b = new Uint8Array(4)
  writeI32(b, 0, val)
  return b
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

interface MockServer {
  readonly port: number
  readonly executedSql: string[]
  readonly syncCount: () => number
  readonly terminateCount: () => number
  readonly terminated: Promise<void>
  close(): Promise<void>
}

async function startMockSqlServer(opts?: {
  readonly delaySelectMs?: number | undefined
  readonly delayReleaseMs?: number | undefined
  readonly failReleaseOnce?: boolean | undefined
  readonly onExecute?: (() => void) | undefined
  readonly onRelease?: (() => void) | undefined
}): Promise<MockServer> {
  const sockets = new Set<Socket>()
  const executedSql: string[] = []
  let syncs = 0
  let terminates = 0
  let failReleaseRemaining = opts?.failReleaseOnce === true
  let resolveTerminated: (() => void) | undefined = undefined
  const terminated = new Promise<void>((resolve) => {
    resolveTerminated = resolve
  })

  const server: Server = createServer((sock) => {
    sockets.add(sock)
    sock.once('close', () => sockets.delete(sock))

    const reader = new FrontendFrameReader()
    const statements = new Map<string, string>()
    let txStatus: PgTxStatus = 'I'
    let boundStmt = ''
    let boundResultFormats: number[] = []
    let inError = false
    let delayingExecute = false
    let deferredSync = false

    sock.on('data', (chunk) => {
      reader.push(chunk)
      if (reader.readStartup()) {
        sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
      }

      while (true) {
        const msg = reader.nextMessage()
        if (msg === null) break

        if (msg.tag === 'S') {
          syncs += 1
          inError = false
          if (delayingExecute) {
            deferredSync = true
          } else {
            sock.write(msgReadyForQuery(txStatus))
          }
        } else if (msg.tag === 'X') {
          terminates += 1
          if (resolveTerminated !== undefined) {
            const fn = resolveTerminated
            resolveTerminated = undefined
            fn()
          }
          sock.end()
        } else if (msg.tag === 'Q') {
          const sql = readCStringAt(msg.payload, 0).value
          executedSql.push(sql)
          sock.write(
            concatChunks([
              msgRowDescription([{ name: 'v', typeOid: OID_INT4, format: 0 }]),
              msgDataRow([utf8('9')]),
              msgCommandComplete('SELECT 1'),
              msgReadyForQuery(txStatus),
            ]),
          )
        } else if (inError) {
          continue
        } else if (msg.tag === 'P') {
          const stmt = readCStringAt(msg.payload, 0)
          const sql = readCStringAt(msg.payload, stmt.next).value
          statements.set(stmt.value, sql)
          boundStmt = stmt.value
          if (sql === 'FAIL_SQL') {
            inError = true
            if (txStatus === 'T') txStatus = 'E'
            sock.write(msgError('42601', 'forced pipeline failure'))
          } else {
            sock.write(msgParseComplete())
          }
        } else if (msg.tag === 'D') {
          const name = readCStringAt(msg.payload, 1).value
          const sql = statements.get(name) ?? ''
          if (sql === 'SELECT_SCALAR') {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([
                  { name: 'id', typeOid: OID_INT8, format: 0 },
                  { name: 'num', typeOid: OID_INT4, format: 0 },
                  { name: 'name', typeOid: OID_TEXT, format: 0 },
                  { name: 'ok', typeOid: OID_BOOL, format: 0 },
                  { name: 'raw', typeOid: OID_BYTEA, format: 0 },
                  { name: 'ts', typeOid: OID_TIMESTAMPTZ, format: 0 },
                ]),
              ]),
            )
          } else if (sql === 'SELECT_COMPOUND') {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([
                  { name: 'dur', typeOid: OID_INTERVAL, format: 0 },
                  { name: 'tags', typeOid: OID_INT4_ARRAY, format: 0 },
                ]),
              ]),
            )
          } else if (sql === 'SELECT_ARRAYS') {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([
                  { name: 'bools', typeOid: OID_BOOL_ARRAY, format: 0 },
                  { name: 'texts', typeOid: OID_TEXT_ARRAY, format: 0 },
                  { name: 'bigs', typeOid: OID_INT8_ARRAY, format: 0 },
                  { name: 'floats', typeOid: OID_FLOAT8_ARRAY, format: 0 },
                  { name: 'blobs', typeOid: OID_BYTEA_ARRAY, format: 0 },
                  { name: 'ts', typeOid: OID_TIMESTAMPTZ_ARRAY, format: 0 },
                  { name: 'ivs', typeOid: OID_INTERVAL_ARRAY, format: 0 },
                  { name: 'jsons', typeOid: OID_JSONB_ARRAY, format: 0 },
                  { name: 'mat', typeOid: OID_INT4_ARRAY, format: 0 },
                  { name: 'j', typeOid: OID_JSON, format: 0 },
                  { name: 'jb', typeOid: OID_JSONB, format: 0 },
                ]),
              ]),
            )
          } else if (sql === 'SELECT_EMPTY' || sql === 'SELECT_TWO' || sql.startsWith('SELECT')) {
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
          if (opts?.onExecute !== undefined) {
            opts.onExecute()
          }
          if (sql.startsWith('RELEASE') && opts?.onRelease !== undefined) {
            opts.onRelease()
          }
          const respond = (): void => {
            if (sql.startsWith('BEGIN')) {
              txStatus = 'T'
              sock.write(msgCommandComplete('BEGIN'))
            } else if (sql === 'COMMIT') {
              txStatus = 'I'
              sock.write(msgCommandComplete('COMMIT'))
            } else if (sql === 'ROLLBACK') {
              txStatus = 'I'
              sock.write(msgCommandComplete('ROLLBACK'))
            } else if (sql.startsWith('RELEASE') && failReleaseRemaining) {
              failReleaseRemaining = false
              sock.write(msgError('3B001', 'forced savepoint release failure'))
            } else if (
              sql.startsWith('SAVEPOINT') ||
              sql.startsWith('RELEASE') ||
              sql.startsWith('ROLLBACK TO')
            ) {
              sock.write(msgCommandComplete(sql.split(' ')[0] ?? 'SAVEPOINT'))
            } else if (sql === 'DDL_NO_COUNT') {
              sock.write(msgCommandComplete('CREATE TABLE'))
            } else if (sql.startsWith('UPDATE') || sql.startsWith('INSERT')) {
              sock.write(msgCommandComplete('UPDATE 2'))
            } else if (sql === 'SELECT_EMPTY') {
              sock.write(msgCommandComplete('SELECT 0'))
            } else if (sql === 'SELECT_TWO') {
              const fmt0 = boundResultFormats[0] ?? 0
              sock.write(
                concatChunks([
                  msgDataRow([fmt0 === 1 ? int4Bin(1) : utf8('1'), utf8('a')]),
                  msgDataRow([fmt0 === 1 ? int4Bin(2) : utf8('2'), utf8('b')]),
                  msgCommandComplete('SELECT 2'),
                ]),
              )
            } else if (sql === 'SELECT_SCALAR') {
              sock.write(
                concatChunks([
                  msgDataRow([
                    utf8('9007199254740993'),
                    utf8('7'),
                    utf8('alice'),
                    utf8('t'),
                    utf8('\\x0102ff'),
                    utf8('2026-05-01 12:00:00+00'),
                  ]),
                  msgCommandComplete('SELECT 1'),
                ]),
              )
            } else if (sql === 'SELECT_COMPOUND') {
              sock.write(
                concatChunks([
                  msgDataRow([utf8('1 mon 2 days 00:00:03'), utf8('{10,20,30}')]),
                  msgCommandComplete('SELECT 1'),
                ]),
              )
            } else if (sql === 'SELECT_ARRAYS') {
              sock.write(
                concatChunks([
                  msgDataRow([
                    utf8('{t,f,NULL}'),
                    utf8('{"",NULL,"NULL","a,b","x\\"y","c\\\\d"}'),
                    utf8('{-9223372036854775808,0,9223372036854775807,NULL}'),
                    utf8('{1.5,NaN,Infinity,-Infinity,NULL}'),
                    utf8('{"\\\\x0102ff",NULL}'),
                    utf8('{"2026-05-01 12:00:00.123456+00",NULL}'),
                    utf8('{"1 mon 2 days 00:00:03",NULL}'),
                    utf8('{"{\\"a\\":1}",NULL}'),
                    utf8('{{1,2},{3,NULL}}'),
                    utf8('{"k":"v"}'),
                    utf8('{"k":2}'),
                  ]),
                  msgCommandComplete('SELECT 1'),
                ]),
              )
            } else {
              const fmt0 = boundResultFormats[0] ?? 0
              sock.write(
                concatChunks([
                  msgDataRow([fmt0 === 1 ? int4Bin(42) : utf8('42'), utf8('hello')]),
                  msgCommandComplete('SELECT 1'),
                ]),
              )
            }
          }

          const delayMs =
            sql.startsWith('SELECT') && opts?.delaySelectMs !== undefined && opts.delaySelectMs > 0
              ? opts.delaySelectMs
              : sql.startsWith('RELEASE') &&
                  opts?.delayReleaseMs !== undefined &&
                  opts.delayReleaseMs > 0
                ? opts.delayReleaseMs
                : 0
          if (delayMs > 0) {
            delayingExecute = true
            setTimeout(() => {
              delayingExecute = false
              respond()
              if (deferredSync) {
                deferredSync = false
                sock.write(msgReadyForQuery(txStatus))
              }
            }, delayMs)
          } else {
            respond()
          }
        } else if (msg.tag === 'C') {
          const name = readCStringAt(msg.payload, 1).value
          statements.delete(name)
          sock.write(msgCloseComplete())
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
    syncCount: () => syncs,
    terminateCount: () => terminates,
    terminated,
    close(): Promise<void> {
      for (const s of sockets) {
        s.destroy()
      }
      return new Promise<void>((resolve) => server.close(() => resolve()))
    },
  }
}

// ---------------------------------------------------------------------------
// 1. PgClient fast path: idle queue + close() drain + rowMode: 'array' + backpressure
// ---------------------------------------------------------------------------

describe('PgClient zero-alloc fast path & drain safety', () => {
  it('drains an in-flight idle-fast-path query before close() sends Terminate', async () => {
    let notifyExec: (() => void) | undefined = undefined
    const execSeen = new Promise<void>((resolve) => {
      notifyExec = resolve
    })

    const srv = await startMockSqlServer({
      delaySelectMs: 25,
      onExecute: () => {
        if (notifyExec !== undefined) {
          const fn = notifyExec
          notifyExec = undefined
          fn()
        }
      },
    })

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    })

    try {
      // Idle fast path query (no signal, no timeout, no prior queue entries)
      const qPromise = client.query('SELECT 1', [], { rowMode: 'array' })
      await execSeen

      // close() called while idle-fast-path query is in flight
      const closePromise = client.close()

      // Subsequent query must be rejected immediately with PG_ERR_CLOSED
      await assert.rejects(
        () => client.query('SELECT 2'),
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_CLOSED,
      )

      const res = await qPromise
      assert.deepEqual(res.rawRows, [[42, 'hello']])
      assert.equal(res.rows.length, 0)

      await closePromise
      assert.equal(client.isClosed, true)
      await srv.terminated
      assert.equal(srv.terminateCount(), 1)
    } finally {
      await srv.close()
    }
  })

  it('skips Map row construction when rowMode is array across cache miss, cache hit, simple, pipeline, and prepare', async () => {
    const srv = await startMockSqlServer()
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
    })

    try {
      // Cache miss
      const miss = await client.query('SELECT 1', [], { rowMode: 'array' })
      assert.equal(miss.rows.length, 0)
      assert.deepEqual(miss.rawRows, [[42, 'hello']])

      // Cache hit
      const hit = await client.query('SELECT 1', [], { rowMode: 'array' })
      assert.equal(hit.rows.length, 0)
      assert.deepEqual(hit.rawRows, [[42, 'hello']])

      // Simple
      const simple = await client.simple('SELECT 9', { rowMode: 'array' })
      assert.equal(simple[0]?.rows.length, 0)
      assert.deepEqual(simple[0]?.rawRows, [[9]])

      // Pipeline
      const piped = await client.pipeline([{ sql: 'SELECT 1' }], { rowMode: 'array' })
      assert.equal(piped[0]?.kind, 'ok')
      if (piped[0]?.kind === 'ok') {
        assert.equal(piped[0].result.rows.length, 0)
        assert.deepEqual(piped[0].result.rawRows, [[42, 'hello']])
      }

      // PreparedStatement.execute
      const stmt = await client.prepare('SELECT 1')
      try {
        const exec = await stmt.execute([], { rowMode: 'array' })
        assert.equal(exec.rows.length, 0)
        assert.deepEqual(exec.rawRows, [[42, 'hello']])
      } finally {
        await stmt.close()
      }
    } finally {
      await client.close()
      await srv.close()
    }
  })

  it('handles large payload writes that trigger socket backpressure and drain', async () => {
    const srv = await startMockSqlServer()
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    })

    try {
      // 1 MiB text parameter exceeds default TCP socket highWaterMark, exercising drain path
      const largeParam = 'x'.repeat(1024 * 1024)
      const res = await client.query('SELECT $1', [largeParam], { rowMode: 'array' })
      assert.deepEqual(res.rawRows, [[42, 'hello']])
      assert.equal(res.rows.length, 0)
    } finally {
      await client.close()
      await srv.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 2. Official hyper-pg/sql adapter (createPgSqlDb)
// ---------------------------------------------------------------------------

describe('hyper-pg/sql (createPgSqlDb)', () => {
  it('validates int8AsNumber: false and timestamptzMode: date at construction (1006)', async () => {
    const poolBadInt8 = new PgPool({
      host: '127.0.0.1',
      port: 5432,
      ssl: { mode: 'disable' },
      int8AsNumber: true,
    })
    const poolBadTz = new PgPool({
      host: '127.0.0.1',
      port: 5432,
      ssl: { mode: 'disable' },
      timestamptzMode: 'micros',
    })
    try {
      assert.throws(
        () => createPgSqlDb(poolBadInt8),
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
      )
      assert.throws(
        () => createPgSqlDb(poolBadTz),
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
      )
    } finally {
      await poolBadInt8.close()
      await poolBadTz.close()
    }
  })

  it('supports all, one, run, transaction, beginTransaction, withConnection, and pipeline over PgPool', async () => {
    const srv = await startMockSqlServer()
    const pool = new PgPool({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      max: 2,
    })

    const qSelect: SqlQuery = { name: 'get_one', text: 'SELECT 1', writes: false }
    const qEmpty: SqlQuery = { name: 'get_empty', text: 'SELECT_EMPTY', writes: false }
    const qTwo: SqlQuery = { name: 'get_two', text: 'SELECT_TWO', writes: false }
    const qUpdate: SqlQuery = { name: 'upd', text: 'UPDATE items SET x = $1', writes: true }
    const qDdl: SqlQuery = { name: 'ddl', text: 'DDL_NO_COUNT', writes: true }
    const qFail: SqlQuery = { name: 'fail', text: 'FAIL_SQL', writes: false }

    try {
      const db = createPgSqlDb(pool)
      assert.equal(db.dialect, 'postgres')

      // all / one / run
      assert.deepEqual(await db.all(qSelect, []), [[42, 'hello']])
      assert.deepEqual(await db.one(qSelect, []), [42, 'hello'])
      assert.equal(await db.one(qEmpty, []), undefined)
      await assert.rejects(
        () => db.one(qTwo, []),
        (err: unknown) => err instanceof PgSchemaError && err.code === PG_ERR_SCHEMA_ROW_COUNT,
      )
      assert.deepEqual(await db.run(qUpdate, [1]), { changes: 2 })
      await assert.rejects(
        () => db.run(qDdl, []),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_UNEXPECTED_STATE,
      )

      // ArrayBufferView param (Int32Array) is accepted without error
      assert.deepEqual(await db.run(qUpdate, [new Int32Array([1, 2])]), { changes: 2 })

      // transaction with nested savepoint
      const txOut = await db.transaction(async (tx) => {
        const r1 = await tx.one(qSelect, [])
        const r2 = await tx.transaction(async (sp) => sp.run(qUpdate, [9]))
        return { r1, r2 }
      })
      assert.deepEqual(txOut.r1, [42, 'hello'])
      assert.deepEqual(txOut.r2, { changes: 2 })
      assert.equal(srv.executedSql.includes('BEGIN'), true)
      assert.equal(srv.executedSql.includes('COMMIT'), true)
      assert.equal(
        srv.executedSql.some((s) => s.startsWith('SAVEPOINT ')),
        true,
      )

      // beginTransaction: explicit commit + auto-rollback on Symbol.asyncDispose
      const tx1 = await db.beginTransaction()
      assert.deepEqual(await tx1.run(qUpdate, [3]), { changes: 2 })
      await tx1.commit()
      assert.equal(pool.stats.active, 0)

      const rollbackBefore = srv.executedSql.filter((s) => s === 'ROLLBACK').length
      {
        await using tx2 = await db.beginTransaction()
        await tx2.one(qSelect, [])
        // Nested beginTransaction -> savepoint
        await using spTx = await tx2.beginTransaction()
        await spTx.run(qUpdate, [4])
        await spTx.commit()
      }
      const rollbackAfter = srv.executedSql.filter((s) => s === 'ROLLBACK').length
      assert.equal(rollbackAfter, rollbackBefore + 1)
      assert.equal(pool.stats.active, 0)

      // withConnection pins ONE pooled client for multiple queries
      await db.withConnection(async (conn) => {
        assert.equal(pool.stats.active, 1)
        const a = await conn.one(qSelect, [])
        const b = await conn.run(qUpdate, [5])
        assert.equal(pool.stats.active, 1)
        assert.deepEqual(a, [42, 'hello'])
        assert.deepEqual(b, { changes: 2 })
      })
      assert.equal(pool.stats.active, 0)

      // pipeline batches all/one/run into a single network RTT (1 Sync)
      const syncsBefore = srv.syncCount()
      const [pAll, pOne, pRun] = await db.pipeline(async (pipe) => {
        const a = pipe.all(qSelect, [])
        const b = pipe.one(qSelect, [])
        const c = pipe.run(qUpdate, [6])
        return Promise.all([a, b, c])
      })
      assert.equal(srv.syncCount() - syncsBefore, 1)
      assert.deepEqual(pAll, [[42, 'hello']])
      assert.deepEqual(pOne, [42, 'hello'])
      assert.deepEqual(pRun, { changes: 2 })
      assert.equal(pool.stats.active, 0)

      // pipeline error propagates PgDatabaseError and aborts trailing item
      await db.pipeline(async (pipe) => {
        const pOk = pipe.one(qSelect, [])
        const pErr = pipe.all(qFail, [])
        const pAborted = pipe.one(qSelect, [])
        assert.deepEqual(await pOk, [42, 'hello'])
        await assert.rejects(
          () => pErr,
          (err: unknown) => err instanceof PgDatabaseError && err.sqlState === '42601',
        )
        await assert.rejects(
          () => pAborted,
          (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_UNEXPECTED_STATE,
        )
      })

      // Disposing root handle does NOT close caller-owned pool
      await db[Symbol.asyncDispose]()
      assert.equal(pool.isClosed, false)
    } finally {
      await pool.close()
      await srv.close()
    }
  })

  it('returns direct scalar SqlOutput types (zero-copy) and normalizes compound PgValue types (interval, arrays)', async () => {
    const srv = await startMockSqlServer()
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    })

    const qScalar: SqlQuery = { name: 'scalar', text: 'SELECT_SCALAR', writes: false }
    const qCompound: SqlQuery = { name: 'compound', text: 'SELECT_COMPOUND', writes: false }

    try {
      const db = createPgSqlDb(client)

      // Direct scalar columns: int8 -> bigint, int4 -> number, text -> string, bool -> boolean, bytea -> Uint8Array, timestamptz -> Date
      const scalarRows = await db.all(qScalar, [])
      assert.equal(scalarRows.length, 1)
      const sRow = scalarRows[0]
      assert.ok(sRow !== undefined)
      assert.equal(sRow[0], 9007199254740993n)
      assert.equal(sRow[1], 7)
      assert.equal(sRow[2], 'alice')
      assert.equal(sRow[3], true)
      assert.ok(sRow[4] instanceof Uint8Array)
      assert.deepEqual(sRow[4], new Uint8Array([0x01, 0x02, 0xff]))
      assert.ok(sRow[5] instanceof Date)
      assert.equal(sRow[5].toISOString(), '2026-05-01T12:00:00.000Z')

      // Compound columns: PgInterval -> string, int4[] -> PostgreSQL array literal
      const compoundRows = await db.all(qCompound, [])
      assert.equal(compoundRows.length, 1)
      const cRow = compoundRows[0]
      assert.ok(cRow !== undefined)
      assert.equal(typeof cRow[0], 'string')
      assert.equal(cRow[1], '{10,20,30}')
    } finally {
      await client.close()
      await srv.close()
    }
  })

  it('accepts PgPoolConfig directly and closes its owned pool on close() / asyncDispose', async () => {
    const srv = await startMockSqlServer()
    try {
      assert.throws(
        () =>
          createPgSqlDb({
            host: '127.0.0.1',
            port: srv.port,
            user: 'u',
            database: 'd',
            ssl: { mode: 'disable' },
            int8AsNumber: true,
          }),
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
      )

      const db = createPgSqlDb({
        host: '127.0.0.1',
        port: srv.port,
        user: 'u',
        database: 'd',
        max: 2,
        ssl: { mode: 'disable' },
      })
      const row = await db.one({ name: 'get_one', text: 'SELECT 1', writes: false }, [])
      assert.deepEqual(row, [42, 'hello'])
      await db.close()
    } finally {
      await srv.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 3. Wave 3 Pillar D: SavepointSqlTx 3-state machine, pipeline per-query signal, forEachRow
// ---------------------------------------------------------------------------

describe('SavepointSqlTx 3-state machine', () => {
  it('rejects queries and concurrent commit/rollback/dispose with PG_ERR_UNEXPECTED_STATE while committing', async () => {
    let notifyRelease: (() => void) | undefined = undefined
    const releaseSeen = new Promise<void>((resolve) => {
      notifyRelease = resolve
    })
    const srv = await startMockSqlServer({
      delayReleaseMs: 35,
      onRelease: () => {
        if (notifyRelease !== undefined) {
          const fn = notifyRelease
          notifyRelease = undefined
          fn()
        }
      },
    })
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    })
    const qSelect: SqlQuery = { name: 'get_one', text: 'SELECT 1', writes: false }
    const qUpdate: SqlQuery = { name: 'upd', text: 'UPDATE items SET x = 1', writes: true }

    try {
      const db = createPgSqlDb(client)
      const tx = await db.beginTransaction()
      const sp = await tx.beginTransaction()

      const commitPromise = sp.commit()
      await releaseSeen

      // While committing: all/one/run and concurrent commit/rollback/dispose reject with PG_ERR_UNEXPECTED_STATE
      await assert.rejects(
        () => sp.all(qSelect, []),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_UNEXPECTED_STATE,
      )
      await assert.rejects(
        () => sp.one(qSelect, []),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_UNEXPECTED_STATE,
      )
      await assert.rejects(
        () => sp.run(qUpdate, []),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_UNEXPECTED_STATE,
      )
      await assert.rejects(
        () => sp.commit(),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_UNEXPECTED_STATE,
      )
      await assert.rejects(
        () => sp.rollback(),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_UNEXPECTED_STATE,
      )
      await assert.rejects(
        () => sp[Symbol.asyncDispose](),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_UNEXPECTED_STATE,
      )

      await commitPromise

      // After commit succeeds -> closed (PG_ERR_CLOSED for queries/commit, idempotent rollback/dispose)
      await assert.rejects(
        () => sp.all(qSelect, []),
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_CLOSED,
      )
      await assert.rejects(
        () => sp.commit(),
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_CLOSED,
      )
      await sp.rollback()
      await sp[Symbol.asyncDispose]()
      await tx.commit()
    } finally {
      await client.close()
      await srv.close()
    }
  })

  it('restores active state when RELEASE SAVEPOINT fails so subsequent rollback/dispose rolls back cleanly', async () => {
    const srv = await startMockSqlServer({ failReleaseOnce: true })
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    })

    try {
      const db = createPgSqlDb(client)
      const tx = await db.beginTransaction()
      const sp = await tx.beginTransaction()

      await assert.rejects(
        () => sp.commit(),
        (err: unknown) => err instanceof PgDatabaseError && err.sqlState === '3B001',
      )

      const rollbacksBefore = srv.executedSql.filter((s) => s.startsWith('ROLLBACK TO SAVEPOINT')).length
      await sp.rollback()
      const rollbacksAfter = srv.executedSql.filter((s) => s.startsWith('ROLLBACK TO SAVEPOINT')).length
      assert.equal(rollbacksAfter, rollbacksBefore + 1)

      await tx.commit()
    } finally {
      await client.close()
      await srv.close()
    }
  })
})

describe('SqlPipelineRunner per-query AbortSignal', () => {
  it('combines per-query signal with pipeline signal and aborts in-flight batch', async () => {
    let notifyExec: (() => void) | undefined = undefined
    const execSeen = new Promise<void>((resolve) => {
      notifyExec = resolve
    })
    const srv = await startMockSqlServer({
      delaySelectMs: 80,
      onExecute: () => {
        if (notifyExec !== undefined) {
          const fn = notifyExec
          notifyExec = undefined
          fn()
        }
      },
    })
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
      cancelGraceMs: 20,
    })
    const qSelect: SqlQuery = { name: 'get_one', text: 'SELECT 1', writes: false }

    try {
      const db = createPgSqlDb(client)
      const pipeAc = new AbortController()
      const queryAc = new AbortController()

      await assert.rejects(
        () =>
          db.pipeline(
            async (pipe) => {
              const p1 = pipe.all(qSelect, [], { signal: queryAc.signal })
              const p2 = pipe.one(qSelect, [])
              await execSeen
              queryAc.abort()
              return Promise.all([p1, p2])
            },
            { signal: pipeAc.signal },
          ),
        (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_CANCELED,
      )
    } finally {
      await client.close()
      await srv.close()
    }
  })
})

describe('forEachRow synchronous streaming', () => {
  it('streams rows with a reused scratch array on PgClient (cache miss & hit) and PgSqlDatabase', async () => {
    const srv = await startMockSqlServer()
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
    })

    try {
      // Cache miss (text format)
      const missRows: (readonly PgValue[])[] = []
      const missRefs: (readonly PgValue[])[] = []
      await client.forEachRow('SELECT_TWO', [], (row) => {
        missRefs.push(row)
        missRows.push([...row])
      })
      assert.deepEqual(missRows, [
        [1, 'a'],
        [2, 'b'],
      ])
      assert.equal(missRefs.length, 2)
      assert.equal(missRefs[0], missRefs[1])

      // Cache hit (binary format)
      const hitRows: (readonly PgValue[])[] = []
      const hitRefs: (readonly PgValue[])[] = []
      await client.forEachRow('SELECT_TWO', [], (row) => {
        hitRefs.push(row)
        hitRows.push([...row])
      })
      assert.deepEqual(hitRows, [
        [1, 'a'],
        [2, 'b'],
      ])
      assert.equal(hitRefs.length, 2)
      assert.equal(hitRefs[0], hitRefs[1])

      // PgSqlDatabase.forEachRow with compound column normalization
      const db = createPgSqlDb(client)
      const qCompound: SqlQuery = { name: 'compound', text: 'SELECT_COMPOUND', writes: false }
      const sqlRows: (readonly SqlOutput[])[] = []
      await db.forEachRow(qCompound, [], (row) => {
        sqlRows.push([...row])
      })
      assert.equal(sqlRows.length, 1)
      assert.equal(typeof sqlRows[0]?.[0], 'string')
      assert.equal(sqlRows[0]?.[1], '{10,20,30}')
    } finally {
      await client.close()
      await srv.close()
    }
  })

  it('catches onRow exception, stops further callbacks, drains to ReadyForQuery, and keeps connection reusable', async () => {
    const srv = await startMockSqlServer()
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    })

    try {
      let callCount = 0
      const boom = new Error('onRow failure')
      await assert.rejects(
        () =>
          client.forEachRow('SELECT_TWO', [], () => {
            callCount += 1
            throw boom
          }),
        (err: unknown) => err === boom,
      )
      assert.equal(callCount, 1)
      assert.equal(client.txStatus, 'I')

      // Connection remains synchronized and reusable after error drain
      const after = await client.query('SELECT 1', [], { rowMode: 'array' })
      assert.deepEqual(after.rawRows, [[42, 'hello']])
    } finally {
      await client.close()
      await srv.close()
    }
  })

  it('queues re-entrant queries issued inside onRow in FIFO order without corrupting active decoding', async () => {
    const srv = await startMockSqlServer()
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    })

    try {
      const events: string[] = []
      const reentrant: Promise<void>[] = []

      await client.forEachRow('SELECT_TWO', [], (row) => {
        const id = row[0]
        const label = row[1]
        events.push(`row:${String(id)}:${String(label)}`)
        if (id === 1) {
          reentrant.push(
            client.query('SELECT 1', [], { rowMode: 'array' }).then((res) => {
              events.push(`reentrant:${String(res.rawRows[0]?.[0])}:${String(res.rawRows[0]?.[1])}`)
            }),
          )
        }
      })
      events.push('forEachRow:done')

      assert.equal(reentrant.length, 1)
      await reentrant[0]
      assert.deepEqual(events, [
        'row:1:a',
        'row:2:b',
        'forEachRow:done',
        'reentrant:42:hello',
      ])
    } finally {
      await client.close()
      await srv.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 4. hyper-sql compatibility: timestamptzMode 'string', PG array literals, tx signal, compat client
// ---------------------------------------------------------------------------

describe('hyper-sql compatibility fixes', () => {
  it('accepts timestamptzMode string and date in createPgSqlDb while rejecting micros, and formats PG array literals', async () => {
    const srv = await startMockSqlServer()
    const poolStr = new PgPool({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      timestamptzMode: 'string',
      preparedStatements: { kind: 'unnamed' },
    })
    const qScalar: SqlQuery = { name: 'scalar', text: 'SELECT_SCALAR', writes: false }
    const qArrays: SqlQuery = { name: 'arrays', text: 'SELECT_ARRAYS', writes: false }

    try {
      const db = createPgSqlDb(poolStr)
      const sRow = await db.one(qScalar, [])
      assert.ok(sRow !== undefined)
      assert.equal(sRow[5], '2026-05-01T12:00:00Z')

      const expectedArrayRow: readonly SqlOutput[] = [
        '{t,f,NULL}',
        '{"",NULL,"NULL","a,b","x\\"y","c\\\\d"}',
        '{-9223372036854775808,0,9223372036854775807,NULL}',
        '{1.5,NaN,Infinity,-Infinity,NULL}',
        '{"\\\\x0102ff",NULL}',
        '{2026-05-01T12:00:00.123456Z,NULL}',
        '{"1 mons 2 days 00:00:03",NULL}',
        '{"{\\"a\\":1}",NULL}',
        '{{1,2},{3,NULL}}',
        '{"k":"v"}',
        '{"k":2}',
      ]
      assert.deepEqual(await db.one(qArrays, []), expectedArrayRow)

      const streamed: (readonly SqlOutput[])[] = []
      await db.forEachRow(qArrays, [], (row) => {
        streamed.push([...row])
      })
      assert.deepEqual(streamed, [expectedArrayRow])
    } finally {
      await poolStr.close()
      await srv.close()
    }
  })

  it('handles commit({ signal }) and rollback({ signal }) on TransactionSqlTx and SavepointSqlTx without stranding active tx', async () => {
    const srv = await startMockSqlServer()
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    })

    try {
      const db = createPgSqlDb(client)
      const abortedAc = new AbortController()
      abortedAc.abort()
      const liveAc = new AbortController()

      // Pre-aborted commit/rollback on TransactionSqlTx leaves tx roll-backable via asyncDispose
      const rollbacksBefore = srv.executedSql.filter((s) => s === 'ROLLBACK').length
      {
        await using tx = await db.beginTransaction()
        await assert.rejects(
          () => tx.commit({ signal: abortedAc.signal }),
          (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_CANCELED,
        )
        await assert.rejects(
          () => tx.rollback({ signal: abortedAc.signal }),
          (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_CANCELED,
        )
      }
      assert.equal(srv.executedSql.filter((s) => s === 'ROLLBACK').length, rollbacksBefore + 1)

      // Live signal forwarded on TransactionSqlTx & SavepointSqlTx
      const tx2 = await db.beginTransaction()
      const spRollbacksBefore = srv.executedSql.filter((s) =>
        s.startsWith('ROLLBACK TO SAVEPOINT'),
      ).length
      {
        await using sp = await tx2.beginTransaction()
        await assert.rejects(
          () => sp.commit({ signal: abortedAc.signal }),
          (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_CANCELED,
        )
        await assert.rejects(
          () => sp.rollback({ signal: abortedAc.signal }),
          (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_CANCELED,
        )
      }
      assert.equal(
        srv.executedSql.filter((s) => s.startsWith('ROLLBACK TO SAVEPOINT')).length,
        spRollbacksBefore + 1,
      )

      const sp2 = await tx2.beginTransaction()
      await sp2.commit({ signal: liveAc.signal })
      await tx2.commit({ signal: liveAc.signal })
    } finally {
      await client.close()
      await srv.close()
    }
  })

  it('createHyperSqlCompatClient exposes binaryMode, validates config, forwards signal/ArrayBufferView, and normalizes compound rows', async () => {
    const srv = await startMockSqlServer()
    const poolBad = new PgPool({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      timestamptzMode: 'micros',
    })
    const pool = new PgPool({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      timestamptzMode: 'string',
      preparedStatements: { kind: 'unnamed' },
    })
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      timestamptzMode: 'string',
      preparedStatements: { kind: 'unnamed' },
    })

    try {
      assert.throws(
        () => createHyperSqlCompatClient(poolBad),
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
      )

      const poolCompat = createHyperSqlCompatClient(pool)
      assert.equal(poolCompat.binaryMode, true)

      const abortedAc = new AbortController()
      abortedAc.abort()
      await assert.rejects(
        () =>
          poolCompat.query({
            text: 'SELECT 1',
            values: [new Int32Array([1, 2])],
            binary: true,
            signal: abortedAc.signal,
          }),
        (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_CANCELED,
      )

      const poolCompound = await poolCompat.query({
        text: 'SELECT_COMPOUND',
        values: [new Int32Array([1, 2])],
        binary: true,
      })
      assert.deepEqual(poolCompound.rows, [['1 mons 2 days 00:00:03', '{10,20,30}']])

      const clientCompat = createHyperSqlCompatClient(client)
      assert.equal(clientCompat.binaryMode, true)
      const clientCompound = await clientCompat.query({
        text: 'SELECT_COMPOUND',
        values: [],
        rowMode: 'array',
      })
      assert.deepEqual(clientCompound.rows, [['1 mons 2 days 00:00:03', '{10,20,30}']])
    } finally {
      await client.close()
      await pool.close()
      await poolBad.close()
      await srv.close()
    }
  })
})
