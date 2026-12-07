// Focused regression tests for public release hardening (B5, B6, I1, I2, I3).
// Strict TypeScript: zero `any`, zero `as` casts, zero non-null assertions.

import assert from 'node:assert/strict'
import { createServer, type Server, type Socket } from 'node:net'
import { describe, it } from 'node:test'
import { build, freeze } from '@hyperts/threads'
import { PgClient } from '../../src/client/client.ts'
import { parseConnectionUrl } from '../../src/config.ts'
import {
  PG_ERR_CLOSED,
  PG_ERR_CONNECTION_DROPPED,
  PG_ERR_INVALID_CONFIG,
  PG_ERR_MALFORMED_VALUE,
  PgConnectionError,
  PgProtocolError,
} from '../../src/errors.ts'
import { PgPool } from '../../src/pool/pool.ts'
import { PgRealmHandle, type RealmPgConfig } from '../../src/realms.ts'
import { createPgSqlDb, type SqlOutput, type SqlQuery } from '../../src/sql-driver.ts'
import { encodeJsonbBinary, validateTextBinaryParam } from '../../src/types/binary.ts'
import { OID_INT4, OID_JSONB, OID_TEXT } from '../../src/types/oids.ts'
import { TypeRegistry } from '../../src/types/registry.ts'
import type { PgValue } from '../../src/types/values.ts'
import { concatChunks } from '../../src/wire/encoder.ts'
import type { PgFormatCode, PgTxStatus } from '../../src/wire/messages.ts'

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
  return (((buf[off] ?? 0) << 8) | (buf[off + 1] ?? 0)) & 0xffff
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

interface RecordedBind {
  readonly stmtName: string
  readonly paramFormats: readonly number[]
  readonly paramValues: readonly (Uint8Array | null)[]
}

interface MockServer {
  readonly port: number
  readonly binds: RecordedBind[]
  dropAllSockets(): void
  close(): Promise<void>
}

async function startMockServer(): Promise<MockServer> {
  const sockets = new Set<Socket>()
  const binds: RecordedBind[] = []

  const server: Server = createServer((sock) => {
    sockets.add(sock)
    sock.once('close', () => sockets.delete(sock))

    const reader = new FrontendFrameReader()
    const statements = new Map<string, string>()
    let txStatus: PgTxStatus = 'I'
    let boundStmt = ''
    let lastBind: RecordedBind | undefined = undefined
    let boundResultFormats: number[] = []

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
          if (sql.includes('$1::text')) {
            sock.write(
              concatChunks([
                msgParameterDescription([OID_TEXT]),
                msgRowDescription([{ name: 'val', typeOid: OID_TEXT, format: 0 }]),
              ]),
            )
          } else if (sql.includes('$1::int4')) {
            sock.write(
              concatChunks([
                msgParameterDescription([OID_INT4]),
                msgRowDescription([{ name: 'val', typeOid: OID_INT4, format: 0 }]),
              ]),
            )
          } else if (sql.startsWith('SELECT')) {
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
          pos += 2
          const paramFormats: number[] = []
          for (let i = 0; i < numParamFmts; i++) {
            paramFormats.push(readI16(msg.payload, pos))
            pos += 2
          }
          const numParams = readI16(msg.payload, pos)
          pos += 2
          const paramValues: (Uint8Array | null)[] = []
          for (let i = 0; i < numParams; i++) {
            const plen = readI32(msg.payload, pos)
            pos += 4
            if (plen === -1) {
              paramValues.push(null)
            } else {
              paramValues.push(msg.payload.slice(pos, pos + plen))
              pos += plen
            }
          }
          const numResFmts = readI16(msg.payload, pos)
          pos += 2
          boundResultFormats = []
          for (let i = 0; i < numResFmts; i++) {
            boundResultFormats.push(readI16(msg.payload, pos))
            pos += 2
          }
          lastBind = { stmtName: stmt.value, paramFormats, paramValues }
          binds.push(lastBind)
          sock.write(msgBindComplete())
        } else if (msg.tag === 'E') {
          const sql = statements.get(boundStmt) ?? ''
          if (sql.startsWith('BEGIN')) {
            txStatus = 'T'
            sock.write(msgCommandComplete('BEGIN'))
          } else if (sql === 'COMMIT') {
            txStatus = 'I'
            sock.write(msgCommandComplete('COMMIT'))
          } else if (sql === 'ROLLBACK') {
            txStatus = 'I'
            sock.write(msgCommandComplete('ROLLBACK'))
          } else if (sql.includes('$1::text')) {
            const p0 = lastBind?.paramValues[0] ?? null
            sock.write(
              concatChunks([
                msgDataRow([p0]),
                msgCommandComplete('SELECT 1'),
              ]),
            )
          } else if (sql.includes('$1::int4')) {
            const p0 = lastBind?.paramValues[0] ?? null
            const fmt0 = lastBind?.paramFormats[0] ?? 0
            const n = p0 === null ? 0 : fmt0 === 1 ? readI32(p0, 0) : Number(decodeUtf8(p0))
            const resFmt0 = boundResultFormats.length === 0 ? 0 : (boundResultFormats[0] ?? 0)
            const outCell =
              resFmt0 === 1
                ? new Uint8Array([
                    (n >>> 24) & 0xff,
                    (n >>> 16) & 0xff,
                    (n >>> 8) & 0xff,
                    n & 0xff,
                  ])
                : utf8(String(n))
            sock.write(
              concatChunks([
                msgDataRow([outCell]),
                msgCommandComplete('SELECT 1'),
              ]),
            )
          } else if (sql.startsWith('SELECT')) {
            const col0Fmt = boundResultFormats.length === 0 ? 0 : (boundResultFormats[0] ?? 0)
            const row1Col0 = col0Fmt === 1 ? new Uint8Array([0, 0, 0, 1]) : utf8('1')
            const row2Col0 = col0Fmt === 1 ? new Uint8Array([0, 0, 0, 2]) : utf8('2')
            sock.write(
              concatChunks([
                msgDataRow([row1Col0, utf8('alpha')]),
                msgDataRow([row2Col0, utf8('beta')]),
                msgCommandComplete('SELECT 2'),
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
    binds,
    dropAllSockets(): void {
      for (const s of sockets) {
        s.destroy()
      }
    },
    close(): Promise<void> {
      for (const s of sockets) {
        s.destroy()
      }
      return new Promise<void>((resolve) => server.close(() => resolve()))
    },
  }
}

describe('B5: Run-1 vs Run-2 param parity and binary text/jsonb NUL rejection', () => {
  it('falls back to text format on Run-2 when JS param type differs from inferred OID', async () => {
    const reg = new TypeRegistry()
    // Mixed types targeting OID_TEXT and OID_INT4 fall back to plain-text (format 0)
    const numAsText = reg.encodeParam(42, OID_TEXT, true)
    assert.equal(numAsText.format, 0)
    assert.equal(decodeUtf8(numAsText.bytes ?? new Uint8Array(0)), '42')

    const strAsInt4 = reg.encodeParam('42', OID_INT4, true)
    assert.equal(strAsInt4.format, 0)
    assert.equal(decodeUtf8(strAsInt4.bytes ?? new Uint8Array(0)), '42')

    // End-to-end Run-1 (cache miss) and Run-2 (cache hit) parity on PgClient
    const srv = await startMockServer()
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
    })
    try {
      const r1 = await client.query('SELECT $1::text AS val', [42])
      const r2 = await client.query('SELECT $1::text AS val', [42])
      assert.equal(r1.rows[0]?.get('val'), '42')
      assert.equal(r2.rows[0]?.get('val'), '42')
      assert.equal(srv.binds[0]?.paramFormats[0], 0)
      assert.equal(srv.binds[1]?.paramFormats[0], 0)

      const i1 = await client.query('SELECT $1::int4 AS val', ['99'])
      const i2 = await client.query('SELECT $1::int4 AS val', ['99'])
      assert.equal(i1.rows[0]?.get('val'), 99)
      assert.equal(i2.rows[0]?.get('val'), 99)
    } finally {
      await client.close()
      await srv.close()
    }
  })

  it('rejects embedded NUL bytes in binary text and jsonb encoders', () => {
    const reg = new TypeRegistry()
    assert.throws(
      () => validateTextBinaryParam('abc\0def'),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
    )
    assert.throws(
      () => encodeJsonbBinary('{"a":"\0"}'),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
    )
    assert.throws(
      () => reg.encodeParam('bad\0text', OID_TEXT, true),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
    )
    assert.throws(
      () => reg.encodeParam('{"k":"\0"}', OID_JSONB, true),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
    )
  })
})

describe('B6: PgPool sweepTimer.unref()', () => {
  it('calls unref() on the idle sweep timer so idle pools do not block process exit', async () => {
    const srv = await startMockServer()
    const origSetTimeout = globalThis.setTimeout
    let unrefCalled = 0

    const wrappedSetTimeout: typeof setTimeout = Object.assign(
      (...args: Parameters<typeof setTimeout>): ReturnType<typeof setTimeout> => {
        const handle = origSetTimeout(...args)
        const origUnref = handle.unref.bind(handle)
        handle.unref = (): ReturnType<typeof setTimeout> => {
          unrefCalled += 1
          return origUnref()
        }
        return handle
      },
      origSetTimeout,
    )

    globalThis.setTimeout = wrappedSetTimeout
    const pool = new PgPool({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      min: 0,
      max: 2,
      idleTimeoutMs: 60_000,
    })

    try {
      await pool.query('SELECT 1')
      assert.ok(unrefCalled >= 1, `expected sweepTimer.unref() to be called, got ${unrefCalled}`)
    } finally {
      globalThis.setTimeout = origSetTimeout
      await pool.close()
      await srv.close()
    }
  })
})

describe('I1: Abandoned exclusive session on disconnect does not deadlock close()', () => {
  it('aborts queued waiters and resolves close() when socket drops during an abandoned exclusive session', async () => {
    const srv = await startMockServer()
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
    })

    try {
      // Acquire exclusive session and deliberately never call acquired.release()
      const acquired = await client.acquireExclusiveSession()
      void acquired

      // Enqueue another query behind the abandoned session
      const queuedQuery = client.query('SELECT 1')

      // Drop the socket from the server side (triggers failConnection)
      srv.dropAllSockets()

      await assert.rejects(
        () => queuedQuery,
        (err: unknown) =>
          err instanceof PgConnectionError &&
          (err.code === PG_ERR_CONNECTION_DROPPED || err.code === PG_ERR_CLOSED),
      )

      // close() must resolve promptly without deadlocking
      await client.close()
      assert.equal(client.isClosed, true)
    } finally {
      await srv.close()
    }
  })

  it('aborts queued waiters and resolves close() when destroy() is called during an abandoned exclusive session', async () => {
    const srv = await startMockServer()
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
    })

    try {
      const acquired = await client.acquireExclusiveSession()
      const queuedQuery = client.query('SELECT 1')
      const closePromise = client.close()

      client.destroy(new Error('forced disconnect'))

      await assert.rejects(
        () => queuedQuery,
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_CLOSED,
      )
      await closePromise
      // Calling stale release() after destroy must be a safe no-op
      acquired.release()
      assert.equal(client.isClosed, true)
    } finally {
      await srv.close()
    }
  })
})

describe('I2: IPv6 bracket stripping in ?host= query parameters', () => {
  it('strips surrounding brackets and percent-decodes IPv6 literals in ?host=', () => {
    const p1 = parseConnectionUrl('postgres:///mydb?host=[::1]')
    assert.deepEqual(p1.hosts, [{ kind: 'tcp', host: '::1', port: 5432 }])

    const p2 = parseConnectionUrl('postgres:///mydb?host=%5B%3A%3A1%5D&port=5433')
    assert.deepEqual(p2.hosts, [{ kind: 'tcp', host: '::1', port: 5433 }])

    const p3 = parseConnectionUrl('postgres:///mydb?host=[fe80::1%25en0],[::1]&port=5432,5434')
    assert.deepEqual(p3.hosts, [
      { kind: 'tcp', host: 'fe80::1%en0', port: 5432 },
      { kind: 'tcp', host: '::1', port: 5434 },
    ])

    assert.throws(
      () => parseConnectionUrl('postgres:///mydb?host=[::1'),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
    assert.throws(
      () => parseConnectionUrl('postgres:///mydb?host=[]'),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
  })
})

describe('I3: Symmetric forEachRow() across all surfaces and direct bind in pipeline/prepare', () => {
  it('supports forEachRow on PgPool, PgTransaction, PgExclusiveSession, PgSqlDb, TransactionSqlDb, and PgRealmHandle', async () => {
    const srv = await startMockServer()
    const pool = new PgPool({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
      max: 2,
    })

    try {
      // 1. PgPool.forEachRow
      const poolRows: (readonly PgValue[])[] = []
      await pool.forEachRow('SELECT id, label FROM items', [], (row) => {
        poolRows.push([...row])
      })
      assert.deepEqual(poolRows, [
        [1, 'alpha'],
        [2, 'beta'],
      ])

      // 2. PgTransaction.forEachRow
      const txRows: (readonly PgValue[])[] = []
      await pool.transaction(async (tx) => {
        await tx.forEachRow('SELECT id, label FROM items', [], (row) => {
          txRows.push([...row])
        })
      })
      assert.deepEqual(txRows, [
        [1, 'alpha'],
        [2, 'beta'],
      ])

      // 3. PgExclusiveSession.forEachRow
      const sessRows: (readonly PgValue[])[] = []
      const borrowed = await pool.acquire()
      try {
        await borrowed.client.withExclusiveSession(async (session) => {
          await session.forEachRow('SELECT id, label FROM items', [], (row) => {
            sessRows.push([...row])
          })
        })
      } finally {
        borrowed.release()
      }
      assert.deepEqual(sessRows, [
        [1, 'alpha'],
        [2, 'beta'],
      ])

      // 4. PgSqlDb / TransactionSqlDb.forEachRow
      const db = createPgSqlDb(pool)
      const qItems: SqlQuery = { name: 'items', text: 'SELECT id, label FROM items', writes: false }
      const sqlTxRows: (readonly SqlOutput[])[] = []
      await db.transaction(async (tx) => {
        await tx.forEachRow(qItems, [], (row) => {
          sqlTxRows.push([...row])
        })
      })
      assert.deepEqual(sqlTxRows, [
        [1, 'alpha'],
        [2, 'beta'],
      ])

      // 5. PgRealmHandle.forEachRow
      const rcfg = freeze(
        build((): RealmPgConfig => ({
          host: '127.0.0.1',
          port: srv.port,
          sslMode: 'disable',
          max: 2,
        })),
      )
      const realmHandle = new PgRealmHandle(rcfg)
      try {
        const realmRows: (readonly PgValue[])[] = []
        await realmHandle.forEachRow('SELECT id, label FROM items', [], (row) => {
          realmRows.push([...row])
        })
        assert.deepEqual(realmRows, [
          [1, 'alpha'],
          [2, 'beta'],
        ])
      } finally {
        await realmHandle.close()
      }
    } finally {
      await pool.close()
      await srv.close()
    }
  })

  it('uses direct bind cleanly in pipeline() and prepare().execute()', async () => {
    const srv = await startMockServer()
    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: srv.port,
      ssl: { mode: 'disable' },
    })

    try {
      // Warm cache for SELECT $1::int4
      const warm = await client.query('SELECT $1::int4 AS val', [10])
      assert.equal(warm.rows[0]?.get('val'), 10)

      // Pipeline mixing cached binary bind and uncached text bind
      const pipeRes = await client.pipeline([
        { sql: 'SELECT $1::int4 AS val', params: [20] },
        { sql: 'SELECT $1::text AS val', params: ['piped'] },
      ])
      assert.equal(pipeRes.length, 2)
      assert.equal(pipeRes[0]?.kind, 'ok')
      assert.equal(pipeRes[1]?.kind, 'ok')
      if (pipeRes[0]?.kind === 'ok') {
        assert.equal(pipeRes[0].result.rows[0]?.get('val'), 20)
      }
      if (pipeRes[1]?.kind === 'ok') {
        assert.equal(pipeRes[1].result.rows[0]?.get('val'), 'piped')
      }

      // Pipeline rejects NUL param cleanly without hanging or breaking subsequent queries
      await assert.rejects(
        () => client.pipeline([{ sql: 'SELECT $1::text AS val', params: ['bad\0param'] }]),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
      )

      // Explicit prepare().execute() uses direct bind with binary int4 and fallback mixed types
      const stmt = await client.prepare('SELECT $1::int4 AS val')
      try {
        const e1 = await stmt.execute([77])
        assert.equal(e1.rows[0]?.get('val'), 77)
        const e2 = await stmt.execute(['88'])
        assert.equal(e2.rows[0]?.get('val'), 88)
      } finally {
        await stmt.close()
      }
    } finally {
      await client.close()
      await srv.close()
    }
  })
})
