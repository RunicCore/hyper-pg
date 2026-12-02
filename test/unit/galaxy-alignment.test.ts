import assert from 'node:assert/strict'
import { createServer, type Server, type Socket } from 'node:net'
import { describe, it } from 'node:test'
import { U8x16 } from '#simd'
import { PgClient } from '../../src/client/client.ts'
import type { PgClientConfig } from '../../src/config.ts'
import {
  PG_ERR_CONNECTION_DROPPED,
  PG_ERR_INVALID_MESSAGE,
  PG_ERR_MALFORMED_VALUE,
  PG_ERR_QUERY_TIMEOUT,
  PgConnectionError,
  PgProtocolError,
  PgTimeoutError,
} from '../../src/errors.ts'
import { CopyStream, copyOut } from '../../src/features/copy.ts'
import { PgCursor } from '../../src/features/cursor.ts'
import { PgListener } from '../../src/features/listener.ts'
import { PgTransaction } from '../../src/features/transaction.ts'
import { PgPool } from '../../src/pool/pool.ts'
import { parseTextArray, parseTextArrayBytes } from '../../src/types/array-lexer.ts'
import { OID_INT4, OID_TEXT } from '../../src/types/oids.ts'
import { WireDecoder } from '../../src/wire/decoder.ts'
import {
  WireWriteCursor,
  concatChunks,
  encodeBind,
  encodeCancelRequest,
  encodeClose,
  encodeCopyData,
  encodeCopyDone,
  encodeCopyFail,
  encodeDescribe,
  encodeExecute,
  encodeFlush,
  encodeParse,
  encodePasswordMessage,
  encodeSASLInitialResponse,
  encodeSASLResponse,
  encodeSSLRequest,
  encodeSimpleQuery,
  encodeStartupMessage,
  encodeSync,
  encodeTerminate,
} from '../../src/wire/encoder.ts'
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

function msgPortalSuspended(): Uint8Array {
  return frame('s', new Uint8Array(0))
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
  cols: readonly { readonly name: string; readonly typeOid: number; readonly format?: PgFormatCode }[],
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

function msgCopyOutResponse(): Uint8Array {
  const p = new Uint8Array(3)
  p[0] = 0
  writeI16(p, 1, 0)
  return frame('H', p)
}

function msgCopyData(data: Uint8Array): Uint8Array {
  return frame('d', data)
}

function msgCopyDone(): Uint8Array {
  return frame('c', new Uint8Array(0))
}

function readCStringAt(buf: Uint8Array, pos: number): { readonly value: string; readonly next: number } {
  const nul = U8x16.findByte(buf, 0, pos)
  const end = nul === -1 ? buf.length : nul
  return { value: new TextDecoder().decode(buf.subarray(pos, end)), next: end + 1 }
}

class FrontendReader {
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
  close(): Promise<void>
}

async function startMockServer(onSocket: (sock: Socket) => void): Promise<MockServer> {
  const sockets = new Set<Socket>()
  const server: Server = createServer((sock) => {
    sockets.add(sock)
    sock.once('close', () => sockets.delete(sock))
    onSocket(sock)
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
    close(): Promise<void> {
      for (const s of sockets) s.destroy()
      return new Promise<void>((resolve) => server.close(() => resolve()))
    },
  }
}

// ---------------------------------------------------------------------------
// 1. Universal [Symbol.asyncDispose]() idempotency
// ---------------------------------------------------------------------------

describe('Universal [Symbol.asyncDispose]() idempotency', () => {
  it('disposes PgClient, PgPool, PgCursor, PgTransaction (rollback vs committed no-op), CopyStream, and PgListener idempotently', async () => {
    const executedSql: string[] = []
    let portalCloseCount = 0

    const server = await startMockServer((sock) => {
      const reader = new FrontendReader()
      let txStatus: PgTxStatus = 'I'
      let currentSql = ''

      sock.on('data', (chunk) => {
        reader.push(chunk)
        if (reader.readStartup()) {
          sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'Q') {
            const sql = readCStringAt(msg.payload, 0).value
            executedSql.push(sql)
            sock.write(concatChunks([msgCommandComplete('OK'), msgReadyForQuery(txStatus)]))
          } else if (msg.tag === 'P') {
            const stmt = readCStringAt(msg.payload, 0)
            currentSql = readCStringAt(msg.payload, stmt.next).value
            executedSql.push(currentSql)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            const target = String.fromCharCode(msg.payload[0] ?? 0)
            if (target === 'P') {
              sock.write(msgRowDescription([{ name: 'id', typeOid: OID_INT4 }]))
            } else {
              sock.write(concatChunks([msgParameterDescription([]), msgNoData()]))
            }
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            const portal = readCStringAt(msg.payload, 0).value
            if (portal !== '') {
              sock.write(concatChunks([msgDataRow([utf8('1')]), msgPortalSuspended()]))
            } else if (currentSql.startsWith('COPY')) {
              sock.write(
                concatChunks([
                  msgCopyOutResponse(),
                  msgCopyData(utf8('a\n')),
                  msgCopyDone(),
                  msgCommandComplete('COPY 1'),
                ]),
              )
            } else {
              if (currentSql === 'BEGIN') txStatus = 'T'
              if (currentSql === 'COMMIT' || currentSql === 'ROLLBACK') txStatus = 'I'
              sock.write(msgCommandComplete(currentSql))
            }
          } else if (msg.tag === 'C') {
            if (String.fromCharCode(msg.payload[0] ?? 0) === 'P') {
              portalCloseCount += 1
            }
            sock.write(msgCloseComplete())
          } else if (msg.tag === 'S') {
            sock.write(msgReadyForQuery(txStatus))
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const baseCfg: PgClientConfig = {
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    }

    try {
      // PgClient: await using + repeat dispose is idempotent
      let leakedClient: PgClient | undefined = undefined
      {
        await using client = await PgClient.connect(baseCfg)
        leakedClient = client
        assert.equal(client.isConnected, true)
      }
      assert.ok(leakedClient !== undefined)
      assert.equal(leakedClient.isClosed, true)
      await leakedClient[Symbol.asyncDispose]()

      // PgPool: await using + repeat dispose is idempotent
      let leakedPool: PgPool | undefined = undefined
      {
        await using pool = new PgPool({ ...baseCfg, max: 2 })
        leakedPool = pool
        await pool.simple('SELECT 1')
        assert.equal(pool.isClosed, false)
      }
      assert.ok(leakedPool !== undefined)
      assert.equal(leakedPool.isClosed, true)
      await leakedPool[Symbol.asyncDispose]()

      // PgTransaction (uncommitted -> rollback on dispose; committed -> no-op on dispose)
      // + PgCursor + CopyStream
      await using client = await PgClient.connect(baseCfg)

      // Uncommitted transaction rolls back on scope exit
      executedSql.length = 0
      {
        const acq = await client.acquireExclusiveSession()
        try {
          await acq.session.query('BEGIN')
          await using tx = new PgTransaction(acq.session)
          assert.equal(tx.isActive, true)
          // PgCursor disposed automatically on scope exit
          let leakedCursor: PgCursor | undefined = undefined
          {
            await using cur = await tx.cursor('SELECT id FROM t', [], { batchSize: 1 })
            leakedCursor = cur
            const rows = await cur.read()
            assert.equal(rows.length, 1)
          }
          assert.ok(leakedCursor !== undefined)
          assert.equal(leakedCursor.isClosed, true)
          assert.equal(portalCloseCount, 1)
          await leakedCursor[Symbol.asyncDispose]()
          assert.equal(portalCloseCount, 1)
        } finally {
          acq.release()
        }
      }
      assert.ok(executedSql.includes('ROLLBACK'))

      // Committed transaction does NOT rollback on dispose (idempotent no-op)
      executedSql.length = 0
      {
        const acq = await client.acquireExclusiveSession()
        try {
          await acq.session.query('BEGIN')
          await using tx = new PgTransaction(acq.session)
          await tx.commit()
          assert.equal(tx.isActive, false)
          await tx[Symbol.asyncDispose]()
        } finally {
          acq.release()
        }
      }
      assert.ok(executedSql.includes('COMMIT'))
      assert.equal(executedSql.includes('ROLLBACK'), false)

      // CopyStream: await using + idempotent repeat dispose
      let leakedCopy: CopyStream | undefined = undefined
      {
        await using stream = copyOut(client, 'COPY t TO STDOUT')
        leakedCopy = stream
        const first = await stream.next()
        assert.equal(first.done, false)
      }
      assert.ok(leakedCopy !== undefined)
      assert.equal(leakedCopy.isClosed, true)
      await leakedCopy[Symbol.asyncDispose]()

      // PgListener: await using + idempotent repeat dispose
      let leakedListener: PgListener | undefined = undefined
      {
        await using listener = new PgListener({ ...baseCfg, reconnect: false })
        leakedListener = listener
        await listener.connect()
        await listener.listen('events')
        assert.equal(listener.isConnected, true)
      }
      assert.ok(leakedListener !== undefined)
      assert.equal(leakedListener.isClosed, true)
      await leakedListener[Symbol.asyncDispose]()
    } finally {
      await server.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 2. WireWriteCursor & TextEncoder.encodeInto parity
// ---------------------------------------------------------------------------

describe('WireWriteCursor & TextEncoder.encodeInto', () => {
  it('matches encode* byte-for-byte across all messages, multi-byte UTF-8, large resize, and NUL rejection', () => {
    const cursor = new WireWriteCursor(16) // Force repeated resizes

    // Parity with multi-message batch
    const sqlUtf8 = "SELECT 'héllo 🚀 日本語' AS txt, $1::int4"
    const p1 = new Uint8Array([0, 0, 0, 42])
    cursor.writeParse('s_utf8', sqlUtf8, [OID_INT4])
    cursor.writeDescribe('S', 's_utf8')
    cursor.writeBind('', 's_utf8', [1], [p1, null], [0, 1])
    cursor.writeExecute('', 0)
    cursor.writeSync()

    const expectedBatch = concatChunks([
      encodeParse('s_utf8', sqlUtf8, [OID_INT4]),
      encodeDescribe('S', 's_utf8'),
      encodeBind('', 's_utf8', [1], [p1, null], [0, 1]),
      encodeExecute('', 0),
      encodeSync(),
    ])
    assert.deepEqual(cursor.toUint8Array(), expectedBatch)

    // Parity for remaining message types
    cursor.reset()
    cursor.writeSSLRequest()
    cursor.writeCancelRequest(11, 22)
    cursor.writeStartupMessage([['user', 'u'], ['database', 'd']])
    cursor.writePasswordMessage('pw')
    cursor.writeSASLInitialResponse('SCRAM-SHA-256', new Uint8Array([1, 2]))
    cursor.writeSASLResponse(new Uint8Array([3, 4]))
    cursor.writeSimpleQuery('SELECT 1')
    cursor.writeClose('P', 'p1')
    cursor.writeFlush()
    cursor.writeCopyData(new Uint8Array([5, 6]))
    cursor.writeCopyDone()
    cursor.writeCopyFail('stop')
    cursor.writeTerminate()

    assert.deepEqual(
      cursor.toUint8Array(),
      concatChunks([
        encodeSSLRequest(),
        encodeCancelRequest(11, 22),
        encodeStartupMessage([['user', 'u'], ['database', 'd']]),
        encodePasswordMessage('pw'),
        encodeSASLInitialResponse('SCRAM-SHA-256', new Uint8Array([1, 2])),
        encodeSASLResponse(new Uint8Array([3, 4])),
        encodeSimpleQuery('SELECT 1'),
        encodeClose('P', 'p1'),
        encodeFlush(),
        encodeCopyData(new Uint8Array([5, 6])),
        encodeCopyDone(),
        encodeCopyFail('stop'),
        encodeTerminate(),
      ]),
    )

    // Large message resize (> 64KB) + shrinkIfOversized()
    const bigSql = `SELECT '${'x'.repeat(70_000)}'`
    cursor.reset()
    cursor.writeSimpleQuery(bigSql)
    assert.ok(cursor.capacity > 65536)
    assert.deepEqual(cursor.toUint8Array(), encodeSimpleQuery(bigSql))
    cursor.shrinkIfOversized()
    assert.equal(cursor.capacity, 16)
    assert.equal(cursor.length, 0)

    // NUL byte rejection preserves cursor position cleanly
    cursor.reset()
    cursor.writeSync()
    const beforePos = cursor.length
    assert.throws(
      () => cursor.writeSimpleQuery('SELECT \0 bad'),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
    )
    assert.equal(cursor.length, beforePos)
  })
})

// ---------------------------------------------------------------------------
// 3. #simd U8x16.findByte CString & PG array lexer edge cases
// ---------------------------------------------------------------------------

describe('#simd U8x16.findByte CString & PG array lexer boundaries', () => {
  it('handles 1-byte, 15/16/17-byte boundaries, NULs, escaped quotes, and multi-byte UTF-8', () => {
    // U8x16.findByte boundary tests (1, 15, 16, 17, 31, 32, 33)
    for (const pos of [0, 1, 14, 15, 16, 17, 31, 32, 33]) {
      const buf = new Uint8Array(pos + 5)
      buf.fill(65) // 'A'
      buf[pos] = 0
      assert.equal(U8x16.findByte(buf, 0, 0), pos)
      assert.equal(U8x16.findByte(buf, 0, pos), pos)
      assert.equal(U8x16.findByte(buf, 0, pos + 1), -1)
    }

    // WireDecoder CString scans across 15/16/17-byte boundaries for ParameterStatus, RowDescription, ErrorResponse
    const dec = new WireDecoder()
    for (const nameLen of [1, 15, 16, 17, 33]) {
      const colName = 'c'.repeat(nameLen)
      dec.push(frame('S', concatChunks([cstr(colName), cstr('v'.repeat(nameLen))])))
      const ps = dec.nextMessage()
      assert.deepEqual(ps, { kind: 'ParameterStatus', name: colName, value: 'v'.repeat(nameLen) })

      dec.push(msgRowDescription([{ name: colName, typeOid: OID_TEXT }]))
      const rd = dec.nextMessage()
      assert.ok(rd !== null && rd.kind === 'RowDescription')
      assert.equal(rd.fields[0]?.name, colName)

      const errPayload = concatChunks([
        new Uint8Array([86]),
        cstr('ERROR'),
        new Uint8Array([67]),
        cstr('22000'),
        new Uint8Array([77]),
        cstr('m'.repeat(nameLen)),
        new Uint8Array([0]),
      ])
      dec.push(frame('E', errPayload))
      const er = dec.nextMessage()
      assert.ok(er !== null && er.kind === 'ErrorResponse')
      assert.equal(er.fields.message, 'm'.repeat(nameLen))
    }

    // PG array lexer across 15/16/17-byte boundaries, escaped quotes, NULLs, and multi-byte UTF-8
    const id = (s: string) => s
    const s15 = 'a'.repeat(15)
    const s16 = 'b'.repeat(16)
    const s17 = 'c'.repeat(17)
    const literal = `{${s15},${s16},${s17},NULL,"NULL","${s16}\\"quoted\\\\end","🚀日本語,€","\\€"}`
    const parsed = parseTextArray(literal, id)
    assert.deepEqual(parsed, [
      s15,
      s16,
      s17,
      null,
      'NULL',
      `${s16}"quoted\\end`,
      '🚀日本語,€',
      '€',
    ])

    // Direct parseTextArrayBytes with non-zero slice bounds
    const wrapped = utf8(`XX${literal}YY`)
    const parsedSlice = parseTextArrayBytes(
      wrapped,
      2,
      wrapped.length - 2,
      new TextDecoder(),
      id,
    )
    assert.deepEqual(parsedSlice, parsed)
  })
})

// ---------------------------------------------------------------------------
// 4. Deterministic fault injection (disconnect, partial packets, timeout)
// ---------------------------------------------------------------------------

class DeterministicRng {
  private state: number

  constructor(seed: number) {
    this.state = seed >>> 0
  }

  nextUint32(): number {
    this.state = (Math.imul(this.state, 1664525) + 1013904223) >>> 0
    return this.state
  }

  nextInt(min: number, maxInclusive: number): number {
    const span = maxInclusive - min + 1
    return min + (this.nextUint32() % span)
  }
}

describe('Deterministic fault injection (@hyperts/sim-style seeded harness)', () => {
  it('handles deterministic partial-packet fragmentation across multiple seeds without data corruption', async () => {
    const seeds = [0x1a2b3c4d, 0xdeadbeef, 0x00c0ffee]

    for (let sIdx = 0; sIdx < seeds.length; sIdx++) {
      const seed = seeds[sIdx] ?? 1
      const rng = new DeterministicRng(seed)

      const server = await startMockServer((sock) => {
        const reader = new FrontendReader()
        const sendFragmented = (payload: Uint8Array): void => {
          let offset = 0
          const sendNext = (): void => {
            if (sock.destroyed || offset >= payload.length) return
            const step = rng.nextInt(1, 7)
            const end = offset + step > payload.length ? payload.length : offset + step
            sock.write(payload.subarray(offset, end))
            offset = end
            if (offset < payload.length) {
              setImmediate(sendNext)
            }
          }
          sendNext()
        }

        sock.on('data', (chunk) => {
          reader.push(chunk)
          if (reader.readStartup()) {
            sendFragmented(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
          }
          while (true) {
            const msg = reader.nextMessage()
            if (msg === null) break
            if (msg.tag === 'Q') {
              sendFragmented(
                concatChunks([
                  msgRowDescription([{ name: 'v', typeOid: OID_TEXT }]),
                  msgDataRow([utf8(`seed-${seed}-🚀`)]),
                  msgCommandComplete('SELECT 1'),
                  msgReadyForQuery('I'),
                ]),
              )
            } else if (msg.tag === 'X') {
              sock.end()
            }
          }
        })
      })

      await using client = await PgClient.connect({
        host: '127.0.0.1',
        port: server.port,
        user: 'postgres',
        database: 'postgres',
        ssl: { mode: 'disable' },
      })

      try {
        const res = await client.simple('SELECT 1')
        assert.equal(res[0]?.rows[0]?.get('v'), `seed-${seed}-🚀`)
      } finally {
        await server.close()
      }
    }
  })

  it('surfaces PG_ERR_CONNECTION_DROPPED on deterministic mid-response disconnect and PG_ERR_QUERY_TIMEOUT on stall', async () => {
    let faultMode: 'drop-mid-frame' | 'stall-timeout' = 'drop-mid-frame'

    const server = await startMockServer((sock) => {
      const reader = new FrontendReader()
      sock.on('data', (chunk) => {
        reader.push(chunk)
        if (reader.readStartup()) {
          sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'Q') {
            if (faultMode === 'drop-mid-frame') {
              const partial = msgRowDescription([{ name: 'x', typeOid: OID_INT4 }]).subarray(0, 7)
              sock.write(partial, () => {
                sock.destroy()
              })
            }
            // stall-timeout intentionally sends nothing
          }
        }
      })
    })

    try {
      // 1. Mid-frame disconnect
      faultMode = 'drop-mid-frame'
      await using c1 = await PgClient.connect({
        host: '127.0.0.1',
        port: server.port,
        user: 'postgres',
        database: 'postgres',
        ssl: { mode: 'disable' },
      })
      await assert.rejects(
        () => c1.simple('SELECT 1'),
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_CONNECTION_DROPPED,
      )

      // 2. Deterministic query timeout stall
      faultMode = 'stall-timeout'
      await using c2 = await PgClient.connect({
        host: '127.0.0.1',
        port: server.port,
        user: 'postgres',
        database: 'postgres',
        ssl: { mode: 'disable' },
        cancelGraceMs: 25,
      })
      await assert.rejects(
        () => c2.simple('SELECT pg_sleep(10)', { timeoutMs: 30 }),
        (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_TIMEOUT,
      )
    } finally {
      await server.close()
    }
  })

  it('rejects truncated CString frames cleanly with PG_ERR_INVALID_MESSAGE under seeded fault decoder fuzz', () => {
    const rng = new DeterministicRng(0x5eed1234)
    for (let i = 0; i < 16; i++) {
      const len = rng.nextInt(1, 40)
      const unterminated = new Uint8Array(len)
      unterminated.fill(66) // no NUL terminator
      const dec = new WireDecoder()
      dec.push(frame('C', unterminated))
      assert.throws(
        () => dec.nextMessage(),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_INVALID_MESSAGE,
      )
    }
  })
})
