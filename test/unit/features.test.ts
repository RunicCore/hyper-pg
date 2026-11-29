import assert from 'node:assert/strict'
import { createServer, type Server, type Socket } from 'node:net'
import { describe, it } from 'node:test'
import { PgClient } from '../../src/client/client.ts'
import type { NotificationEvent } from '../../src/client/types.ts'
import {
  PG_ERR_CLOSED,
  PG_ERR_INT8_OVERFLOW,
  PG_ERR_INVALID_CONFIG,
  PG_ERR_MALFORMED_VALUE,
  PG_ERR_QUERY_CANCELED,
  PG_ERR_UNEXPECTED_STATE,
  PgConnectionError,
  PgDatabaseError,
  PgProtocolError,
  PgTimeoutError,
} from '../../src/errors.ts'
import { copyIn, copyOut } from '../../src/features/copy.ts'
import { PgListener, type ListenerEvent } from '../../src/features/listener.ts'
import {
  type PgTransaction,
  buildBeginSql,
  isRetryableTxError,
  runTransaction,
  runTransactionWithRetry,
} from '../../src/features/transaction.ts'
import { OID_INT4, OID_INT8, OID_TEXT } from '../../src/types/oids.ts'
import { concatChunks } from '../../src/wire/encoder.ts'
import type { PgFormatCode, PgTxStatus } from '../../src/wire/messages.ts'

// ---------------------------------------------------------------------------
// Wire frame helpers for the in-process mock PostgreSQL v3.0 TCP server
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

function msgBackendKeyData(pid: number, secret: number): Uint8Array {
  const p = new Uint8Array(8)
  writeI32(p, 0, pid)
  writeI32(p, 4, secret)
  return frame('K', p)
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
  const parts: Uint8Array[] = [
    new Uint8Array(['V'.charCodeAt(0)]),
    cstr('ERROR'),
    new Uint8Array(['C'.charCodeAt(0)]),
    cstr(sqlState),
    new Uint8Array(['M'.charCodeAt(0)]),
    cstr(message),
    new Uint8Array([0]),
  ]
  return frame('E', concatChunks(parts))
}

function msgCopyInResponse(overallFormat: PgFormatCode = 0): Uint8Array {
  const p = new Uint8Array(3)
  p[0] = overallFormat
  writeI16(p, 1, 0)
  return frame('G', p)
}

function msgCopyOutResponse(overallFormat: PgFormatCode = 0): Uint8Array {
  const p = new Uint8Array(3)
  p[0] = overallFormat
  writeI16(p, 1, 0)
  return frame('H', p)
}

function msgCopyData(data: Uint8Array): Uint8Array {
  return frame('d', data)
}

function msgCopyDone(): Uint8Array {
  return frame('c', new Uint8Array(0))
}

function msgNotification(pid: number, channel: string, payload: string): Uint8Array {
  const pidBuf = new Uint8Array(4)
  writeI32(pidBuf, 0, pid)
  return frame('A', concatChunks([pidBuf, cstr(channel), cstr(payload)]))
}

interface ParsedFrontendMsg {
  readonly tag: string
  readonly payload: Uint8Array
}

function readCStringAt(
  buf: Uint8Array,
  pos: number,
): { readonly value: string; readonly next: number } {
  const nul = buf.indexOf(0, pos)
  const end = nul === -1 ? buf.length : nul
  return { value: decodeUtf8(buf.subarray(pos, end)), next: end + 1 }
}

function parseParseSql(payload: Uint8Array): string {
  const stmt = readCStringAt(payload, 0)
  const sql = readCStringAt(payload, stmt.next)
  return sql.value
}

function parseExecutePayload(
  payload: Uint8Array,
): { readonly portal: string; readonly maxRows: number } {
  const p = readCStringAt(payload, 0)
  const maxRows = readI32(payload, p.next)
  return { portal: p.value, maxRows }
}

function parseClosePayload(
  payload: Uint8Array,
): { readonly target: string; readonly name: string } {
  const target = String.fromCharCode(payload[0] ?? 0)
  const name = readCStringAt(payload, 1).value
  return { target, name }
}

interface MockServerHandle {
  readonly port: number
  close(): Promise<void>
}

async function startMockPgServer(
  onConnection: (socket: Socket) => void,
): Promise<MockServerHandle> {
  const sockets = new Set<Socket>()
  const server: Server = createServer((sock) => {
    sockets.add(sock)
    sock.once('close', () => {
      sockets.delete(sock)
    })
    onConnection(sock)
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
    throw new Error('Expected TCP AddressInfo from mock server')
  }
  const port = addr.port

  return {
    port,
    close(): Promise<void> {
      for (const s of sockets) {
        s.destroy()
      }
      return new Promise<void>((resolve) => {
        server.close(() => resolve())
      })
    },
  }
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

  readStartupOrCancel():
    | { readonly kind: 'startup' }
    | { readonly kind: 'cancel'; readonly pid: number; readonly secret: number }
    | null {
    if (this.started || this.buf.length < 8) return null
    const len = readI32(this.buf, 0)
    if (this.buf.length < len) return null
    const code = readI32(this.buf, 4)
    const slice = this.buf.slice(0, len)
    this.buf = this.buf.slice(len)
    this.started = true
    if (code === 80877102) {
      return { kind: 'cancel', pid: readI32(slice, 8), secret: readI32(slice, 12) }
    }
    return { kind: 'startup' }
  }

  nextMessage(): ParsedFrontendMsg | null {
    if (!this.started || this.buf.length < 5) return null
    const tag = String.fromCharCode(this.buf[0] ?? 0)
    const len = readI32(this.buf, 1)
    if (this.buf.length < 1 + len) return null
    const payload = this.buf.slice(5, 1 + len)
    this.buf = this.buf.slice(1 + len)
    return { tag, payload }
  }
}

// ---------------------------------------------------------------------------
// 1. PgTransaction, Savepoints & Retry
// ---------------------------------------------------------------------------

describe('PgTransaction, nested savepoints, handle invalidation & retry', () => {
  it('builds deterministic BEGIN SQL and executes commit, rollback, and leaked handle rejection (1005)', async () => {
    assert.equal(buildBeginSql(), 'BEGIN')
    assert.equal(
      buildBeginSql({
        isolationLevel: 'serializable',
        readOnly: true,
        deferrable: true,
      }),
      'BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY DEFERRABLE',
    )
    assert.equal(
      buildBeginSql({
        isolationLevel: 'repeatable read',
        readOnly: false,
        deferrable: false,
      }),
      'BEGIN ISOLATION LEVEL REPEATABLE READ READ WRITE NOT DEFERRABLE',
    )

    const executedSql: string[] = []
    let txStatus: PgTxStatus = 'I'

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      let currentSql = ''

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'P') {
            currentSql = parseParseSql(msg.payload)
            executedSql.push(currentSql)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            if (currentSql.startsWith('SELECT')) {
              sock.write(
                concatChunks([
                  msgParameterDescription([]),
                  msgRowDescription([{ name: 'v', typeOid: OID_INT4, format: 0 }]),
                ]),
              )
            } else {
              sock.write(concatChunks([msgParameterDescription([]), msgNoData()]))
            }
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            if (currentSql.startsWith('BEGIN')) {
              txStatus = 'T'
              sock.write(msgCommandComplete('BEGIN'))
            } else if (currentSql === 'COMMIT') {
              txStatus = 'I'
              sock.write(msgCommandComplete('COMMIT'))
            } else if (currentSql === 'ROLLBACK') {
              txStatus = 'I'
              sock.write(msgCommandComplete('ROLLBACK'))
            } else if (currentSql.startsWith('SELECT')) {
              sock.write(
                concatChunks([msgDataRow([utf8('99')]), msgCommandComplete('SELECT 1')]),
              )
            } else {
              sock.write(msgCommandComplete(currentSql))
            }
          } else if (msg.tag === 'S') {
            sock.write(msgReadyForQuery(txStatus))
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    })

    try {
      const leakedHolder: { tx: PgTransaction | undefined } = { tx: undefined }

      const committedVal = await runTransaction(
        client,
        async (tx) => {
          leakedHolder.tx = tx
          assert.equal(tx.isActive, true)
          assert.equal(tx.txStatus, 'T')
          const res = await tx.query('SELECT 99 AS v')
          return res.rows[0]?.get('v')
        },
        {
          isolationLevel: 'serializable',
          readOnly: true,
          deferrable: true,
        },
      )

      assert.equal(committedVal, 99)
      assert.deepEqual(executedSql, [
        'BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY DEFERRABLE',
        'SELECT 99 AS v',
        'COMMIT',
      ])

      // Leaked handle must be closed and throw PG_ERR_CLOSED (1005)
      assert.equal(leakedHolder.tx?.isActive, false)
      await assert.rejects(
        () => {
          if (leakedHolder.tx === undefined) {
            throw new Error('Expected tx reference')
          }
          return leakedHolder.tx.query('SELECT 1')
        },
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_CLOSED,
      )

      // Rollback on throw
      executedSql.length = 0
      await assert.rejects(
        () =>
          runTransaction(client, async (tx) => {
            await tx.query('SELECT 99 AS v')
            throw new Error('boom inside tx')
          }),
        /boom inside tx/,
      )
      assert.deepEqual(executedSql, ['BEGIN', 'SELECT 99 AS v', 'ROLLBACK'])
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('supports nested savepoints with monotonic names, release/rollback, and child handle invalidation', async () => {
    const executedSql: string[] = []
    let txStatus: PgTxStatus = 'I'

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      let currentSql = ''

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'P') {
            currentSql = parseParseSql(msg.payload)
            executedSql.push(currentSql)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            sock.write(concatChunks([msgParameterDescription([]), msgNoData()]))
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            if (currentSql.startsWith('BEGIN')) txStatus = 'T'
            if (currentSql === 'COMMIT' || currentSql === 'ROLLBACK') txStatus = 'I'
            sock.write(msgCommandComplete(currentSql))
          } else if (msg.tag === 'S') {
            sock.write(msgReadyForQuery(txStatus))
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    })

    try {
      const leakedSpHolder: { sp: PgTransaction | undefined } = { sp: undefined }

      await runTransaction(client, async (tx) => {
        const sp1Val = await tx.savepoint(async (sp1) => {
          leakedSpHolder.sp = sp1
          await sp1.query('INSERT INTO a VALUES (1)')

          // Inner savepoint throws -> rolls back to _hpg_sp_2 + releases _hpg_sp_2
          await assert.rejects(
            () =>
              sp1.savepoint(async (sp2) => {
                await sp2.query('INSERT INTO b VALUES (2)')
                throw new Error('inner sp fail')
              }),
            /inner sp fail/,
          )

          return 'outer-ok'
        })
        assert.equal(sp1Val, 'outer-ok')

        // Leaked sp1 handle must throw 1005 even while parent tx is still active
        await assert.rejects(
          () => {
            if (leakedSpHolder.sp === undefined) {
              throw new Error('Expected sp1')
            }
            return leakedSpHolder.sp.query('SELECT 1')
          },
          (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_CLOSED,
        )
      })

      assert.deepEqual(executedSql, [
        'BEGIN',
        'SAVEPOINT _hpg_sp_1',
        'INSERT INTO a VALUES (1)',
        'SAVEPOINT _hpg_sp_2',
        'INSERT INTO b VALUES (2)',
        'ROLLBACK TO SAVEPOINT _hpg_sp_2',
        'RELEASE SAVEPOINT _hpg_sp_2',
        'RELEASE SAVEPOINT _hpg_sp_1',
        'COMMIT',
      ])
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('retries 40001 and 40P01 up to maxAttempts and does NOT retry 23505', async () => {
    let attemptMode: 'retry-succeed' | 'integrity-fail' | 'exhaust' = 'retry-succeed'
    let workCallCount = 0

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      let currentSql = ''
      let txStatus: PgTxStatus = 'I'
      let inError = false

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'S') {
            inError = false
            sock.write(msgReadyForQuery(txStatus))
          } else if (inError) {
            continue
          } else if (msg.tag === 'P') {
            currentSql = parseParseSql(msg.payload)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            sock.write(concatChunks([msgParameterDescription([]), msgNoData()]))
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            if (currentSql.startsWith('BEGIN')) {
              txStatus = 'T'
              sock.write(msgCommandComplete('BEGIN'))
            } else if (currentSql === 'COMMIT') {
              txStatus = 'I'
              sock.write(msgCommandComplete('COMMIT'))
            } else if (currentSql === 'ROLLBACK') {
              txStatus = 'I'
              sock.write(msgCommandComplete('ROLLBACK'))
            } else if (currentSql === 'DO WORK') {
              workCallCount += 1
              if (attemptMode === 'retry-succeed') {
                if (workCallCount === 1) {
                  inError = true
                  txStatus = 'E'
                  sock.write(msgError('40001', 'could not serialize access'))
                } else if (workCallCount === 2) {
                  inError = true
                  txStatus = 'E'
                  sock.write(msgError('40P01', 'deadlock detected'))
                } else {
                  sock.write(msgCommandComplete('UPDATE 1'))
                }
              } else if (attemptMode === 'integrity-fail') {
                inError = true
                txStatus = 'E'
                sock.write(msgError('23505', 'duplicate key value violates unique constraint'))
              } else {
                inError = true
                txStatus = 'E'
                sock.write(msgError('40001', 'persistent serialization failure'))
              }
            }
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    })

    const acquire = async (): Promise<{
      readonly client: PgClient
      readonly release: () => void
    }> => ({
      client,
      release: () => {
        // Single test client reused across attempts
      },
    })

    try {
      // 1. Retries 40001 -> 40P01 -> succeeds on attempt 3
      attemptMode = 'retry-succeed'
      workCallCount = 0
      const res = await runTransactionWithRetry(
        acquire,
        async (tx) => {
          await tx.query('DO WORK')
          return 'ok-on-3'
        },
        { maxAttempts: 3, baseDelayMs: 1, maxDelayMs: 5 },
      )
      assert.equal(res, 'ok-on-3')
      assert.equal(workCallCount, 3)

      // 2. Does NOT retry 23505
      attemptMode = 'integrity-fail'
      workCallCount = 0
      await assert.rejects(
        () =>
          runTransactionWithRetry(
            acquire,
            async (tx) => {
              await tx.query('DO WORK')
            },
            { maxAttempts: 4, baseDelayMs: 1, maxDelayMs: 5 },
          ),
        (err: unknown) =>
          err instanceof PgDatabaseError &&
          err.sqlState === '23505' &&
          !isRetryableTxError(err),
      )
      assert.equal(workCallCount, 1)

      // 3. Respects maxAttempts when 40001 persists
      attemptMode = 'exhaust'
      workCallCount = 0
      await assert.rejects(
        () =>
          runTransactionWithRetry(
            acquire,
            async (tx) => {
              await tx.query('DO WORK')
            },
            { maxAttempts: 2, baseDelayMs: 1, maxDelayMs: 5 },
          ),
        (err: unknown) =>
          err instanceof PgDatabaseError &&
          err.sqlState === '40001' &&
          isRetryableTxError(err),
      )
      assert.equal(workCallCount, 2)
    } finally {
      await client.close()
      await server.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 2. PgCursor
// ---------------------------------------------------------------------------

describe('PgCursor named portal streaming & error recovery', () => {
  it('rejects batchSize <= 0 (1006), streams batches via Execute+Flush, closes on early break, and uses Sync-only on Execute error', async () => {
    const closeCalls: { readonly target: string; readonly name: string }[] = []
    const executeCounts: number[] = []
    let mode: 'normal' | 'error-on-second-exec' = 'normal'

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      let txStatus: PgTxStatus = 'I'
      let currentSql = ''
      let cursorRowIndex = 0
      let inError = false
      const totalRows = 5

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'S') {
            inError = false
            sock.write(msgReadyForQuery(txStatus))
          } else if (msg.tag === 'H') {
            // Flush: responses already written eagerly
          } else if (inError) {
            continue
          } else if (msg.tag === 'P') {
            currentSql = parseParseSql(msg.payload)
            cursorRowIndex = 0
            sock.write(msgParseComplete())
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'D') {
            const target = String.fromCharCode(msg.payload[0] ?? 0)
            if (target === 'P') {
              sock.write(
                msgRowDescription([{ name: 'id', typeOid: OID_INT4, format: 0 }]),
              )
            } else {
              sock.write(concatChunks([msgParameterDescription([]), msgNoData()]))
            }
          } else if (msg.tag === 'E') {
            const exec = parseExecutePayload(msg.payload)
            if (exec.portal === '') {
              if (currentSql.startsWith('BEGIN')) txStatus = 'T'
              if (currentSql === 'COMMIT' || currentSql === 'ROLLBACK') txStatus = 'I'
              sock.write(msgCommandComplete(currentSql))
            } else {
              executeCounts.push(exec.maxRows)
              if (mode === 'error-on-second-exec' && cursorRowIndex > 0) {
                inError = true
                txStatus = 'E'
                sock.write(msgError('22012', 'division by zero in cursor'))
                continue
              }
              const batchParts: Uint8Array[] = []
              let emitted = 0
              while (emitted < exec.maxRows && cursorRowIndex < totalRows) {
                cursorRowIndex += 1
                emitted += 1
                batchParts.push(msgDataRow([utf8(String(cursorRowIndex))]))
              }
              if (cursorRowIndex < totalRows) {
                batchParts.push(msgPortalSuspended())
              } else {
                batchParts.push(msgCommandComplete(`SELECT ${emitted}`))
              }
              sock.write(concatChunks(batchParts))
            }
          } else if (msg.tag === 'C') {
            const closed = parseClosePayload(msg.payload)
            closeCalls.push(closed)
            sock.write(msgCloseComplete())
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    })

    try {
      await runTransaction(client, async (tx) => {
        // 1. batchSize <= 0 rejected with 1006
        await assert.rejects(
          () => tx.cursor('SELECT id FROM items', [], { batchSize: 0 }),
          (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
        )
        await assert.rejects(
          () => tx.cursor('SELECT id FROM items', [], { batchSize: -5 }),
          (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
        )

        // 2. Stream all 5 rows in batches of 2 (2, 2, 1)
        const cur1 = await tx.cursor('SELECT id FROM items', [], { batchSize: 2 })
        const seenIds: number[] = []
        for await (const batch of cur1) {
          for (let i = 0; i < batch.length; i++) {
            const val = batch[i]?.get('id')
            if (typeof val === 'number') seenIds.push(val)
          }
        }
        assert.deepEqual(seenIds, [1, 2, 3, 4, 5])
        assert.deepEqual(executeCounts, [2, 2, 2])
        assert.equal(closeCalls.length, 1)
        assert.equal(closeCalls[0]?.target, 'P')

        // 3. Early break sends Close('P') + Sync
        closeCalls.length = 0
        const cur2 = await tx.cursor('SELECT id FROM items', [], { batchSize: 2 })
        for await (const batch of cur2) {
          assert.equal(batch.length, 2)
          break
        }
        assert.equal(closeCalls.length, 1)
        assert.equal(closeCalls[0]?.target, 'P')
      })

      // 4. Execute ErrorResponse sends Sync-only (NO Close!) and does not hang
      mode = 'error-on-second-exec'
      closeCalls.length = 0
      await assert.rejects(
        () =>
          runTransaction(client, async (tx) => {
            const cur = await tx.cursor('SELECT id FROM items', [], { batchSize: 2 })
            const first = await cur.read()
            assert.equal(first.length, 2)
            await cur.read()
          }),
        (err: unknown) => err instanceof PgDatabaseError && err.sqlState === '22012',
      )
      assert.equal(closeCalls.length, 0)
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('readBatch drains batch, closes/syncs portal on int8AsNumber overflow (2004), and leaves connection healthy', async () => {
    const closeCalls: { readonly target: string; readonly name: string }[] = []

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      let txStatus: PgTxStatus = 'I'
      let currentSql = ''

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'S') {
            sock.write(msgReadyForQuery(txStatus))
          } else if (msg.tag === 'H') {
            // Flush
          } else if (msg.tag === 'P') {
            currentSql = parseParseSql(msg.payload)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'D') {
            const target = String.fromCharCode(msg.payload[0] ?? 0)
            if (target === 'P') {
              sock.write(msgRowDescription([{ name: 'big', typeOid: OID_INT8, format: 0 }]))
            } else if (currentSql === 'SELECT 1') {
              sock.write(
                concatChunks([
                  msgParameterDescription([]),
                  msgRowDescription([{ name: 'ok', typeOid: OID_INT4, format: 0 }]),
                ]),
              )
            } else {
              sock.write(concatChunks([msgParameterDescription([]), msgNoData()]))
            }
          } else if (msg.tag === 'E') {
            const exec = parseExecutePayload(msg.payload)
            if (exec.portal === '') {
              if (currentSql.startsWith('BEGIN')) txStatus = 'T'
              if (currentSql === 'COMMIT' || currentSql === 'ROLLBACK') txStatus = 'I'
              if (currentSql === 'SELECT 1') {
                sock.write(
                  concatChunks([msgDataRow([utf8('1')]), msgCommandComplete('SELECT 1')]),
                )
              } else {
                sock.write(msgCommandComplete(currentSql))
              }
            } else {
              sock.write(
                concatChunks([
                  msgDataRow([utf8('9007199254740993')]),
                  msgDataRow([utf8('42')]),
                  msgPortalSuspended(),
                ]),
              )
            }
          } else if (msg.tag === 'C') {
            closeCalls.push(parseClosePayload(msg.payload))
            sock.write(msgCloseComplete())
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
      int8AsNumber: true,
    })

    try {
      await runTransaction(client, async (tx) => {
        const cur = await tx.cursor('SELECT big FROM items', [], { batchSize: 2 })
        await assert.rejects(
          () => cur.readBatch(),
          (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_INT8_OVERFLOW,
        )
        assert.equal(cur.isClosed, true)
        assert.equal(closeCalls.length, 1)
        assert.equal(closeCalls[0]?.target, 'P')

        const ok = await tx.query('SELECT 1')
        assert.equal(ok.rows[0]?.get('ok'), 1)
      })

      const afterTx = await client.query('SELECT 1')
      assert.equal(afterTx.rows[0]?.get('ok'), 1)
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('updates tx.txStatus and client.txStatus to E immediately after tx.cursor() or tx.copyIn() receives ErrorResponse + ReadyForQuery(E)', async () => {
    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      let txStatus: PgTxStatus = 'I'
      let currentSql = ''
      let inError = false

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'S') {
            inError = false
            sock.write(msgReadyForQuery(txStatus))
          } else if (msg.tag === 'H') {
            // Flush
          } else if (inError) {
            continue
          } else if (msg.tag === 'P') {
            currentSql = parseParseSql(msg.payload)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'D') {
            const target = String.fromCharCode(msg.payload[0] ?? 0)
            if (target === 'P') {
              sock.write(msgRowDescription([{ name: 'id', typeOid: OID_INT4, format: 0 }]))
            } else {
              sock.write(concatChunks([msgParameterDescription([]), msgNoData()]))
            }
          } else if (msg.tag === 'E') {
            const exec = parseExecutePayload(msg.payload)
            if (exec.portal !== '') {
              inError = true
              txStatus = 'E'
              sock.write(msgError('22012', 'cursor boom'))
            } else if (currentSql.startsWith('COPY')) {
              sock.write(msgCopyInResponse(0))
            } else if (currentSql.startsWith('BEGIN')) {
              txStatus = 'T'
              sock.write(msgCommandComplete('BEGIN'))
            } else if (currentSql === 'ROLLBACK') {
              txStatus = 'I'
              sock.write(msgCommandComplete('ROLLBACK'))
            } else {
              sock.write(msgCommandComplete(currentSql))
            }
          } else if (msg.tag === 'd') {
            inError = true
            txStatus = 'E'
            sock.write(msgError('22P02', 'copy boom'))
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    })

    try {
      // 1. tx.cursor() error updates tx.txStatus and client.txStatus immediately to 'E'
      await assert.rejects(
        () =>
          runTransaction(client, async (tx) => {
            const cur = await tx.cursor('SELECT id FROM items', [], { batchSize: 2 })
            try {
              await cur.read()
            } catch (err) {
              assert.equal(tx.txStatus, 'E')
              assert.equal(client.txStatus, 'E')
              throw err
            }
          }),
        (err: unknown) => err instanceof PgDatabaseError && err.sqlState === '22012',
      )
      assert.equal(client.txStatus, 'I')

      // 2. tx.copyIn() error updates tx.txStatus and client.txStatus immediately to 'E'
      await assert.rejects(
        () =>
          runTransaction(client, async (tx) => {
            try {
              await tx.copyIn('COPY items FROM STDIN', [utf8('bad\n')])
            } catch (err) {
              assert.equal(tx.txStatus, 'E')
              assert.equal(client.txStatus, 'E')
              throw err
            }
          }),
        (err: unknown) => err instanceof PgDatabaseError && err.sqlState === '22P02',
      )
      assert.equal(client.txStatus, 'I')
    } finally {
      await client.close()
      await server.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 3. PgCopy (COPY IN & COPY OUT)
// ---------------------------------------------------------------------------

describe('PgCopy COPY IN and COPY OUT streaming', () => {
  it('copyIn uses Flush (no premature Sync), sends CopyData+CopyDone+Sync, handles mid-COPY error concurrently, and sends CopyFail on throw', async () => {
    let mode: 'ok' | 'mid-error' | 'producer-throw' = 'ok'
    let sawPrematureSync = false
    const receivedData: string[] = []
    let sawCopyDone = false
    let sawCopyFailReason: string | undefined = undefined

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      let inCopy = false
      let inError = false
      let chunkCount = 0

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'S') {
            if (inCopy) {
              sawPrematureSync = true
            }
            inCopy = false
            inError = false
            sock.write(msgReadyForQuery('I'))
          } else if (msg.tag === 'H') {
            // Flush
          } else if (inError) {
            continue
          } else if (msg.tag === 'P') {
            sock.write(msgParseComplete())
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            inCopy = true
            chunkCount = 0
            sock.write(msgCopyInResponse(0))
          } else if (msg.tag === 'd') {
            chunkCount += 1
            receivedData.push(decodeUtf8(msg.payload))
            if (mode === 'mid-error' && chunkCount === 1) {
              inCopy = false
              inError = true
              sock.write(msgError('22P02', 'invalid input syntax for type integer'))
            }
          } else if (msg.tag === 'c') {
            inCopy = false
            sawCopyDone = true
            sock.write(msgCommandComplete(`COPY ${chunkCount}`))
          } else if (msg.tag === 'f') {
            inCopy = false
            sawCopyFailReason = readCStringAt(msg.payload, 0).value
            sock.write(msgError('57014', `COPY failed: ${sawCopyFailReason}`))
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
    })

    try {
      // 1. Normal COPY IN
      mode = 'ok'
      const res = await copyIn(client, 'COPY items FROM STDIN', [
        utf8('1\talpha\n'),
        utf8('2\tbeta\n'),
      ])
      assert.equal(sawPrematureSync, false)
      assert.equal(sawCopyDone, true)
      assert.deepEqual(receivedData, ['1\talpha\n', '2\tbeta\n'])
      assert.equal(res.command, 'COPY')
      assert.equal(res.rowCount, 2)

      // 2. Mid-COPY backend ErrorResponse caught concurrently without hanging
      mode = 'mid-error'
      async function* slowProducer(): AsyncGenerator<Uint8Array> {
        yield utf8('bad_int\tgamma\n')
        await new Promise<void>((resolve) => setTimeout(resolve, 200))
        yield utf8('3\tdelta\n')
      }
      await assert.rejects(
        () => copyIn(client, 'COPY items FROM STDIN', slowProducer()),
        (err: unknown) => err instanceof PgDatabaseError && err.sqlState === '22P02',
      )

      // 3. Producer throw sends CopyFail + Sync and rethrows producer error
      mode = 'producer-throw'
      sawCopyFailReason = undefined
      async function* failingProducer(): AsyncGenerator<Uint8Array> {
        yield utf8('1\tok\n')
        throw new Error('disk read failed')
      }
      await assert.rejects(
        () => copyIn(client, 'COPY items FROM STDIN', failingProducer()),
        /disk read failed/,
      )
      assert.equal(sawCopyFailReason, 'disk read failed')
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('copyOut streams chunks and on early break sends CancelRequest and drains cleanly so next query succeeds', async () => {
    const EXPECTED_PID = 7777
    const EXPECTED_SECRET = 8888
    let cancelReceived: { readonly pid: number; readonly secret: number } | undefined = undefined
    let activeCopySocket: Socket | undefined = undefined
    let copyTimer: ReturnType<typeof setInterval> | undefined = undefined
    let copyMode: 'finite' | 'streaming' = 'finite'

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      let currentSql = ''

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const first = reader.readStartupOrCancel()
        if (first !== null) {
          if (first.kind === 'cancel') {
            cancelReceived = { pid: first.pid, secret: first.secret }
            sock.end()
            if (copyTimer !== undefined) {
              clearInterval(copyTimer)
              copyTimer = undefined
            }
            if (activeCopySocket !== undefined) {
              const target = activeCopySocket
              activeCopySocket = undefined
              target.write(
                concatChunks([
                  msgError('57014', 'canceling COPY TO STDOUT'),
                  msgReadyForQuery('I'),
                ]),
              )
            }
            return
          }
          sock.write(
            concatChunks([
              msgAuthOk(),
              msgBackendKeyData(EXPECTED_PID, EXPECTED_SECRET),
              msgReadyForQuery('I'),
            ]),
          )
        }

        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'P') {
            currentSql = parseParseSql(msg.payload)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([{ name: 'ok', typeOid: OID_TEXT, format: 0 }]),
              ]),
            )
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            if (currentSql.startsWith('COPY')) {
              if (copyMode === 'finite') {
                sock.write(
                  concatChunks([
                    msgCopyOutResponse(0),
                    msgCopyData(utf8('row1\n')),
                    msgCopyData(utf8('row2\n')),
                    msgCopyDone(),
                    msgCommandComplete('COPY 2'),
                    msgReadyForQuery('I'),
                  ]),
                )
              } else {
                activeCopySocket = sock
                sock.write(
                  concatChunks([
                    msgCopyOutResponse(0),
                    msgCopyData(utf8('stream-0\n')),
                  ]),
                )
                let seq = 1
                copyTimer = setInterval(() => {
                  if (sock.destroyed) {
                    if (copyTimer !== undefined) clearInterval(copyTimer)
                    return
                  }
                  sock.write(msgCopyData(utf8(`stream-${seq}\n`)))
                  seq += 1
                }, 10)
              }
            } else {
              sock.write(
                concatChunks([
                  msgDataRow([utf8('alive')]),
                  msgCommandComplete('SELECT 1'),
                  msgReadyForQuery('I'),
                ]),
              )
            }
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
      preparedStatements: { kind: 'unnamed' },
    })

    try {
      // 1. Complete COPY OUT
      copyMode = 'finite'
      const chunks: string[] = []
      for await (const chunk of copyOut(client, 'COPY items TO STDOUT')) {
        chunks.push(decodeUtf8(chunk))
      }
      assert.deepEqual(chunks, ['row1\n', 'row2\n'])

      // 2. Early break issues CancelRequest and drains cleanly
      copyMode = 'streaming'
      const seenStreaming: string[] = []
      for await (const chunk of copyOut(client, 'COPY big_table TO STDOUT', {
        maxBufferChunks: 2,
      })) {
        seenStreaming.push(decodeUtf8(chunk))
        break
      }
      assert.deepEqual(seenStreaming, ['stream-0\n'])
      assert.deepEqual(cancelReceived, { pid: EXPECTED_PID, secret: EXPECTED_SECRET })

      // 3. Subsequent query on same client works with zero framing corruption
      const followUp = await client.query("SELECT 'alive' AS ok")
      assert.equal(followUp.rows[0]?.get('ok'), 'alive')
    } finally {
      if (copyTimer !== undefined) clearInterval(copyTimer)
      await client.close()
      await server.close()
    }
  })

  it('copyIn aborts immediately with PG_ERR_QUERY_CANCELED (3004) and sends CopyFail+Sync while iter.next() is pending', async () => {
    let sawCopyFail = false
    let sawSyncAfterFail = false

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'P') {
            sock.write(msgParseComplete())
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            sock.write(msgCopyInResponse(0))
          } else if (msg.tag === 'f') {
            sawCopyFail = true
            sock.write(msgError('57014', 'COPY failed by client abort'))
          } else if (msg.tag === 'S') {
            if (sawCopyFail) {
              sawSyncAfterFail = true
            }
            sock.write(msgReadyForQuery('I'))
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
    })

    const ac = new AbortController()
    const stalledAsyncIterable: AsyncIterable<Uint8Array> = {
      [Symbol.asyncIterator](): AsyncIterator<Uint8Array> {
        return {
          next(): Promise<IteratorResult<Uint8Array>> {
            return new Promise<IteratorResult<Uint8Array>>(() => {
              // Intentionally never resolves
            })
          },
        }
      },
    }

    try {
      setTimeout(() => ac.abort(), 20)
      await assert.rejects(
        () => copyIn(client, 'COPY items FROM STDIN', stalledAsyncIterable, { signal: ac.signal }),
        (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_CANCELED,
      )
      assert.equal(sawCopyFail, true)
      assert.equal(sawSyncAfterFail, true)
    } finally {
      await client.close()
      await server.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 4. Dedicated PgListener (LISTEN / NOTIFY)
// ---------------------------------------------------------------------------

describe('PgListener dedicated LISTEN/NOTIFY, quoting, overflow policies & reconnect', () => {
  it('rejects pgbouncerMode: true with 1006', () => {
    assert.throws(
      () =>
        new PgListener({
          host: '127.0.0.1',
          port: 5432,
          pgbouncerMode: true,
        }),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
  })

  it('quotes channels safely, enforces 63-byte UTF-8 limit, uses zero buffer in callback-only mode, and reconnects re-issuing LISTEN', async () => {
    const simpleSqls: string[] = []
    let connectionCount = 0
    const activeSockets: Socket[] = []

    const server = await startMockPgServer((sock) => {
      connectionCount += 1
      activeSockets.push(sock)
      const reader = new FrontendFrameReader()

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'Q') {
            const sql = readCStringAt(msg.payload, 0).value
            simpleSqls.push(sql)
            sock.write(concatChunks([msgCommandComplete('LISTEN'), msgReadyForQuery('I')]))
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const listener = new PgListener({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
      reconnect: true,
      reconnectBaseDelayMs: 15,
      reconnectMaxDelayMs: 50,
    })

    try {
      await listener.connect()

      // Reject > 63 UTF-8 bytes (e.g. 64 ASCII bytes or 22 3-byte UTF-8 chars = 66 bytes)
      await assert.rejects(
        () => listener.listen('a'.repeat(64)),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
      )
      await assert.rejects(
        () => listener.listen('€'.repeat(22)),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
      )

      // Safely quotes channel with internal double quote
      await listener.listen('orders"v1')
      assert.equal(simpleSqls[0], 'LISTEN "orders""v1"')

      // Callback-only delivery -> ZERO internal buffer allocation!
      const cbEvents: NotificationEvent[] = []
      listener.onNotification((n) => cbEvents.push(n))

      const firstSock = activeSockets[0]
      assert.ok(firstSock !== undefined)
      firstSock.write(msgNotification(101, 'orders"v1', 'payload-1'))

      await new Promise<void>((resolve) => setTimeout(resolve, 25))
      assert.equal(cbEvents.length, 1)
      assert.equal(cbEvents[0]?.payload, 'payload-1')
      assert.equal(listener.hasAllocatedBuffer, false)
      assert.equal(listener.bufferedEventCount, 0)

      // Open async iterator and drop first socket to trigger reconnect
      const reconnectedPromise = new Promise<readonly string[]>((resolve) => {
        listener.onReconnected((chs) => resolve(chs))
      })
      const iter = listener.events()[Symbol.asyncIterator]()
      firstSock.destroy()

      const restoredChannels = await reconnectedPromise
      assert.deepEqual(restoredChannels, ['orders"v1'])
      assert.equal(connectionCount, 2)
      assert.equal(simpleSqls[1], 'LISTEN "orders""v1"')

      const iterEvent = await iter.next()
      assert.equal(iterEvent.done, false)
      assert.deepEqual(iterEvent.value, {
        kind: 'reconnected',
        channels: ['orders"v1'],
      })

      await iter.return?.()
      assert.equal(listener.hasAllocatedBuffer, false)
    } finally {
      await listener.close()
      await server.close()
    }
  })

  it('enforces bounded iterator drop-oldest and error overflow policies', async () => {
    const sockets: Socket[] = []

    const server = await startMockPgServer((sock) => {
      sockets.push(sock)
      const reader = new FrontendFrameReader()
      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'Q') {
            sock.write(concatChunks([msgCommandComplete('LISTEN'), msgReadyForQuery('I')]))
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    // 1. drop-oldest policy (maxBuffer = 2)
    const dropListener = new PgListener({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
      maxBuffer: 2,
      onOverflow: 'drop-oldest',
      reconnect: false,
    })

    // 2. error policy (maxBuffer = 2)
    const errListener = new PgListener({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
      maxBuffer: 2,
      onOverflow: 'error',
      reconnect: false,
    })

    try {
      await dropListener.connect()
      await dropListener.listen('ch')
      const dropIter = dropListener.events()[Symbol.asyncIterator]()
      const dropSock = sockets[0]
      assert.ok(dropSock !== undefined)
      dropSock.write(
        concatChunks([
          msgNotification(1, 'ch', 'm1'),
          msgNotification(1, 'ch', 'm2'),
          msgNotification(1, 'ch', 'm3'),
        ]),
      )
      await new Promise<void>((resolve) => setTimeout(resolve, 25))
      assert.equal(dropListener.hasAllocatedBuffer, true)
      assert.equal(dropListener.bufferedEventCount, 2)

      const d1 = await dropIter.next()
      const d2 = await dropIter.next()
      const e1: ListenerEvent | undefined = d1.done ? undefined : d1.value
      const e2: ListenerEvent | undefined = d2.done ? undefined : d2.value
      assert.equal(e1?.kind, 'notification')
      assert.equal(e2?.kind, 'notification')
      if (e1?.kind === 'notification') assert.equal(e1.payload, 'm2')
      if (e2?.kind === 'notification') assert.equal(e2.payload, 'm3')
      await dropIter.return?.()

      await errListener.connect()
      await errListener.listen('ch')
      const errIter = errListener.events()[Symbol.asyncIterator]()
      const errSock = sockets[1]
      assert.ok(errSock !== undefined)
      errSock.write(
        concatChunks([
          msgNotification(1, 'ch', 'e1'),
          msgNotification(1, 'ch', 'e2'),
          msgNotification(1, 'ch', 'e3'),
        ]),
      )
      await new Promise<void>((resolve) => setTimeout(resolve, 25))
      await assert.rejects(
        () => errIter.next(),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_UNEXPECTED_STATE,
      )
      await errIter.return?.()
    } finally {
      await dropListener.close()
      await errListener.close()
      await server.close()
    }
  })

  it('connects to live host via connectWithHa when first host in multi-host config is unreachable', async () => {
    const deadServer = createServer()
    await new Promise<void>((resolve, reject) => {
      deadServer.once('error', reject)
      deadServer.listen(0, '127.0.0.1', () => {
        deadServer.off('error', reject)
        resolve()
      })
    })
    const deadAddr = deadServer.address()
    if (typeof deadAddr !== 'object' || deadAddr === null) {
      deadServer.close()
      throw new Error('Expected AddressInfo for dead port allocation')
    }
    const deadPort = deadAddr.port
    await new Promise<void>((resolve) => deadServer.close(() => resolve()))

    const simpleSqls: string[] = []
    const liveServer = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'Q') {
            simpleSqls.push(readCStringAt(msg.payload, 0).value)
            sock.write(concatChunks([msgCommandComplete('LISTEN'), msgReadyForQuery('I')]))
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const listener = new PgListener({
      hosts: [
        { kind: 'tcp', host: '127.0.0.1', port: deadPort },
        { kind: 'tcp', host: '127.0.0.1', port: liveServer.port },
      ],
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
      reconnect: false,
    })

    try {
      await listener.connect()
      assert.equal(listener.isConnected, true)
      await listener.listen('ha_events')
      assert.deepEqual(simpleSqls, ['LISTEN "ha_events"'])
    } finally {
      await listener.close()
      await liveServer.close()
    }
  })
})
