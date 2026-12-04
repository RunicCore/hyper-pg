import assert from 'node:assert/strict'
import { createServer, type Server, type Socket } from 'node:net'
import { describe, it } from 'node:test'
import { PgClient } from '../../src/client/client.ts'
import { resolveClientConfig, type ResolvedClientConfig } from '../../src/config.ts'
import {
  PG_ERR_ACQUIRE_TIMEOUT,
  PG_ERR_CLOSED,
  PG_ERR_CONNECT_FAILED,
  PG_ERR_INVALID_CONFIG,
  PG_ERR_NO_MATCHING_HOST,
  PG_ERR_QUERY_CANCELED,
  PgConnectionError,
  PgTimeoutError,
  pgConnectionError,
} from '../../src/errors.ts'
import { connectWithHa, verifySessionAttrs } from '../../src/pool/ha.ts'
import { PgPool } from '../../src/pool/pool.ts'
import { OID_BOOL, OID_INT4, OID_OID, OID_TEXT } from '../../src/types/oids.ts'
import { concatChunks } from '../../src/wire/encoder.ts'
import type { PgFormatCode, PgTxStatus } from '../../src/wire/messages.ts'

// ---------------------------------------------------------------------------
// Wire frame helpers for mock PostgreSQL v3.0 TCP servers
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

function msgParameterStatus(name: string, value: string): Uint8Array {
  return frame('S', concatChunks([cstr(name), cstr(value)]))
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

interface MockPgNodeOptions {
  readonly label?: string | undefined
  readonly paramStatuses?: readonly (readonly [string, string])[] | undefined
  readonly readOnlyQueryValue?: 'on' | 'off' | undefined
  readonly inRecoveryQueryValue?: boolean | undefined
  readonly queryDelayMs?: number | undefined
  readonly customTypes?: readonly (readonly [string, number])[] | undefined
}

interface MockPgNode {
  readonly port: number
  readonly simpleQueries: string[]
  readonly parsedStatements: { readonly name: string; readonly sql: string }[]
  readonly stats: { connections: number; closedConnections: number }
  close(): Promise<void>
}

async function startMockPgNode(opts: MockPgNodeOptions = {}): Promise<MockPgNode> {
  const sockets = new Set<Socket>()
  const simpleQueries: string[] = []
  const parsedStatements: { readonly name: string; readonly sql: string }[] = []
  const stats = { connections: 0, closedConnections: 0 }
  const label = opts.label ?? 'node'

  const server: Server = createServer((sock) => {
    stats.connections += 1
    sockets.add(sock)
    sock.once('close', () => {
      sockets.delete(sock)
      stats.closedConnections += 1
    })

    const reader = new FrontendFrameReader()
    let txStatus: PgTxStatus = 'I'
    let currentSql = ''

    sock.on('data', (chunk) => {
      reader.push(chunk)
      if (reader.readStartup()) {
        const startupFrames: Uint8Array[] = [msgAuthOk()]
        if (opts.paramStatuses !== undefined) {
          for (let i = 0; i < opts.paramStatuses.length; i++) {
            const pair = opts.paramStatuses[i]
            if (pair !== undefined) {
              startupFrames.push(msgParameterStatus(pair[0], pair[1]))
            }
          }
        }
        startupFrames.push(msgReadyForQuery('I'))
        sock.write(concatChunks(startupFrames))
      }

      while (true) {
        const msg = reader.nextMessage()
        if (msg === null) break

        if (msg.tag === 'Q') {
          const sql = readCStringAt(msg.payload, 0).value
          simpleQueries.push(sql)
          if (sql === 'BEGIN') {
            txStatus = 'T'
          } else if (sql === 'FORCE_ERROR_TX') {
            txStatus = 'E'
          } else if (sql === 'COMMIT' || sql === 'ROLLBACK') {
            txStatus = 'I'
          }
          sock.write(concatChunks([msgCommandComplete(sql), msgReadyForQuery(txStatus)]))
        } else if (msg.tag === 'P') {
          const stmt = readCStringAt(msg.payload, 0)
          const sql = readCStringAt(msg.payload, stmt.next).value
          currentSql = sql
          parsedStatements.push({ name: stmt.value, sql })
          sock.write(msgParseComplete())
        } else if (msg.tag === 'D') {
          if (currentSql === 'SHOW transaction_read_only') {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([{ name: 'transaction_read_only', typeOid: OID_TEXT, format: 0 }]),
              ]),
            )
          } else if (currentSql === 'SELECT pg_is_in_recovery()') {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([{ name: 'pg_is_in_recovery', typeOid: OID_BOOL, format: 0 }]),
              ]),
            )
          } else if (currentSql.startsWith('SELECT typname, oid FROM pg_type')) {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([
                  { name: 'typname', typeOid: OID_TEXT, format: 0 },
                  { name: 'oid', typeOid: OID_OID, format: 0 },
                ]),
              ]),
            )
          } else {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([
                  { name: 'node', typeOid: OID_TEXT, format: 0 },
                  { name: 'n', typeOid: OID_INT4, format: 0 },
                ]),
              ]),
            )
          }
        } else if (msg.tag === 'B') {
          sock.write(msgBindComplete())
        } else if (msg.tag === 'E') {
          const sqlSnap = currentSql
          const reply = (): void => {
            if (sock.destroyed) return
            if (sqlSnap === 'SHOW transaction_read_only') {
              const val = opts.readOnlyQueryValue ?? 'off'
              sock.write(
                concatChunks([msgDataRow([utf8(val)]), msgCommandComplete('SHOW')]),
              )
            } else if (sqlSnap === 'SELECT pg_is_in_recovery()') {
              const val = opts.inRecoveryQueryValue === true ? 't' : 'f'
              sock.write(
                concatChunks([msgDataRow([utf8(val)]), msgCommandComplete('SELECT 1')]),
              )
            } else if (sqlSnap.startsWith('SELECT typname, oid FROM pg_type')) {
              const rows: Uint8Array[] = []
              const customs = opts.customTypes ?? []
              for (let i = 0; i < customs.length; i++) {
                const pair = customs[i]
                if (pair !== undefined) {
                  rows.push(msgDataRow([utf8(pair[0]), utf8(String(pair[1]))]))
                }
              }
              rows.push(msgCommandComplete(`SELECT ${customs.length}`))
              sock.write(concatChunks(rows))
            } else {
              sock.write(
                concatChunks([
                  msgDataRow([utf8(label), utf8('1')]),
                  msgCommandComplete('SELECT 1'),
                ]),
              )
            }
          }
          if (opts.queryDelayMs !== undefined && opts.queryDelayMs > 0) {
            setTimeout(reply, opts.queryDelayMs)
          } else {
            reply()
          }
        } else if (msg.tag === 'C') {
          sock.write(msgCloseComplete())
        } else if (msg.tag === 'S') {
          const delay = opts.queryDelayMs ?? 0
          if (delay > 0) {
            setTimeout(() => {
              if (!sock.destroyed) {
                sock.write(msgReadyForQuery(txStatus))
              }
            }, delay)
          } else {
            sock.write(msgReadyForQuery(txStatus))
          }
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
    throw new Error('Expected TCP AddressInfo from mock server')
  }

  return {
    port: addr.port,
    simpleQueries,
    parsedStatements,
    stats,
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

async function allocateDeadPort(): Promise<number> {
  const srv = createServer()
  await new Promise<void>((resolve, reject) => {
    srv.once('error', reject)
    srv.listen(0, '127.0.0.1', () => {
      srv.off('error', reject)
      resolve()
    })
  })
  const addr = srv.address()
  if (typeof addr !== 'object' || addr === null) {
    srv.close()
    throw new Error('Expected AddressInfo')
  }
  const port = addr.port
  await new Promise<void>((resolve) => srv.close(() => resolve()))
  return port
}

async function waitUntil(predicate: () => boolean, timeoutMs = 1500): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (!predicate()) {
    if (Date.now() >= deadline) {
      throw new Error(`waitUntil timed out after ${timeoutMs}ms`)
    }
    await new Promise<void>((resolve) => setTimeout(resolve, 10))
  }
}

// ---------------------------------------------------------------------------
// 1. 6-Mode Libpq Multi-Host HA tests
// ---------------------------------------------------------------------------

describe('Multi-Host HA (connectWithHa & verifySessionAttrs)', () => {
  it('mode "any" skips dead hosts and connects to the first reachable host', async () => {
    const deadPort = await allocateDeadPort()
    const live = await startMockPgNode({ label: 'live-host' })
    const config = resolveClientConfig({
      hosts: [
        { kind: 'tcp', host: '127.0.0.1', port: deadPort },
        { kind: 'tcp', host: '127.0.0.1', port: live.port },
      ],
      targetSessionAttrs: 'any',
      ssl: { mode: 'disable' },
    })

    const client = await connectWithHa(config)
    try {
      const res = await client.query('SELECT 1')
      assert.equal(res.rows[0]?.get('node'), 'live-host')
    } finally {
      await client.close()
      await live.close()
    }
  })

  it('distinguishes "read-write" vs "primary" on PG 14+ ParameterStatus (primary with default_transaction_read_only=on)', async () => {
    // Host 1: primary, but default_transaction_read_only=on -> matches 'primary' and 'read-only', NOT 'read-write'
    const roPrimary = await startMockPgNode({
      label: 'ro-primary',
      paramStatuses: [
        ['in_hot_standby', 'off'],
        ['default_transaction_read_only', 'on'],
      ],
    })
    // Host 2: writable primary
    const rwPrimary = await startMockPgNode({
      label: 'rw-primary',
      paramStatuses: [
        ['in_hot_standby', 'off'],
        ['default_transaction_read_only', 'off'],
      ],
    })

    try {
      const rwConfig = resolveClientConfig({
        hosts: [
          { kind: 'tcp', host: '127.0.0.1', port: roPrimary.port },
          { kind: 'tcp', host: '127.0.0.1', port: rwPrimary.port },
        ],
        targetSessionAttrs: 'read-write',
        ssl: { mode: 'disable' },
      })
      const rwClient = await connectWithHa(rwConfig)
      try {
        const r = await rwClient.query('SELECT 1')
        assert.equal(r.rows[0]?.get('node'), 'rw-primary')
        // Fast path used ParameterStatus without running SHOW transaction_read_only
        assert.equal(
          roPrimary.parsedStatements.some((s) => s.sql === 'SHOW transaction_read_only'),
          false,
        )
      } finally {
        await rwClient.close()
      }

      const primaryConfig = resolveClientConfig({
        hosts: [
          { kind: 'tcp', host: '127.0.0.1', port: roPrimary.port },
          { kind: 'tcp', host: '127.0.0.1', port: rwPrimary.port },
        ],
        targetSessionAttrs: 'primary',
        ssl: { mode: 'disable' },
      })
      const primaryClient = await connectWithHa(primaryConfig)
      try {
        const r = await primaryClient.query('SELECT 1')
        assert.equal(r.rows[0]?.get('node'), 'ro-primary')
        assert.equal(await verifySessionAttrs(primaryClient, 'read-only'), true)
        assert.equal(await verifySessionAttrs(primaryClient, 'read-write'), false)
        assert.equal(await verifySessionAttrs(primaryClient, 'primary'), true)
        assert.equal(await verifySessionAttrs(primaryClient, 'standby'), false)
      } finally {
        await primaryClient.close()
      }
    } finally {
      await roPrimary.close()
      await rwPrimary.close()
    }
  })

  it('falls back to SHOW transaction_read_only and SELECT pg_is_in_recovery() when PG 14+ params are absent', async () => {
    // Legacy PG (< 14) or PgBouncer: no ParameterStatus emitted
    const legacyStandby = await startMockPgNode({
      label: 'legacy-standby',
      readOnlyQueryValue: 'on',
      inRecoveryQueryValue: true,
    })
    const legacyPrimary = await startMockPgNode({
      label: 'legacy-primary',
      readOnlyQueryValue: 'off',
      inRecoveryQueryValue: false,
    })

    try {
      const rwClient = await connectWithHa(
        resolveClientConfig({
          hosts: [
            { kind: 'tcp', host: '127.0.0.1', port: legacyStandby.port },
            { kind: 'tcp', host: '127.0.0.1', port: legacyPrimary.port },
          ],
          targetSessionAttrs: 'read-write',
          ssl: { mode: 'disable' },
        }),
      )
      try {
        const r = await rwClient.query('SELECT 1')
        assert.equal(r.rows[0]?.get('node'), 'legacy-primary')
        assert.equal(
          legacyStandby.parsedStatements.some((s) => s.sql === 'SHOW transaction_read_only'),
          true,
        )
      } finally {
        await rwClient.close()
      }

      const standbyClient = await connectWithHa(
        resolveClientConfig({
          hosts: [
            { kind: 'tcp', host: '127.0.0.1', port: legacyPrimary.port },
            { kind: 'tcp', host: '127.0.0.1', port: legacyStandby.port },
          ],
          targetSessionAttrs: 'standby',
          ssl: { mode: 'disable' },
        }),
      )
      try {
        const r = await standbyClient.query('SELECT 1')
        assert.equal(r.rows[0]?.get('node'), 'legacy-standby')
        assert.equal(
          legacyPrimary.parsedStatements.some((s) => s.sql === 'SELECT pg_is_in_recovery()'),
          true,
        )
      } finally {
        await standbyClient.close()
      }

      const roClient = await connectWithHa(
        resolveClientConfig({
          hosts: [
            { kind: 'tcp', host: '127.0.0.1', port: legacyPrimary.port },
            { kind: 'tcp', host: '127.0.0.1', port: legacyStandby.port },
          ],
          targetSessionAttrs: 'read-only',
          ssl: { mode: 'disable' },
        }),
      )
      try {
        const r = await roClient.query('SELECT 1')
        assert.equal(r.rows[0]?.get('node'), 'legacy-standby')
      } finally {
        await roClient.close()
      }
    } finally {
      await legacyStandby.close()
      await legacyPrimary.close()
    }
  })

  it('mode "prefer-standby" picks standby in Pass 1 and falls back to primary in Pass 2', async () => {
    const primary = await startMockPgNode({
      label: 'primary',
      paramStatuses: [['in_hot_standby', 'off']],
    })
    const standby = await startMockPgNode({
      label: 'standby',
      paramStatuses: [['in_hot_standby', 'on']],
    })

    try {
      // Pass 1 finds standby even when primary is listed first
      const c1 = await connectWithHa(
        resolveClientConfig({
          hosts: [
            { kind: 'tcp', host: '127.0.0.1', port: primary.port },
            { kind: 'tcp', host: '127.0.0.1', port: standby.port },
          ],
          targetSessionAttrs: 'prefer-standby',
          ssl: { mode: 'disable' },
        }),
      )
      try {
        const r = await c1.query('SELECT 1')
        assert.equal(r.rows[0]?.get('node'), 'standby')
      } finally {
        await c1.close()
      }

      // Pass 2 falls back to primary when no standby exists
      const c2 = await connectWithHa(
        resolveClientConfig({
          hosts: [{ kind: 'tcp', host: '127.0.0.1', port: primary.port }],
          targetSessionAttrs: 'prefer-standby',
          ssl: { mode: 'disable' },
        }),
      )
      try {
        const r = await c2.query('SELECT 1')
        assert.equal(r.rows[0]?.get('node'), 'primary')
      } finally {
        await c2.close()
      }
    } finally {
      await primary.close()
      await standby.close()
    }
  })

  it('throws PG_ERR_NO_MATCHING_HOST (1007) when no host matches targetSessionAttrs', async () => {
    const standby = await startMockPgNode({
      label: 'standby-only',
      paramStatuses: [
        ['in_hot_standby', 'on'],
        ['default_transaction_read_only', 'on'],
      ],
    })

    try {
      await assert.rejects(
        () =>
          connectWithHa(
            resolveClientConfig({
              hosts: [{ kind: 'tcp', host: '127.0.0.1', port: standby.port }],
              targetSessionAttrs: 'read-write',
              ssl: { mode: 'disable' },
            }),
          ),
        (err: unknown) =>
          err instanceof PgConnectionError && err.code === PG_ERR_NO_MATCHING_HOST,
      )
    } finally {
      await standby.close()
    }
  })

  it('treats PG 14+ hot standby with default_transaction_read_only=off as read-only and not read-write', async () => {
    const hotStandby = await startMockPgNode({
      label: 'hot-standby',
      paramStatuses: [
        ['in_hot_standby', 'on'],
        ['default_transaction_read_only', 'off'],
      ],
    })

    try {
      await assert.rejects(
        () =>
          connectWithHa(
            resolveClientConfig({
              hosts: [{ kind: 'tcp', host: '127.0.0.1', port: hotStandby.port }],
              targetSessionAttrs: 'read-write',
              ssl: { mode: 'disable' },
            }),
          ),
        (err: unknown) =>
          err instanceof PgConnectionError && err.code === PG_ERR_NO_MATCHING_HOST,
      )

      const roClient = await connectWithHa(
        resolveClientConfig({
          hosts: [{ kind: 'tcp', host: '127.0.0.1', port: hotStandby.port }],
          targetSessionAttrs: 'read-only',
          ssl: { mode: 'disable' },
        }),
      )
      try {
        assert.equal(await verifySessionAttrs(roClient, 'read-only'), true)
        assert.equal(await verifySessionAttrs(roClient, 'read-write'), false)
        assert.equal(await verifySessionAttrs(roClient, 'standby'), true)
        assert.equal(await verifySessionAttrs(roClient, 'primary'), false)
        assert.equal(
          hotStandby.parsedStatements.some((s) => s.sql === 'SHOW transaction_read_only'),
          false,
        )
      } finally {
        await roClient.close()
      }
    } finally {
      await hotStandby.close()
    }
  })

  it('stops immediately with PG_ERR_QUERY_CANCELED (3004) when AbortSignal is aborted', async () => {
    const node = await startMockPgNode({ label: 'aborted' })
    const ac = new AbortController()
    ac.abort()
    try {
      await assert.rejects(
        () =>
          connectWithHa(
            resolveClientConfig({
              hosts: [{ kind: 'tcp', host: '127.0.0.1', port: node.port }],
              targetSessionAttrs: 'any',
              ssl: { mode: 'disable' },
            }),
            ac.signal,
          ),
        (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_CANCELED,
      )
      assert.equal(node.stats.connections, 0)
    } finally {
      await node.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 2. PgPool tests
// ---------------------------------------------------------------------------

describe('PgPool configuration, PgBouncer mode, concurrency, hygiene & lifecycle', () => {
  it('rejects conflicting pool configs at construction with PG_ERR_INVALID_CONFIG (1006)', () => {
    assert.throws(
      () => new PgPool({ min: 5, max: 2 }),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
    assert.throws(
      () =>
        new PgPool({
          pgbouncerMode: true,
          preparedStatements: { kind: 'lru', max: 10 },
        }),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
    assert.throws(
      () =>
        new PgPool({
          pgbouncerMode: true,
          resetOnRelease: 'discard-all',
        }),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
  })

  it('PgBouncer mode defaults to unnamed prepared statements and runs concurrent queries cleanly', async () => {
    const node = await startMockPgNode({ label: 'pgbouncer' })
    const pool = new PgPool({
      host: '127.0.0.1',
      port: node.port,
      ssl: { mode: 'disable' },
      pgbouncerMode: true,
      max: 3,
    })

    try {
      assert.equal(pool.config.preparedStatements.kind, 'unnamed')
      const results = await Promise.all([
        pool.query('SELECT 1'),
        pool.query('SELECT 2'),
        pool.query('SELECT 3'),
        pool.query('SELECT 4'),
        pool.query('SELECT 5'),
      ])
      assert.equal(results.length, 5)
      for (let i = 0; i < results.length; i++) {
        assert.equal(results[i]?.rows[0]?.get('node'), 'pgbouncer')
      }
      assert.equal(node.parsedStatements.length, 5)
      for (let i = 0; i < node.parsedStatements.length; i++) {
        assert.equal(node.parsedStatements[i]?.name, '')
      }
      assert.equal(pool.stats.active, 0)
      assert.ok(pool.stats.total <= 3)
    } finally {
      await pool.close()
      await node.close()
    }
  })

  it('enforces max cap, FIFO waiter order, acquireTimeoutMs (3003), and AbortSignal (3004) with zero waiter leaks', async () => {
    const node = await startMockPgNode({ label: 'fifo-node' })
    const pool = new PgPool({
      host: '127.0.0.1',
      port: node.port,
      ssl: { mode: 'disable' },
      max: 1,
      acquireTimeoutMs: 500,
    })

    try {
      const first = await pool.acquire()
      assert.equal(pool.stats.active, 1)
      assert.equal(pool.stats.total, 1)

      // 1. Timeout waiter (3003)
      await assert.rejects(
        () => pool.acquire({ timeoutMs: 30 }),
        (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_ACQUIRE_TIMEOUT,
      )
      assert.equal(pool.stats.waiting, 0)

      // 2. AbortSignal waiter (3004)
      const ac = new AbortController()
      const abortPromise = pool.acquire({ signal: ac.signal })
      assert.equal(pool.stats.waiting, 1)
      ac.abort()
      await assert.rejects(
        () => abortPromise,
        (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_CANCELED,
      )
      assert.equal(pool.stats.waiting, 0)

      // 3. FIFO ordering among queued waiters
      const order: string[] = []
      const w1 = pool.acquire().then((c) => {
        order.push('w1')
        return c
      })
      const w2 = pool.acquire().then((c) => {
        order.push('w2')
        return c
      })
      assert.equal(pool.stats.waiting, 2)

      // Idempotent double release on first
      first.release()
      first.release()

      const c1 = await w1
      c1.release()
      const c2 = await w2
      c2.release()

      assert.deepEqual(order, ['w1', 'w2'])
      assert.equal(pool.stats.waiting, 0)
      assert.equal(pool.stats.active, 0)
      assert.equal(pool.stats.idle, 1)
    } finally {
      await pool.close()
      await node.close()
    }
  })

  it('propagates connection failure cleanly to waiting acquirers without hanging', async () => {
    let attempts = 0
    const pool = new PgPool(
      {
        host: '127.0.0.1',
        port: 5432,
        ssl: { mode: 'disable' },
        max: 1,
        acquireTimeoutMs: 2000,
      },
      {
        connector: async (
          _cfg: ResolvedClientConfig,
          _idx: number,
          _sig?: AbortSignal,
        ): Promise<PgClient> => {
          attempts += 1
          await new Promise<void>((resolve) => setTimeout(resolve, 20))
          throw pgConnectionError(PG_ERR_CONNECT_FAILED, 'simulated connect failure')
        },
      },
    )

    try {
      const p1 = pool.acquire()
      const p2 = pool.acquire()
      await assert.rejects(
        () => p1,
        (err: unknown) =>
          err instanceof PgConnectionError && err.code === PG_ERR_NO_MATCHING_HOST,
      )
      await assert.rejects(
        () => p2,
        (err: unknown) =>
          err instanceof PgConnectionError && err.code === PG_ERR_NO_MATCHING_HOST,
      )
      assert.ok(attempts >= 2)
      assert.equal(pool.stats.waiting, 0)
      assert.equal(pool.stats.total, 0)
    } finally {
      await pool.close()
    }
  })

  it('performs release hygiene: ROLLBACK on T/E, RESET ALL, and destroys unhealthy sockets', async () => {
    const node = await startMockPgNode({ label: 'hygiene' })
    const pool = new PgPool({
      host: '127.0.0.1',
      port: node.port,
      ssl: { mode: 'disable' },
      max: 2,
      resetOnRelease: 'reset-all',
    })

    try {
      // 1. Socket left in 'T' state -> ROLLBACK + RESET ALL before reuse
      const b1 = await pool.acquire()
      await b1.client.simple('BEGIN')
      assert.equal(b1.client.txStatus, 'T')
      b1.release()

      await waitUntil(() => pool.stats.idle === 1)
      assert.deepEqual(node.simpleQueries, ['BEGIN', 'ROLLBACK', 'RESET ALL'])

      // 2. Socket left in 'E' state -> ROLLBACK + RESET ALL before reuse
      const b2 = await pool.acquire()
      assert.equal(b2.client, b1.client)
      await b2.client.simple('FORCE_ERROR_TX')
      assert.equal(b2.client.txStatus, 'E')
      b2.release()

      await waitUntil(() => pool.stats.idle === 1 && node.simpleQueries.length === 6)
      assert.deepEqual(node.simpleQueries, [
        'BEGIN',
        'ROLLBACK',
        'RESET ALL',
        'FORCE_ERROR_TX',
        'ROLLBACK',
        'RESET ALL',
      ])

      // 3. Unhealthy socket is destroyed instead of recycled
      const b3 = await pool.acquire()
      b3.client.destroy()
      b3.release()
      await waitUntil(() => pool.stats.total === 0)
      assert.equal(pool.stats.idle, 0)

      // Next acquire opens a fresh healthy socket
      const b4 = await pool.acquire()
      assert.notEqual(b4.client, b3.client)
      assert.equal(b4.client.isConnected, true)
      b4.release()
    } finally {
      await pool.close()
      await node.close()
    }
  })

  it('shrinks idle connections down to min after idleTimeoutMs', async () => {
    const node = await startMockPgNode({ label: 'shrink' })
    const pool = new PgPool({
      host: '127.0.0.1',
      port: node.port,
      ssl: { mode: 'disable' },
      min: 1,
      max: 3,
      idleTimeoutMs: 40,
    })

    try {
      const [c1, c2, c3] = await Promise.all([
        pool.acquire(),
        pool.acquire(),
        pool.acquire(),
      ])
      assert.equal(pool.stats.total, 3)
      c1.release()
      c2.release()
      c3.release()
      assert.equal(pool.stats.idle, 3)

      // Shrinks down to min=1 and holds there
      await waitUntil(() => pool.stats.total === 1 && pool.stats.idle === 1)
      await new Promise<void>((resolve) => setTimeout(resolve, 60))
      assert.equal(pool.stats.total, 1)
      assert.equal(pool.stats.idle, 1)
    } finally {
      await pool.close()
      await node.close()
    }
  })

  it('retires idle connections at maxLifetimeMs and replenishes back to min', async () => {
    const node = await startMockPgNode({ label: 'lifetime' })
    const pool = new PgPool(
      {
        host: '127.0.0.1',
        port: node.port,
        ssl: { mode: 'disable' },
        min: 1,
        max: 2,
        idleTimeoutMs: 10_000,
        maxLifetimeMs: 60,
      },
      {
        // Deterministic 1.0x jitter (0.9 + 0.5 * 0.2 = 1.0)
        random: () => 0.5,
      },
    )

    try {
      await pool.warmup()
      assert.equal(pool.stats.total, 1)
      assert.equal(node.stats.connections, 1)

      // Wait for lifetime retirement + background replenishment
      await waitUntil(
        () => node.stats.connections >= 2 && pool.stats.total === 1 && pool.stats.idle === 1,
      )
      assert.ok(node.stats.closedConnections >= 1)
    } finally {
      await pool.close()
      await node.close()
    }
  })

  it('close() rejects queued waiters (1005), drains active borrows, and closes all sockets cleanly', async () => {
    const node = await startMockPgNode({ label: 'close-drain' })
    const pool = new PgPool({
      host: '127.0.0.1',
      port: node.port,
      ssl: { mode: 'disable' },
      max: 1,
      acquireTimeoutMs: 5_000,
    })

    try {
      const active = await pool.acquire()
      const queued = pool.acquire()
      assert.equal(pool.stats.waiting, 1)

      const closePromise = pool.close(1_000)

      // Queued waiter rejects immediately with PG_ERR_CLOSED (1005)
      await assert.rejects(
        () => queued,
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_CLOSED,
      )
      // New acquires after close also reject with 1005
      await assert.rejects(
        () => pool.acquire(),
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_CLOSED,
      )

      // Release active borrow -> close() drains and closes socket
      setTimeout(() => active.release(), 25)
      await closePromise

      assert.equal(pool.isClosed, true)
      assert.equal(pool.stats.total, 0)
      assert.equal(pool.stats.waiting, 0)
      await waitUntil(() => node.stats.closedConnections === node.stats.connections)
    } finally {
      await node.close()
    }
  })

  it('registerTypes() caches resolved OIDs and propagates them to newly created pool connections', async () => {
    const node = await startMockPgNode({
      label: 'types-node',
      customTypes: [['my_status_enum', 42001]],
    })
    const pool = new PgPool({
      host: '127.0.0.1',
      port: node.port,
      ssl: { mode: 'disable' },
      max: 2,
    })

    try {
      await pool.registerTypes(['my_status_enum'])
      const [c1, c2] = await Promise.all([pool.acquire(), pool.acquire()])
      try {
        assert.equal(c1.client.registry.resolveOidByName('my_status_enum'), 42001)
        assert.equal(c2.client.registry.resolveOidByName('my_status_enum'), 42001)
      } finally {
        c1.release()
        c2.release()
      }
    } finally {
      await pool.close()
      await node.close()
    }
  })

  it('registerTypes() propagates resolved OIDs to actively borrowed connections as well as idle ones', async () => {
    const node = await startMockPgNode({
      label: 'types-active-node',
      customTypes: [['my_enum', 43001]],
    })
    const pool = new PgPool({
      host: '127.0.0.1',
      port: node.port,
      ssl: { mode: 'disable' },
      max: 2,
    })

    try {
      const borrowed = await pool.acquire()
      try {
        assert.equal(borrowed.client.registry.resolveOidByName('my_enum'), undefined)
        await pool.registerTypes(['my_enum'])
        assert.equal(borrowed.client.registry.resolveOidByName('my_enum'), 43001)
      } finally {
        borrowed.release()
      }
    } finally {
      await pool.close()
      await node.close()
    }
  })

  it('shares one realm-local TypeRegistry across default pooled connections and replays registered types for legacy custom connectors omitting registry', async () => {
    const node = await startMockPgNode({
      label: 'registry-node',
      customTypes: [['shared_enum', 44001]],
    })

    // 1. Default connector shares the exact same TypeRegistry instance across all pooled clients
    const defaultPool = new PgPool({
      host: '127.0.0.1',
      port: node.port,
      ssl: { mode: 'disable' },
      max: 2,
    })
    try {
      const [c1, c2] = await Promise.all([defaultPool.acquire(), defaultPool.acquire()])
      try {
        assert.equal(c1.client.registry, c2.client.registry)
      } finally {
        c1.release()
        c2.release()
      }
    } finally {
      await defaultPool.close()
    }

    // 2. Legacy custom connector ignoring the 4th `registry` parameter still receives applyRegisteredTypes fallback
    const customPool = new PgPool(
      {
        host: '127.0.0.1',
        port: node.port,
        ssl: { mode: 'disable' },
        max: 2,
      },
      {
        connector: (cfg: ResolvedClientConfig, idx: number, sig?: AbortSignal): Promise<PgClient> =>
          PgClient.connect(cfg, idx, sig),
      },
    )
    try {
      await customPool.registerTypes(['shared_enum'])
      const [c1, c2] = await Promise.all([customPool.acquire(), customPool.acquire()])
      try {
        assert.notEqual(c1.client.registry, c2.client.registry)
        assert.equal(c1.client.registry.resolveOidByName('shared_enum'), 44001)
        assert.equal(c2.client.registry.resolveOidByName('shared_enum'), 44001)
      } finally {
        c1.release()
        c2.release()
      }
    } finally {
      await customPool.close()
      await node.close()
    }
  })
})
