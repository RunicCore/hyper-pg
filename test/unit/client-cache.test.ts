import assert from 'node:assert/strict'
import { createServer, type Server, type Socket } from 'node:net'
import { describe, it } from 'node:test'
import {
  hmacSha256,
  pbkdf2Sha256,
  toBase64,
} from '../../src/auth/crypto-primitives.ts'
import { PgClient, parseCommandCompleteTag } from '../../src/client/client.ts'
import {
  PreparedStatementCache,
  buildStatementCacheKey,
  type CachedStatement,
} from '../../src/client/prepared-cache.ts'
import type { NotificationEvent } from '../../src/client/types.ts'
import {
  PG_ERR_AUTH_FAILED,
  PG_ERR_CACHED_PLAN_INVALIDATED,
  PG_ERR_CLOSED,
  PG_ERR_INT8_OVERFLOW,
  PG_ERR_MALFORMED_VALUE,
  PG_ERR_QUERY_CANCELED,
  PgConnectionError,
  PgDatabaseError,
  PgProtocolError,
  PgTimeoutError,
  type PgDiagnosticFields,
} from '../../src/errors.ts'
import { OID_INT4, OID_INT8, OID_TEXT } from '../../src/types/oids.ts'
import { TypeRegistry } from '../../src/types/registry.ts'
import { pgInt4, pgText } from '../../src/types/values.ts'
import { concatChunks } from '../../src/wire/encoder.ts'
import type { PgFormatCode, PgTxStatus } from '../../src/wire/messages.ts'

// ---------------------------------------------------------------------------
// Wire frame builders for the in-process mock PostgreSQL v3.0 server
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

function msgAuthCleartext(): Uint8Array {
  const p = new Uint8Array(4)
  writeI32(p, 0, 3)
  return frame('R', p)
}

function msgAuthMd5(salt: Uint8Array): Uint8Array {
  const p = new Uint8Array(8)
  writeI32(p, 0, 5)
  p.set(salt, 4)
  return frame('R', p)
}

function msgAuthSasl(mechs: readonly string[]): Uint8Array {
  const parts: Uint8Array[] = [new Uint8Array(4)]
  writeI32(parts[0] ?? new Uint8Array(4), 0, 10)
  for (let i = 0; i < mechs.length; i++) {
    const m = mechs[i]
    if (m !== undefined) parts.push(cstr(m))
  }
  parts.push(new Uint8Array([0]))
  return frame('R', concatChunks(parts))
}

function msgAuthSaslContinue(text: string): Uint8Array {
  const body = utf8(text)
  const p = new Uint8Array(4 + body.length)
  writeI32(p, 0, 11)
  p.set(body, 4)
  return frame('R', p)
}

function msgAuthSaslFinal(text: string): Uint8Array {
  const body = utf8(text)
  const p = new Uint8Array(4 + body.length)
  writeI32(p, 0, 12)
  p.set(body, 4)
  return frame('R', p)
}

function msgBackendKeyData(pid: number, secret: number): Uint8Array {
  const p = new Uint8Array(8)
  writeI32(p, 0, pid)
  writeI32(p, 4, secret)
  return frame('K', p)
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
    writeI32(meta, 0, 0) // tableOid
    writeI16(meta, 4, i + 1) // columnAttr
    writeI32(meta, 6, c.typeOid)
    writeI16(meta, 10, -1) // typeSize
    writeI32(meta, 12, -1) // typeModifier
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

function msgDiagnostic(
  tag: 'E' | 'N',
  fields: readonly (readonly [string, string])[],
): Uint8Array {
  const parts: Uint8Array[] = []
  for (let i = 0; i < fields.length; i++) {
    const pair = fields[i]
    if (pair === undefined) continue
    parts.push(new Uint8Array([pair[0].charCodeAt(0)]), cstr(pair[1]))
  }
  parts.push(new Uint8Array([0]))
  return frame(tag, concatChunks(parts))
}

function msgNotification(pid: number, channel: string, payload: string): Uint8Array {
  const pidBuf = new Uint8Array(4)
  writeI32(pidBuf, 0, pid)
  return frame('A', concatChunks([pidBuf, cstr(channel), cstr(payload)]))
}

function int4Bin(val: number): Uint8Array {
  const b = new Uint8Array(4)
  writeI32(b, 0, val)
  return b
}

function int8Bin(val: bigint): Uint8Array {
  const b = new Uint8Array(8)
  const v = val < 0n ? val + (1n << 64n) : val
  b[0] = Number((v >> 56n) & 0xffn)
  b[1] = Number((v >> 48n) & 0xffn)
  b[2] = Number((v >> 40n) & 0xffn)
  b[3] = Number((v >> 32n) & 0xffn)
  b[4] = Number((v >> 24n) & 0xffn)
  b[5] = Number((v >> 16n) & 0xffn)
  b[6] = Number((v >> 8n) & 0xffn)
  b[7] = Number(v & 0xffn)
  return b
}

interface ParsedFrontendMsg {
  readonly tag: string
  readonly payload: Uint8Array
}

function readCStringAt(buf: Uint8Array, pos: number): { readonly value: string; readonly next: number } {
  const nul = buf.indexOf(0, pos)
  const end = nul === -1 ? buf.length : nul
  return { value: decodeUtf8(buf.subarray(pos, end)), next: end + 1 }
}

interface ParsedBind {
  readonly portal: string
  readonly stmt: string
  readonly paramFormats: readonly number[]
  readonly params: readonly (Uint8Array | null)[]
  readonly resultFormats: readonly number[]
}

function parseBindPayload(payload: Uint8Array): ParsedBind {
  const p0 = readCStringAt(payload, 0)
  const p1 = readCStringAt(payload, p0.next)
  let pos = p1.next
  const pfCount = readI16(payload, pos)
  pos += 2
  const paramFormats: number[] = []
  for (let i = 0; i < pfCount; i++) {
    paramFormats.push(readI16(payload, pos))
    pos += 2
  }
  const pCount = readI16(payload, pos)
  pos += 2
  const params: (Uint8Array | null)[] = []
  for (let i = 0; i < pCount; i++) {
    const len = readI32(payload, pos)
    pos += 4
    if (len === -1) {
      params.push(null)
    } else {
      params.push(payload.slice(pos, pos + len))
      pos += len
    }
  }
  const rfCount = readI16(payload, pos)
  pos += 2
  const resultFormats: number[] = []
  for (let i = 0; i < rfCount; i++) {
    resultFormats.push(readI16(payload, pos))
    pos += 2
  }
  return { portal: p0.value, stmt: p1.value, paramFormats, params, resultFormats }
}

interface ParsedParse {
  readonly stmt: string
  readonly sql: string
  readonly paramOids: readonly number[]
}

function parseParsePayload(payload: Uint8Array): ParsedParse {
  const p0 = readCStringAt(payload, 0)
  const p1 = readCStringAt(payload, p0.next)
  let pos = p1.next
  const count = readI16(payload, pos)
  pos += 2
  const paramOids: number[] = []
  for (let i = 0; i < count; i++) {
    paramOids.push(readI32(payload, pos) >>> 0)
    pos += 4
  }
  return { stmt: p0.value, sql: p1.value, paramOids }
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
    | { readonly kind: 'startup'; readonly params: ReadonlyMap<string, string> }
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
    const params = new Map<string, string>()
    let pos = 8
    while (pos < slice.length && slice[pos] !== 0) {
      const k = readCStringAt(slice, pos)
      const v = readCStringAt(slice, k.next)
      params.set(k.value, v.value)
      pos = v.next
    }
    return { kind: 'startup', params }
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
// 1. PreparedStatementCache unit tests
// ---------------------------------------------------------------------------

describe('PreparedStatementCache', () => {
  const makeEntry = (name: string, sql: string, oids: readonly number[] = []): CachedStatement => ({
    name,
    sql,
    paramKey: buildStatementCacheKey(sql, oids),
    keyOids: oids,
    paramOids: oids,
    fields: [],
    resultFormats: [],
    columnCodecs: [],
    registryVersion: 0,
  })

  it('promotes LRU hits, evicts oldest entry, and never reuses monotonic names', () => {
    const cache = new PreparedStatementCache({ kind: 'lru', max: 2 })
    assert.equal(cache.enabled, true)
    assert.equal(cache.size, 0)

    const n1 = cache.nextStatementName()
    const n2 = cache.nextStatementName()
    const n3 = cache.nextStatementName()
    assert.equal(n1, '_hpg_1')
    assert.equal(n2, '_hpg_2')
    assert.equal(n3, '_hpg_3')

    const e1 = makeEntry(n1, 'SELECT 1')
    const e2 = makeEntry(n2, 'SELECT 2')
    const e3 = makeEntry(n3, 'SELECT 3')

    assert.equal(cache.put(e1), undefined)
    assert.equal(cache.put(e2), undefined)
    assert.equal(cache.size, 2)

    // Promote e1 to MRU so e2 becomes oldest
    assert.equal(cache.get(e1.paramKey)?.name, '_hpg_1')

    // Inserting e3 evicts e2
    const evicted = cache.put(e3)
    assert.equal(evicted?.name, '_hpg_2')
    assert.equal(cache.size, 2)
    assert.equal(cache.get(e2.paramKey), undefined)
    assert.equal(cache.get(e1.paramKey)?.name, '_hpg_1')
    assert.equal(cache.get(e3.paramKey)?.name, '_hpg_3')

    // Clear does NOT reset monotonic statement counter
    cache.clear()
    assert.equal(cache.size, 0)
    assert.equal(cache.nextStatementName(), '_hpg_4')
  })

  it('builds collision-free statement cache keys across SQL and OIDs', () => {
    const k1 = buildStatementCacheKey('SELECT $1', [OID_INT4])
    const k2 = buildStatementCacheKey('SELECT $1', [OID_TEXT])
    const k3 = buildStatementCacheKey('SELECT $1:23', [])
    assert.notEqual(k1, k2)
    assert.notEqual(k1, k3)
    assert.notEqual(k2, k3)
  })

  it('disables caching in unnamed mode', () => {
    const cache = new PreparedStatementCache({ kind: 'unnamed' })
    assert.equal(cache.enabled, false)
    const e = makeEntry('_hpg_1', 'SELECT 1')
    assert.equal(cache.put(e), undefined)
    assert.equal(cache.get(e.paramKey), undefined)
    assert.equal(cache.size, 0)
  })

  it('put -> getFast promotes MRU and protects against LRU eviction', () => {
    const reg = new TypeRegistry()
    const cache = new PreparedStatementCache({ kind: 'lru', max: 2 })
    const e1 = makeEntry('_hpg_1', 'SELECT $1', [0])
    const e2 = makeEntry('_hpg_2', 'SELECT $1 + 1', [0])
    const e3 = makeEntry('_hpg_3', 'SELECT $1 + 2', [0])

    cache.put(e1)
    cache.put(e2)
    // Promote e1 via getFast so e2 becomes oldest
    assert.equal(cache.getFast('SELECT $1', [42], reg), e1)
    // Second hit on MRU stays a hit
    assert.equal(cache.getFast('SELECT $1', [99], reg), e1)

    const evicted = cache.put(e3)
    assert.equal(evicted, e2)
    assert.equal(cache.getFast('SELECT $1', [1], reg), e1)
    assert.equal(cache.getFast('SELECT $1 + 1', [1], reg), undefined)
  })

  it('get -> getFast preserves MRU ordering and refreshes bySqlFirst', () => {
    const reg = new TypeRegistry()
    const cache = new PreparedStatementCache({ kind: 'lru', max: 2 })
    const e1 = makeEntry('_hpg_1', 'SELECT $1', [OID_INT4])
    const e2 = makeEntry('_hpg_2', 'SELECT $1', [OID_TEXT])
    const e3 = makeEntry('_hpg_3', 'SELECT 3', [])

    cache.put(e1)
    cache.put(e2)
    // Promote e1 via get() -> updates both MRU and bySqlFirst to e1
    assert.equal(cache.get(e1.paramKey), e1)
    assert.equal(cache.getFast('SELECT $1', [pgInt4(7)], reg), e1)

    // Inserting e3 must evict e2 (oldest), NOT e1
    const evicted = cache.put(e3)
    assert.equal(evicted, e2)
    assert.equal(cache.getFast('SELECT $1', [pgInt4(7)], reg), e1)
  })

  it('preserves sibling OID variant in bySqlFirst when older sibling is evicted or deleted', () => {
    const reg = new TypeRegistry()
    const cache = new PreparedStatementCache({ kind: 'lru', max: 2 })
    const vInt = makeEntry('_hpg_1', 'SELECT $1', [OID_INT4])
    const vText = makeEntry('_hpg_2', 'SELECT $1', [OID_TEXT])

    cache.put(vInt)
    cache.put(vText)
    // bySqlFirst points to vText; deleting vInt must NOT delete vText from bySqlFirst
    assert.equal(cache.deleteByKey(vInt.paramKey), vInt)
    assert.equal(cache.getFast('SELECT $1', [pgText('hi')], reg), vText)

    // Re-insert vInt, promote vText, then evict vInt via capacity overflow
    cache.put(vInt)
    assert.equal(cache.get(vText.paramKey), vText)
    const other = makeEntry('_hpg_3', 'SELECT 3', [])
    assert.equal(cache.put(other), vInt)
    assert.equal(cache.getFast('SELECT $1', [pgText('still-here')], reg), vText)
  })

  it('never returns evicted or deleted statements from getFast', () => {
    const reg = new TypeRegistry()
    const cache = new PreparedStatementCache({ kind: 'lru', max: 2 })
    const e1 = makeEntry('_hpg_1', 'SELECT 1', [])
    const e2 = makeEntry('_hpg_2', 'SELECT 2', [])
    const e3 = makeEntry('_hpg_3', 'SELECT 3', [])

    cache.put(e1)
    cache.put(e2)
    assert.equal(cache.put(e3), e1)
    assert.equal(cache.getFast('SELECT 1', [], reg), undefined)

    assert.equal(cache.deleteByKey(e2.paramKey), e2)
    assert.equal(cache.getFast('SELECT 2', [], reg), undefined)
    assert.equal(cache.getFast('SELECT 3', [], reg), e3)
  })
})

// ---------------------------------------------------------------------------
// 2. parseCommandCompleteTag unit tests
// ---------------------------------------------------------------------------

describe('parseCommandCompleteTag', () => {
  it('parses row counts and command names without regexes', () => {
    assert.deepEqual(parseCommandCompleteTag('SELECT 0'), { command: 'SELECT', rowCount: 0 })
    assert.deepEqual(parseCommandCompleteTag('SELECT 42'), { command: 'SELECT', rowCount: 42 })
    assert.deepEqual(parseCommandCompleteTag('INSERT 0 3'), { command: 'INSERT', rowCount: 3 })
    assert.deepEqual(parseCommandCompleteTag('UPDATE 1'), { command: 'UPDATE', rowCount: 1 })
    assert.deepEqual(parseCommandCompleteTag('DELETE 0'), { command: 'DELETE', rowCount: 0 })
    assert.deepEqual(parseCommandCompleteTag('COPY 99'), { command: 'COPY', rowCount: 99 })
    assert.deepEqual(parseCommandCompleteTag('MOVE 4'), { command: 'MOVE', rowCount: 4 })
    assert.deepEqual(parseCommandCompleteTag('FETCH 4'), { command: 'FETCH', rowCount: 4 })
    assert.deepEqual(parseCommandCompleteTag('MERGE 2'), { command: 'MERGE', rowCount: 2 })
    assert.deepEqual(parseCommandCompleteTag('CREATE TABLE'), {
      command: 'CREATE TABLE',
      rowCount: null,
    })
    assert.deepEqual(parseCommandCompleteTag('BEGIN'), { command: 'BEGIN', rowCount: null })
    assert.deepEqual(parseCommandCompleteTag('COMMIT'), { command: 'COMMIT', rowCount: null })
    assert.deepEqual(parseCommandCompleteTag('ROLLBACK'), { command: 'ROLLBACK', rowCount: null })
  })
})

// ---------------------------------------------------------------------------
// 3. Mock PG v3.0 TCP server tests for PgClient
// ---------------------------------------------------------------------------

describe('PgClient startup, auth, and async messages', () => {
  it('sends mandatory UTF8/ISO startup params, completes SCRAM-SHA-256, and dispatches async notices/notifications', async () => {
    const seen: { startupParams: ReadonlyMap<string, string> | undefined } = {
      startupParams: undefined,
    }
    const password = 'secret-password'
    const salt = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])
    const iterations = 4096

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      let clientFirstBare = ''
      let serverFirst = ''

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          seen.startupParams = startup.params
          sock.write(msgAuthSasl(['SCRAM-SHA-256']))
        }

        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'p') {
            if (clientFirstBare === '') {
              // SASLInitialResponse
              const mech = readCStringAt(msg.payload, 0)
              assert.equal(mech.value, 'SCRAM-SHA-256')
              const respLen = readI32(msg.payload, mech.next)
              const clientFirst = decodeUtf8(
                msg.payload.subarray(mech.next + 4, mech.next + 4 + respLen),
              )
              const comma2 = clientFirst.indexOf(',,')
              clientFirstBare = clientFirst.slice(comma2 + 2)
              const rIdx = clientFirstBare.indexOf('r=')
              const cNonce = clientFirstBare.slice(rIdx + 2)
              serverFirst = `r=${cNonce}ServerNonce42,s=${toBase64(salt)},i=${iterations}`
              sock.write(msgAuthSaslContinue(serverFirst))
            } else {
              // SASLResponse
              const clientFinal = decodeUtf8(msg.payload)
              const pIdx = clientFinal.lastIndexOf(',p=')
              const clientFinalWithoutProof = clientFinal.slice(0, pIdx)
              const saltedPassword = pbkdf2Sha256(utf8(password), salt, iterations)
              const serverKey = hmacSha256(saltedPassword, utf8('Server Key'))
              const authMsg = utf8(`${clientFirstBare},${serverFirst},${clientFinalWithoutProof}`)
              const serverSig = hmacSha256(serverKey, authMsg)
              sock.write(
                concatChunks([
                  msgAuthSaslFinal(`v=${toBase64(serverSig)}`),
                  msgAuthOk(),
                  msgParameterStatus('server_version', '17.0'),
                  msgParameterStatus('client_encoding', 'UTF8'),
                  msgBackendKeyData(12345, 67890),
                  msgDiagnostic('N', [
                    ['V', 'NOTICE'],
                    ['C', '00000'],
                    ['M', 'welcome notice'],
                  ]),
                  msgNotification(42, 'events', 'hello-payload'),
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

    const notices: PgDiagnosticFields[] = []
    const notifications: NotificationEvent[] = []
    const client = new PgClient({
      host: '127.0.0.1',
      port: server.port,
      user: 'alice',
      password,
      database: 'mydb',
      applicationName: 'hyper-pg-test',
      ssl: { mode: 'disable' },
    })
    client.onNotice((n) => notices.push(n))
    client.onNotification((n) => notifications.push(n))

    try {
      await client.connect()
      assert.equal(seen.startupParams?.get('client_encoding'), 'UTF8')
      assert.equal(seen.startupParams?.get('DateStyle'), 'ISO, MDY')
      assert.equal(seen.startupParams?.get('user'), 'alice')
      assert.equal(seen.startupParams?.get('database'), 'mydb')
      assert.equal(seen.startupParams?.get('application_name'), 'hyper-pg-test')
      assert.equal(client.backendPid, 12345)
      assert.equal(client.backendSecretKey, 67890)
      assert.equal(client.getParameterStatus('server_version'), '17.0')
      assert.equal(client.txStatus, 'I')
      assert.equal(notices.length, 1)
      assert.equal(notices[0]?.message, 'welcome notice')
      assert.equal(notifications.length, 1)
      assert.deepEqual(notifications[0], {
        processId: 42,
        channel: 'events',
        payload: 'hello-payload',
      })
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('rejects rogue server sending AuthenticationOk without AuthenticationSASLFinal (1004)', async () => {
    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(msgAuthSasl(['SCRAM-SHA-256']))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'p') {
            // Rogue server skips SCRAM verification and immediately sends AuthenticationOk!
            sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
          }
        }
      })
    })

    const client = new PgClient({
      host: '127.0.0.1',
      port: server.port,
      user: 'alice',
      password: 'secret',
      database: 'mydb',
      ssl: { mode: 'disable' },
    })

    try {
      await assert.rejects(
        () => client.connect(),
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_AUTH_FAILED,
      )
    } finally {
      client.destroy()
      await server.close()
    }
  })

  it('blocks cleartext password over plaintext TCP by default (1004) and allows when opted in', async () => {
    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(msgAuthCleartext())
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'p') {
            sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const blockedClient = new PgClient({
      host: '127.0.0.1',
      port: server.port,
      user: 'alice',
      password: 'pw',
      database: 'mydb',
      ssl: { mode: 'disable' },
    })
    const allowedClient = new PgClient({
      host: '127.0.0.1',
      port: server.port,
      user: 'alice',
      password: 'pw',
      database: 'mydb',
      ssl: { mode: 'disable' },
      allowCleartextOverPlaintext: true,
    })

    try {
      await assert.rejects(
        () => blockedClient.connect(),
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_AUTH_FAILED,
      )
      await allowedClient.connect()
      assert.equal(allowedClient.isConnected, true)
    } finally {
      blockedClient.destroy()
      await allowedClient.close()
      await server.close()
    }
  })
})

describe('PgClient extended query, LRU cache, invalidation retry, FIFO, pipeline & cancel', () => {
  it('uses 1-RTT text on cache miss, does not cache failed Parse, and uses binary+text per-column on cache hit', async () => {
    const parseCalls: ParsedParse[] = []
    const bindCalls: ParsedBind[] = []
    const UNKNOWN_EXT_OID = 99999

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      let inError = false
      let lastResultFormats: readonly number[] = [0]

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgBackendKeyData(100, 200), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'S') {
            inError = false
            sock.write(msgReadyForQuery('I'))
          } else if (inError) {
            continue
          } else if (msg.tag === 'P') {
            const parsed = parseParsePayload(msg.payload)
            parseCalls.push(parsed)
            if (parsed.sql === 'BAD SQL') {
              inError = true
              sock.write(
                msgDiagnostic('E', [
                  ['V', 'ERROR'],
                  ['C', '42601'],
                  ['M', 'syntax error'],
                ]),
              )
            } else {
              sock.write(msgParseComplete())
            }
          } else if (msg.tag === 'D') {
            sock.write(
              concatChunks([
                msgParameterDescription([OID_INT4]),
                msgRowDescription([
                  { name: 'num', typeOid: OID_INT4, format: 0 },
                  { name: 'ext', typeOid: UNKNOWN_EXT_OID, format: 0 },
                ]),
              ]),
            )
          } else if (msg.tag === 'B') {
            const bound = parseBindPayload(msg.payload)
            bindCalls.push(bound)
            lastResultFormats = bound.resultFormats
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            const col0 = lastResultFormats[0] === 1 ? int4Bin(77) : utf8('77')
            const col1 = utf8('custom-enum-val')
            sock.write(concatChunks([msgDataRow([col0, col1]), msgCommandComplete('SELECT 1')]))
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
      // 1. Failed Parse must NOT pollute LRU cache
      await assert.rejects(
        () => client.query('BAD SQL'),
        (err: unknown) => err instanceof PgDatabaseError && err.sqlState === '42601',
      )
      await assert.rejects(
        () => client.query('BAD SQL'),
        (err: unknown) => err instanceof PgDatabaseError && err.sqlState === '42601',
      )
      assert.equal(parseCalls.length, 2)

      // 2. First execution of valid query -> cache miss (Parse + Describe + Bind(text) + Execute)
      const r1 = await client.query('SELECT $1::int4 AS num, ext', [42])
      assert.equal(r1.rows[0]?.get('num'), 77)
      assert.equal(r1.rows[0]?.get('ext'), 'custom-enum-val')
      assert.equal(parseCalls.length, 3)
      assert.deepEqual(bindCalls[0]?.paramFormats, [0])
      assert.deepEqual(bindCalls[0]?.resultFormats, [0])

      // 3. Second execution -> cache hit (NO Parse, binary int4 param, per-column [1, 0] result formats!)
      const r2 = await client.query('SELECT $1::int4 AS num, ext', [42])
      assert.equal(r2.rows[0]?.get('num'), 77)
      assert.equal(r2.rows[0]?.get('ext'), 'custom-enum-val')
      assert.equal(parseCalls.length, 3)
      assert.deepEqual(bindCalls[1]?.paramFormats, [1])
      assert.deepEqual(bindCalls[1]?.resultFormats, [1, 0])
      assert.equal(bindCalls[1]?.stmt, parseCalls[2]?.stmt)
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('auto-retries 0A000 RevalidateCachedQuery once when idle (I) and does NOT retry inside transaction (T/E)', async () => {
    let bindCount = 0
    let txStatus: PgTxStatus = 'I'
    let closedStatements: string[] = []

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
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
          } else if (msg.tag === 'Q') {
            const sql = readCStringAt(msg.payload, 0).value
            if (sql === 'BEGIN') txStatus = 'T'
            sock.write(concatChunks([msgCommandComplete(sql), msgReadyForQuery(txStatus)]))
          } else if (msg.tag === 'C') {
            const name = readCStringAt(msg.payload, 1).value
            closedStatements.push(name)
            sock.write(msgCloseComplete())
          } else if (msg.tag === 'P') {
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([{ name: 'v', typeOid: OID_INT4, format: 0 }]),
              ]),
            )
          } else if (msg.tag === 'B') {
            bindCount += 1
            // Trigger 0A000 on 2nd bind (idle cache hit) and 4th bind (in-tx cache hit)
            if (bindCount === 2 || bindCount === 4) {
              inError = true
              if (txStatus === 'T') txStatus = 'E'
              sock.write(
                msgDiagnostic('E', [
                  ['V', 'ERROR'],
                  ['C', '0A000'],
                  ['M', 'cached plan must not change result type'],
                  ['R', 'RevalidateCachedQuery'],
                ]),
              )
            } else {
              sock.write(msgBindComplete())
            }
          } else if (msg.tag === 'E') {
            sock.write(
              concatChunks([msgDataRow([utf8('1')]), msgCommandComplete('SELECT 1')]),
            )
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
      // 1st call: miss & populate cache (bindCount = 1)
      const r1 = await client.query('SELECT v FROM t')
      assert.equal(r1.rows[0]?.get('v'), 1)

      // 2nd call while idle ('I'): cache hit triggers 0A000 -> auto-evicts, sends Close, retries ONCE (bindCount = 2 -> 3)
      const r2 = await client.query('SELECT v FROM t')
      assert.equal(r2.rows[0]?.get('v'), 1)
      assert.equal(bindCount, 3)
      assert.equal(closedStatements.length, 1)

      // Enter transaction ('T') via simple('BEGIN')
      await client.simple('BEGIN')
      assert.equal(client.txStatus, 'T')

      // 3rd call inside tx: cache hit triggers 0A000 -> txStatus becomes 'E', must NOT auto-retry!
      await assert.rejects(
        () => client.query('SELECT v FROM t'),
        (err: unknown) =>
          err instanceof PgDatabaseError && err.code === PG_ERR_CACHED_PLAN_INVALIDATED,
      )
      assert.equal(bindCount, 4)
      assert.equal(client.txStatus, 'E')
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('serializes concurrent client.query() calls strictly in FIFO order', async () => {
    const receivedOrder: string[] = []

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
            currentSql = parseParsePayload(msg.payload).sql
            receivedOrder.push(currentSql)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([{ name: 'sql', typeOid: OID_TEXT, format: 0 }]),
              ]),
            )
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            const sqlSnap = currentSql
            setTimeout(() => {
              sock.write(
                concatChunks([
                  msgDataRow([utf8(sqlSnap)]),
                  msgCommandComplete('SELECT 1'),
                  msgReadyForQuery('I'),
                ]),
              )
            }, 15)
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
      const [a, b, c] = await Promise.all([
        client.query('Q1'),
        client.query('Q2'),
        client.query('Q3'),
      ])
      assert.deepEqual(receivedOrder, ['Q1', 'Q2', 'Q3'])
      assert.equal(a.rows[0]?.get('sql'), 'Q1')
      assert.equal(b.rows[0]?.get('sql'), 'Q2')
      assert.equal(c.rows[0]?.get('sql'), 'Q3')
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('handles pipeline() [ok, err, aborted] and large multi-item batches without deadlock', async () => {
    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      let inError = false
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
            inError = false
            sock.write(msgReadyForQuery('I'))
          } else if (msg.tag === 'H') {
            // Flush: responses are already written immediately
          } else if (inError) {
            continue
          } else if (msg.tag === 'P') {
            currentSql = parseParsePayload(msg.payload).sql
            if (currentSql === 'FAIL') {
              inError = true
              sock.write(
                msgDiagnostic('E', [
                  ['V', 'ERROR'],
                  ['C', '22012'],
                  ['M', 'division by zero'],
                ]),
              )
            } else {
              sock.write(msgParseComplete())
            }
          } else if (msg.tag === 'D') {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([{ name: 'tag', typeOid: OID_TEXT, format: 0 }]),
              ]),
            )
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            sock.write(
              concatChunks([msgDataRow([utf8(currentSql)]), msgCommandComplete('SELECT 1')]),
            )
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
      // [ok, err, aborted]
      const res3 = await client.pipeline([
        { sql: 'ITEM_0' },
        { sql: 'FAIL' },
        { sql: 'ITEM_2' },
      ])
      assert.equal(res3.length, 3)
      assert.equal(res3[0]?.kind, 'ok')
      if (res3[0]?.kind === 'ok') {
        assert.equal(res3[0].result.rows[0]?.get('tag'), 'ITEM_0')
      }
      assert.equal(res3[1]?.kind, 'err')
      if (res3[1]?.kind === 'err') {
        assert.equal(res3[1].error instanceof PgDatabaseError, true)
      }
      assert.equal(res3[2]?.kind, 'aborted')

      // Large 40-item batch exercising periodic Flush + concurrent read/write
      const largeBatch: { readonly sql: string }[] = []
      for (let i = 0; i < 40; i++) {
        largeBatch.push({ sql: `BATCH_${i}` })
      }
      const res40 = await client.pipeline(largeBatch)
      assert.equal(res40.length, 40)
      for (let i = 0; i < 40; i++) {
        const item = res40[i]
        assert.equal(item?.kind, 'ok')
        if (item?.kind === 'ok') {
          assert.equal(item.result.rows[0]?.get('tag'), `BATCH_${i}`)
        }
      }
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('rejects pre-aborted AbortSignal with 0 bytes written and sends out-of-band CancelRequest keeping connection alive', async () => {
    const EXPECTED_PID = 54321
    const EXPECTED_SECRET = 987654
    let mainSocketBytesAfterReady = 0
    let cancelReceived: { readonly pid: number; readonly secret: number } | undefined = undefined
    let activeSlowSocket: Socket | undefined = undefined

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      let readySent = false

      sock.on('data', (chunk) => {
        if (readySent) {
          mainSocketBytesAfterReady += chunk.length
        }
        reader.push(chunk)
        const first = reader.readStartupOrCancel()
        if (first !== null) {
          if (first.kind === 'cancel') {
            cancelReceived = { pid: first.pid, secret: first.secret }
            sock.end()
            if (activeSlowSocket !== undefined) {
              const targetSock = activeSlowSocket
              activeSlowSocket = undefined
              targetSock.write(
                concatChunks([
                  msgDiagnostic('E', [
                    ['V', 'ERROR'],
                    ['C', '57014'],
                    ['M', 'canceling statement due to user request'],
                  ]),
                  msgReadyForQuery('I'),
                ]),
              )
            }
            return
          }
          readySent = true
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
            const parsed = parseParsePayload(msg.payload)
            if (parsed.sql === 'SLOW QUERY') {
              activeSlowSocket = sock
            } else {
              sock.write(msgParseComplete())
            }
          } else if (msg.tag === 'D') {
            if (activeSlowSocket !== sock) {
              sock.write(
                concatChunks([
                  msgParameterDescription([]),
                  msgRowDescription([{ name: 'ok', typeOid: OID_INT4, format: 0 }]),
                ]),
              )
            }
          } else if (msg.tag === 'B') {
            if (activeSlowSocket !== sock) {
              sock.write(msgBindComplete())
            }
          } else if (msg.tag === 'E') {
            if (activeSlowSocket !== sock) {
              sock.write(
                concatChunks([msgDataRow([utf8('1')]), msgCommandComplete('SELECT 1')]),
              )
            }
          } else if (msg.tag === 'S') {
            if (activeSlowSocket !== sock) {
              sock.write(msgReadyForQuery('I'))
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
      // 1. Pre-aborted signal -> 3004 with ZERO bytes written!
      const preAborted = new AbortController()
      preAborted.abort()
      await assert.rejects(
        () => client.query('SHOULD NOT SEND', [], { signal: preAborted.signal }),
        (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_CANCELED,
      )
      assert.equal(mainSocketBytesAfterReady, 0)

      // 2. Mid-query abort -> out-of-band CancelRequest(54321, 987654), server replies 57014 + ReadyForQuery
      const midAbort = new AbortController()
      const slowPromise = client.query('SLOW QUERY', [], { signal: midAbort.signal })
      setTimeout(() => midAbort.abort(), 20)
      await assert.rejects(
        () => slowPromise,
        (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_CANCELED,
      )
      assert.deepEqual(cancelReceived, { pid: EXPECTED_PID, secret: EXPECTED_SECRET })

      // 3. Main connection is STILL alive and reusable!
      const followUp = await client.query('SELECT 1 AS ok')
      assert.equal(followUp.rows[0]?.get('ok'), 1)
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('supports explicit 2-RTT prepare() and multi-statement simple()', async () => {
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
          } else if (msg.tag === 'D') {
            sock.write(
              concatChunks([
                msgParameterDescription([OID_INT4]),
                msgRowDescription([{ name: 'doubled', typeOid: OID_INT4, format: 0 }]),
              ]),
            )
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            sock.write(
              concatChunks([msgDataRow([int4Bin(84)]), msgCommandComplete('SELECT 1')]),
            )
          } else if (msg.tag === 'C') {
            sock.write(msgCloseComplete())
          } else if (msg.tag === 'S') {
            sock.write(msgReadyForQuery('I'))
          } else if (msg.tag === 'Q') {
            sock.write(
              concatChunks([
                msgRowDescription([{ name: 'a', typeOid: OID_INT4, format: 0 }]),
                msgDataRow([utf8('1')]),
                msgCommandComplete('SELECT 1'),
                msgRowDescription([{ name: 'b', typeOid: OID_TEXT, format: 0 }]),
                msgDataRow([utf8('two')]),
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

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
    })

    try {
      const stmt = await client.prepare('SELECT $1 * 2 AS doubled')
      assert.equal(stmt.paramOids[0], OID_INT4)
      const res = await stmt.execute([42])
      assert.equal(res.rows[0]?.get('doubled'), 84)
      await stmt.close()

      const simpleRes = await client.simple('SELECT 1 AS a; SELECT \'two\' AS b')
      assert.equal(simpleRes.length, 2)
      assert.equal(simpleRes[0]?.rows[0]?.get('a'), 1)
      assert.equal(simpleRes[1]?.rows[0]?.get('b'), 'two')
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('keeps wire protocol synchronized after row decode overflow (2004) in query (miss+hit), simple, pipeline, and prepare().execute()', async () => {
    const OVERFLOW_VAL = 9007199254740993n
    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      const statements = new Map<string, string>()
      let boundStmt = ''
      let boundResultFormats: readonly number[] = [0]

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
            const parsed = parseParsePayload(msg.payload)
            statements.set(parsed.stmt, parsed.sql)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            const stmtName = readCStringAt(msg.payload, 1).value
            const sql = statements.get(stmtName) ?? ''
            if (sql === 'OVERFLOW') {
              sock.write(
                concatChunks([
                  msgParameterDescription([]),
                  msgRowDescription([{ name: 'big', typeOid: OID_INT8, format: 0 }]),
                ]),
              )
            } else {
              sock.write(
                concatChunks([
                  msgParameterDescription([]),
                  msgRowDescription([{ name: 'ok', typeOid: OID_INT4, format: 0 }]),
                ]),
              )
            }
          } else if (msg.tag === 'B') {
            const bound = parseBindPayload(msg.payload)
            boundStmt = bound.stmt
            boundResultFormats = bound.resultFormats
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            const sql = statements.get(boundStmt) ?? ''
            const fmt0 = boundResultFormats[0] ?? 0
            if (sql === 'OVERFLOW') {
              const col = fmt0 === 1 ? int8Bin(OVERFLOW_VAL) : utf8(OVERFLOW_VAL.toString())
              sock.write(
                concatChunks([
                  msgDataRow([col]),
                  msgDataRow([col]),
                  msgCommandComplete('SELECT 2'),
                ]),
              )
            } else {
              const col = fmt0 === 1 ? int4Bin(1) : utf8('1')
              sock.write(concatChunks([msgDataRow([col]), msgCommandComplete('SELECT 1')]))
            }
          } else if (msg.tag === 'Q') {
            const sql = readCStringAt(msg.payload, 0).value
            if (sql === 'OVERFLOW') {
              sock.write(
                concatChunks([
                  msgRowDescription([{ name: 'big', typeOid: OID_INT8, format: 0 }]),
                  msgDataRow([utf8(OVERFLOW_VAL.toString())]),
                  msgDataRow([utf8(OVERFLOW_VAL.toString())]),
                  msgCommandComplete('SELECT 2'),
                  msgReadyForQuery('I'),
                ]),
              )
            } else {
              sock.write(
                concatChunks([
                  msgRowDescription([{ name: 'ok', typeOid: OID_INT4, format: 0 }]),
                  msgDataRow([utf8('1')]),
                  msgCommandComplete('SELECT 1'),
                  msgReadyForQuery('I'),
                ]),
              )
            }
          } else if (msg.tag === 'C') {
            sock.write(msgCloseComplete())
          } else if (msg.tag === 'S') {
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
      int8AsNumber: true,
    })

    try {
      // 1. query() cache miss -> 2004, followed immediately by healthy SELECT 1
      await assert.rejects(
        () => client.query('OVERFLOW'),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_INT8_OVERFLOW,
      )
      assert.equal((await client.query('SELECT 1')).rows[0]?.get('ok'), 1)

      // 2. query() cache hit (binary int8 decode) -> 2004, followed by healthy SELECT 1
      await assert.rejects(
        () => client.query('OVERFLOW'),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_INT8_OVERFLOW,
      )
      assert.equal((await client.query('SELECT 1')).rows[0]?.get('ok'), 1)

      // 3. simple() -> 2004, followed by healthy SELECT 1
      await assert.rejects(
        () => client.simple('OVERFLOW'),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_INT8_OVERFLOW,
      )
      assert.equal((await client.query('SELECT 1')).rows[0]?.get('ok'), 1)

      // 4. pipeline() -> item 0 reports err(2004), item 1 still succeeds, followed by SELECT 1
      const piped = await client.pipeline([{ sql: 'OVERFLOW' }, { sql: 'SELECT 1' }])
      assert.equal(piped.length, 2)
      assert.equal(piped[0]?.kind, 'err')
      if (piped[0]?.kind === 'err') {
        assert.equal(piped[0].error.code, PG_ERR_INT8_OVERFLOW)
      }
      assert.equal(piped[1]?.kind, 'ok')
      if (piped[1]?.kind === 'ok') {
        assert.equal(piped[1].result.rows[0]?.get('ok'), 1)
      }
      assert.equal((await client.query('SELECT 1')).rows[0]?.get('ok'), 1)

      // 5. prepare().execute() -> 2004, followed by healthy SELECT 1
      const stmt = await client.prepare('OVERFLOW')
      try {
        await assert.rejects(
          () => stmt.execute(),
          (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_INT8_OVERFLOW,
        )
      } finally {
        await stmt.close()
      }
      assert.equal((await client.query('SELECT 1')).rows[0]?.get('ok'), 1)
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('evicts poisoned cached statement on 0A000 inside a transaction so next idle execution reparses with a new name', async () => {
    const parsedNames: string[] = []
    const closedNames: string[] = []
    let txStatus: PgTxStatus = 'I'
    let failNextBind = false

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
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
          } else if (msg.tag === 'Q') {
            const sql = readCStringAt(msg.payload, 0).value
            if (sql === 'BEGIN') txStatus = 'T'
            if (sql === 'ROLLBACK') txStatus = 'I'
            sock.write(concatChunks([msgCommandComplete(sql), msgReadyForQuery(txStatus)]))
          } else if (msg.tag === 'C') {
            closedNames.push(readCStringAt(msg.payload, 1).value)
            sock.write(msgCloseComplete())
          } else if (msg.tag === 'P') {
            const parsed = parseParsePayload(msg.payload)
            parsedNames.push(parsed.stmt)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([{ name: 'v', typeOid: OID_INT4, format: 0 }]),
              ]),
            )
          } else if (msg.tag === 'B') {
            if (failNextBind) {
              failNextBind = false
              inError = true
              txStatus = 'E'
              sock.write(
                msgDiagnostic('E', [
                  ['V', 'ERROR'],
                  ['C', '0A000'],
                  ['M', 'cached plan must not change result type'],
                  ['R', 'RevalidateCachedQuery'],
                ]),
              )
            } else {
              sock.write(msgBindComplete())
            }
          } else if (msg.tag === 'E') {
            sock.write(concatChunks([msgDataRow([utf8('7')]), msgCommandComplete('SELECT 1')]))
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
      // Populate cache
      await client.query('SELECT v FROM items')
      assert.equal(parsedNames.length, 1)
      const firstStmtName = parsedNames[0]

      // Enter transaction and trigger 0A000 on cache hit
      await client.simple('BEGIN')
      failNextBind = true
      await assert.rejects(
        () => client.query('SELECT v FROM items'),
        (err: unknown) =>
          err instanceof PgDatabaseError && err.code === PG_ERR_CACHED_PLAN_INVALIDATED,
      )
      assert.equal(client.txStatus, 'E')
      assert.equal(parsedNames.length, 1) // Must NOT have auto-retried inside tx

      // Roll back to idle and re-run -> must reparse with a brand new statement name and close the old one
      await client.simple('ROLLBACK')
      assert.equal(client.txStatus, 'I')
      const res = await client.query('SELECT v FROM items')
      assert.equal(res.rows[0]?.get('v'), 7)
      assert.equal(parsedNames.length, 2)
      assert.notEqual(parsedNames[1], firstStmtName)
      assert.deepEqual(closedNames, [firstStmtName])
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('rejects queries queued after close() with PG_ERR_CLOSED (1005) while in-flight query finishes cleanly', async () => {
    let onExecuteReceived: (() => void) | undefined = undefined
    const executeReceived = new Promise<void>((resolve) => {
      onExecuteReceived = resolve
    })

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
          } else if (msg.tag === 'D') {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([{ name: 'v', typeOid: OID_INT4, format: 0 }]),
              ]),
            )
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            if (onExecuteReceived !== undefined) {
              const notify = onExecuteReceived
              onExecuteReceived = undefined
              notify()
            }
            setTimeout(() => {
              sock.write(
                concatChunks([
                  msgDataRow([utf8('123')]),
                  msgCommandComplete('SELECT 1'),
                  msgReadyForQuery('I'),
                ]),
              )
            }, 30)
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
      const inFlight = client.query('SELECT 123 AS v')
      await executeReceived
      const closing = client.close()

      await assert.rejects(
        () => client.query('SELECT 456'),
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_CLOSED,
      )

      const res = await inFlight
      assert.equal(res.rows[0]?.get('v'), 123)
      await closing
      assert.equal(client.isClosed, true)
    } finally {
      await server.close()
    }
  })

  it('preserves pending Close(S) frames after LRU eviction when encodeParam throws PG_ERR_MALFORMED_VALUE (2002)', async () => {
    const closedStatements: string[] = []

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
          if (msg.tag === 'C') {
            closedStatements.push(readCStringAt(msg.payload, 1).value)
            sock.write(msgCloseComplete())
          } else if (msg.tag === 'P') {
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([{ name: 'v', typeOid: OID_INT4, format: 0 }]),
              ]),
            )
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            sock.write(concatChunks([msgDataRow([utf8('1')]), msgCommandComplete('SELECT 1')]))
          } else if (msg.tag === 'S') {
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
      preparedStatements: { kind: 'lru', max: 1 },
    })

    try {
      // Populate cache with _hpg_1, then evict _hpg_1 into pendingCloseStatements
      await client.query('SELECT 1')
      await client.query('SELECT 2')
      assert.deepEqual(closedStatements, [])

      // Failing encodeParam (NUL byte in text param) must throw 2002 without losing pending Close
      await assert.rejects(
        () => client.query('SELECT $1', ['bad\0value']),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
      )
      assert.deepEqual(closedStatements, [])

      // Next valid query still flushes the evicted Close('S', '_hpg_1') frame on the wire
      await client.query('SELECT 3')
      assert.deepEqual(closedStatements, ['_hpg_1'])
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('rejects non-SASL auth (trust, cleartext, MD5) when channelBinding is require (1004)', async () => {
    const modes: readonly ('trust' | 'cleartext' | 'md5')[] = ['trust', 'cleartext', 'md5']
    for (let i = 0; i < modes.length; i++) {
      const mode = modes[i]
      if (mode === undefined) continue
      const server = await startMockPgServer((sock) => {
        const reader = new FrontendFrameReader()
        sock.on('data', (chunk) => {
          reader.push(chunk)
          const startup = reader.readStartupOrCancel()
          if (startup !== null && startup.kind === 'startup') {
            if (mode === 'trust') {
              sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
            } else if (mode === 'cleartext') {
              sock.write(msgAuthCleartext())
            } else {
              sock.write(msgAuthMd5(new Uint8Array([1, 2, 3, 4])))
            }
          }
        })
      })

      const client = new PgClient({
        host: '127.0.0.1',
        port: server.port,
        user: 'alice',
        password: 'pw',
        database: 'mydb',
        ssl: { mode: 'disable' },
        channelBinding: 'require',
        allowCleartextOverPlaintext: true,
      })

      try {
        await assert.rejects(
          () => client.connect(),
          (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_AUTH_FAILED,
        )
      } finally {
        client.destroy()
        await server.close()
      }
    }
  })

  it('refreshes cached resultFormats and columnCodecs when a custom codec is registered after warmup', async () => {
    const CUSTOM_OID = 99887
    const bindCalls: ParsedBind[] = []

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      let lastResultFormats: readonly number[] = [0]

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
          } else if (msg.tag === 'D') {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([{ name: 'c', typeOid: CUSTOM_OID, format: 0 }]),
              ]),
            )
          } else if (msg.tag === 'B') {
            const bound = parseBindPayload(msg.payload)
            bindCalls.push(bound)
            lastResultFormats = bound.resultFormats
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            const fmt0 = lastResultFormats[0] ?? 0
            const cell = fmt0 === 1 ? new Uint8Array([0xde, 0xad]) : utf8('raw-text')
            sock.write(concatChunks([msgDataRow([cell]), msgCommandComplete('SELECT 1')]))
          } else if (msg.tag === 'C') {
            sock.write(msgCloseComplete())
          } else if (msg.tag === 'S') {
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

    try {
      // 1. Warm up LRU cache and explicit prepared statement before custom codec exists
      const r1 = await client.query('SELECT c FROM custom_tbl')
      assert.equal(r1.rows[0]?.get('c'), 'raw-text')
      const r2 = await client.query('SELECT c FROM custom_tbl')
      assert.equal(r2.rows[0]?.get('c'), 'raw-text')
      assert.deepEqual(bindCalls[1]?.resultFormats, [0])

      const stmt = await client.prepare('SELECT c FROM custom_tbl')
      const s1 = await stmt.execute()
      assert.equal(s1.rows[0]?.get('c'), 'raw-text')

      // 2. Register a custom codec with binary decoder AFTER warmup
      client.registry.register({
        oid: CUSTOM_OID,
        decodeText: (t) => `txt:${t}`,
        decodeBinary: (b) => `bin:${b[0]?.toString(16)}:${b[1]?.toString(16)}`,
      })

      // 3. Cached query hit and PreparedStatement.execute() both refresh resultFormats=[1] & columnCodecs
      const r3 = await client.query('SELECT c FROM custom_tbl')
      assert.equal(r3.rows[0]?.get('c'), 'bin:de:ad')
      assert.deepEqual(bindCalls[3]?.resultFormats, [1])

      const s2 = await stmt.execute()
      assert.equal(s2.rows[0]?.get('c'), 'bin:de:ad')
      assert.deepEqual(bindCalls[4]?.resultFormats, [1])
      await stmt.close()
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('invalidates cached.paramKey and retries after a getFast parameterized cache hit receives 0A000', async () => {
    const parsedNames: string[] = []
    const closedNames: string[] = []
    let bindCount = 0

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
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
            sock.write(msgReadyForQuery('I'))
          } else if (inError) {
            continue
          } else if (msg.tag === 'C') {
            closedNames.push(readCStringAt(msg.payload, 1).value)
            sock.write(msgCloseComplete())
          } else if (msg.tag === 'P') {
            parsedNames.push(parseParsePayload(msg.payload).stmt)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            sock.write(
              concatChunks([
                msgParameterDescription([OID_INT4]),
                msgRowDescription([{ name: 'v', typeOid: OID_INT4, format: 0 }]),
              ]),
            )
          } else if (msg.tag === 'B') {
            bindCount += 1
            if (bindCount === 2) {
              inError = true
              sock.write(
                msgDiagnostic('E', [
                  ['V', 'ERROR'],
                  ['C', '0A000'],
                  ['M', 'cached plan must not change result type'],
                  ['R', 'RevalidateCachedQuery'],
                ]),
              )
            } else {
              sock.write(msgBindComplete())
            }
          } else if (msg.tag === 'E') {
            sock.write(concatChunks([msgDataRow([utf8('9')]), msgCommandComplete('SELECT 1')]))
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
      // 1st call populates cache with parameterized statement
      const r1 = await client.query('SELECT v FROM t WHERE id = $1', [10])
      assert.equal(r1.rows[0]?.get('v'), 9)
      assert.equal(parsedNames.length, 1)

      // 2nd call hits getFast(), gets 0A000, deletes cached.paramKey, closes old stmt, and retries
      const r2 = await client.query('SELECT v FROM t WHERE id = $1', [10])
      assert.equal(r2.rows[0]?.get('v'), 9)
      assert.equal(bindCount, 3)
      assert.equal(parsedNames.length, 2)
      assert.deepEqual(closedNames, [parsedNames[0]])
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('preserves pendingCloseStatements when writeBindDirect throws on a cached query hit', async () => {
    const closedStatements: string[] = []

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      let lastResultFormats: readonly number[] = [0]

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'C') {
            closedStatements.push(readCStringAt(msg.payload, 1).value)
            sock.write(msgCloseComplete())
          } else if (msg.tag === 'P') {
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            sock.write(
              concatChunks([
                msgParameterDescription([OID_INT4]),
                msgRowDescription([{ name: 'v', typeOid: OID_INT4, format: 0 }]),
              ]),
            )
          } else if (msg.tag === 'B') {
            lastResultFormats = parseBindPayload(msg.payload).resultFormats
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            const col = lastResultFormats[0] === 1 ? int4Bin(1) : utf8('1')
            sock.write(concatChunks([msgDataRow([col]), msgCommandComplete('SELECT 1')]))
          } else if (msg.tag === 'S') {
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
      preparedStatements: { kind: 'lru', max: 1 },
    })

    try {
      // Populate cache with _hpg_1, then evict _hpg_1 by caching _hpg_2
      await client.query('SELECT $1::int4 AS a', [1])
      await client.query('SELECT $1::int4 AS b', [2])
      assert.deepEqual(closedStatements, [])

      // Cached hit on _hpg_2 with out-of-range int4 param throws inside writeBindDirect -> must NOT clear pendingCloseStatements
      await assert.rejects(
        () => client.query('SELECT $1::int4 AS b', [2147483648]),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
      )
      assert.deepEqual(closedStatements, [])

      // Next valid cached query flushes the preserved Close('S', '_hpg_1')
      const res = await client.query('SELECT $1::int4 AS b', [3])
      assert.equal(res.rows[0]?.get('v'), 1)
      assert.deepEqual(closedStatements, ['_hpg_1'])
    } finally {
      await client.close()
      await server.close()
    }
  })
})
