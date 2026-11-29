// HyperTS native strict conformance suite.
// Strict mode only: imports ONLY @hyperts/sys/{fs,process,net} and ../../src/index.ts.
// Zero module-level heap state/constants, zero casts, zero non-null assertions.

import { readFileSync } from '@hyperts/sys/fs'
import { createServer, type Server, type Socket } from '@hyperts/sys/net'
import { env } from '@hyperts/sys/process'
import {
  OID_BOOL,
  OID_BYTEA,
  OID_INT4,
  OID_INT8,
  OID_NUMERIC,
  OID_TEXT,
  OID_UUID,
  PG_ERR_AUTH_FAILED,
  PG_ERR_TLS_FAILED,
  PgClient,
  PgConnectionError,
  PgDatabaseError,
  PgPool,
} from '../../src/index.ts'
import type { PgFormatCode, PgValue, PipelineItem } from '../../src/index.ts'

function assertCond(cond: boolean, message: string): void {
  if (!cond) {
    throw new Error(`Assertion failed: ${message}`)
  }
}

function assertEq(actual: PgValue | undefined, expected: PgValue | undefined, label: string): void {
  if (actual !== expected) {
    throw new Error(
      `Assertion failed (${label}): expected ${String(expected)}, got ${String(actual)}`,
    )
  }
}

function readPortEnv(name: string): number | undefined {
  const raw = env[name]
  if (raw === undefined || raw.length === 0) return undefined
  let val = 0
  for (let i = 0; i < raw.length; i++) {
    const ch = raw.charCodeAt(i)
    if (ch < 48 || ch > 57) return undefined
    val = val * 10 + (ch - 48)
  }
  return val > 0 && val <= 65535 ? val : undefined
}

async function expectConnError(
  label: string,
  expectedCode: number,
  fn: () => Promise<PgClient>,
): Promise<void> {
  let caughtCode = -1
  let client: PgClient | undefined = undefined
  try {
    client = await fn()
  } catch (err) {
    if (err instanceof PgConnectionError) {
      caughtCode = err.code
    } else {
      throw new Error(`${label}: expected PgConnectionError(${expectedCode}), got ${String(err)}`)
    }
  } finally {
    if (client !== undefined) {
      await client.close()
    }
  }
  assertCond(
    caughtCode === expectedCode,
    `${label}: expected code ${expectedCode}, got ${caughtCode}`,
  )
}

// ---------------------------------------------------------------------------
// Minimal wire helpers for in-process 1-byte TCP fragmentation mock server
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

function writeI64(buf: Uint8Array, off: number, val: bigint): void {
  const v = val < 0n ? val + (1n << 64n) : val
  buf[off] = Number((v >> 56n) & 0xffn)
  buf[off + 1] = Number((v >> 48n) & 0xffn)
  buf[off + 2] = Number((v >> 40n) & 0xffn)
  buf[off + 3] = Number((v >> 32n) & 0xffn)
  buf[off + 4] = Number((v >> 24n) & 0xffn)
  buf[off + 5] = Number((v >> 16n) & 0xffn)
  buf[off + 6] = Number((v >> 8n) & 0xffn)
  buf[off + 7] = Number(v & 0xffn)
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

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i]
    if (p !== undefined) total += p.length
  }
  const out = new Uint8Array(total)
  let pos = 0
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i]
    if (p !== undefined) {
      out.set(p, pos)
      pos += p.length
    }
  }
  return out
}

type Utf8Encoder = InstanceType<typeof TextEncoder>

function cstr(enc: Utf8Encoder, s: string): Uint8Array {
  const b = enc.encode(s)
  const out = new Uint8Array(b.length + 1)
  out.set(b, 0)
  out[b.length] = 0
  return out
}

function frameMsg(tag: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(5 + payload.length)
  out[0] = tag
  writeI32(out, 1, 4 + payload.length)
  out.set(payload, 5)
  return out
}

function buildRowDescription(
  enc: Utf8Encoder,
  cols: readonly { readonly name: string; readonly oid: number; readonly fmt: PgFormatCode }[],
): Uint8Array {
  const parts: Uint8Array[] = []
  const count = new Uint8Array(2)
  writeI16(count, 0, cols.length)
  parts.push(count)
  for (let i = 0; i < cols.length; i++) {
    const c = cols[i]
    if (c === undefined) continue
    parts.push(cstr(enc, c.name))
    const meta = new Uint8Array(18)
    writeI32(meta, 0, 0)
    writeI16(meta, 4, i + 1)
    writeI32(meta, 6, c.oid)
    writeI16(meta, 10, -1)
    writeI32(meta, 12, -1)
    writeI16(meta, 16, c.fmt)
    parts.push(meta)
  }
  return frameMsg(84, concatBytes(parts))
}

function buildDataRow(cols: readonly (Uint8Array | null)[]): Uint8Array {
  const parts: Uint8Array[] = []
  const count = new Uint8Array(2)
  writeI16(count, 0, cols.length)
  parts.push(count)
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
  return frameMsg(68, concatBytes(parts))
}

function createByteWriter(sock: Socket): {
  readonly enqueue: (data: Uint8Array) => void
  readonly end: () => void
} {
  const queue: Uint8Array[] = []
  let qHead = 0
  let bytePos = 0
  let pumping = false
  let shouldEnd = false

  const pump = (): void => {
    if (sock.destroyed) {
      pumping = false
      return
    }
    while (qHead < queue.length) {
      const cur = queue[qHead]
      if (cur === undefined || bytePos >= cur.length) {
        qHead += 1
        bytePos = 0
        continue
      }
      const b = cur[bytePos] ?? 0
      bytePos += 1
      sock.write(new Uint8Array([b]), undefined, () => {})
      setImmediate(pump)
      return
    }
    queue.length = 0
    qHead = 0
    bytePos = 0
    pumping = false
    if (shouldEnd && !sock.destroyed) {
      sock.end(undefined, undefined, () => {})
    }
  }

  return {
    enqueue(data: Uint8Array): void {
      if (data.length === 0 || sock.destroyed) return
      queue.push(data)
      if (!pumping) {
        pumping = true
        setImmediate(pump)
      }
    },
    end(): void {
      shouldEnd = true
      if (!pumping && !sock.destroyed) {
        sock.end(undefined, undefined, () => {})
      }
    },
  }
}

// ---------------------------------------------------------------------------
// (a) In-process 1-byte TCP fragmentation check via @hyperts/sys/net
// ---------------------------------------------------------------------------

async function testNativeOneByteFragmentation(): Promise<void> {
  const enc = new TextEncoder()
  const sockets = new Set<Socket>()

  const cols: readonly { readonly name: string; readonly oid: number; readonly fmt: PgFormatCode }[] =
    [
      { name: 'i4', oid: OID_INT4, fmt: 0 },
      { name: 'i8', oid: OID_INT8, fmt: 0 },
      { name: 'num', oid: OID_NUMERIC, fmt: 0 },
      { name: 'txt', oid: OID_TEXT, fmt: 0 },
      { name: 'u', oid: OID_UUID, fmt: 0 },
      { name: 'b', oid: OID_BOOL, fmt: 0 },
      { name: 'bin', oid: OID_BYTEA, fmt: 0 },
      { name: 'nil', oid: OID_TEXT, fmt: 0 },
    ]

  const i4Bin = new Uint8Array(4)
  writeI32(i4Bin, 0, 123456)
  const i8Bin = new Uint8Array(8)
  writeI64(i8Bin, 0, 9007199254740993n)
  // Numeric 1234.56 => ndigits=2, weight=0, sign=0, dscale=2, digits=[1234, 5600]
  const numBin = new Uint8Array(12)
  writeI16(numBin, 0, 2)
  writeI16(numBin, 2, 0)
  writeI16(numBin, 4, 0)
  writeI16(numBin, 6, 2)
  writeI16(numBin, 8, 1234)
  writeI16(numBin, 10, 5600)
  const uuidBin = new Uint8Array([
    0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00,
  ])
  const binBytes = new Uint8Array([0, 7, 42, 255])

  const textRow: readonly (Uint8Array | null)[] = [
    enc.encode('123456'),
    enc.encode('9007199254740993'),
    enc.encode('1234.56'),
    enc.encode('native-1byte'),
    enc.encode('550e8400-e29b-41d4-a716-446655440000'),
    enc.encode('t'),
    enc.encode('\\x00072aff'),
    null,
  ]
  const binaryRow: readonly (Uint8Array | null)[] = [
    i4Bin,
    i8Bin,
    numBin,
    enc.encode('native-1byte'),
    uuidBin,
    new Uint8Array([1]),
    binBytes,
    null,
  ]

  let binaryReads = 0

  const server: Server = createServer(undefined, (sock: Socket) => {
    sock.setNoDelay(true)
    sockets.add(sock)
    sock.once('close', () => {
      sockets.delete(sock)
    })

    const writer = createByteWriter(sock)
    let buf = new Uint8Array(0)
    let started = false
    let lastResultFmt0 = 0

    sock.on('data', (chunk: Buffer | string) => {
      const incoming = typeof chunk === 'string' ? enc.encode(chunk) : chunk
      const merged = new Uint8Array(buf.length + incoming.length)
      merged.set(buf, 0)
      merged.set(incoming, buf.length)
      buf = merged

      if (!started) {
        if (buf.length < 8) return
        const startupLen = readI32(buf, 0)
        if (buf.length < startupLen) return
        buf = buf.slice(startupLen)
        started = true
        const authOk = new Uint8Array(4)
        writeI32(authOk, 0, 0)
        const keyData = new Uint8Array(8)
        writeI32(keyData, 0, 777)
        writeI32(keyData, 4, 888)
        writer.enqueue(
          concatBytes([
            frameMsg(82, authOk),
            frameMsg(75, keyData),
            frameMsg(90, new Uint8Array([73])),
          ]),
        )
      }

      while (buf.length >= 5) {
        const tag = buf[0] ?? 0
        const len = readI32(buf, 1)
        if (buf.length < 1 + len) break
        const payload = buf.slice(5, 1 + len)
        buf = buf.slice(1 + len)

        if (tag === 80) {
          // Parse -> ParseComplete
          writer.enqueue(frameMsg(49, new Uint8Array(0)))
        } else if (tag === 68) {
          // Describe -> ParameterDescription + RowDescription
          const pdesc = new Uint8Array(2)
          writeI16(pdesc, 0, 0)
          writer.enqueue(concatBytes([frameMsg(116, pdesc), buildRowDescription(enc, cols)]))
        } else if (tag === 66) {
          // Bind -> inspect first resultFormat
          const n0 = payload.indexOf(0, 0)
          const n1 = payload.indexOf(0, n0 + 1)
          let pos = n1 + 1
          const pfCount = readI16(payload, pos)
          pos += 2 + pfCount * 2
          const pCount = readI16(payload, pos)
          pos += 2
          for (let i = 0; i < pCount; i++) {
            const plen = readI32(payload, pos)
            pos += 4 + (plen > 0 ? plen : 0)
          }
          const rfCount = readI16(payload, pos)
          lastResultFmt0 = rfCount > 0 ? readI16(payload, pos + 2) : 0
          writer.enqueue(frameMsg(50, new Uint8Array(0)))
        } else if (tag === 69) {
          // Execute
          if (lastResultFmt0 === 1) {
            binaryReads += 1
            writer.enqueue(
              concatBytes([
                buildDataRow(binaryRow),
                buildDataRow(binaryRow),
                frameMsg(67, cstr(enc, 'SELECT 2')),
              ]),
            )
          } else {
            writer.enqueue(
              concatBytes([buildDataRow(textRow), frameMsg(67, cstr(enc, 'SELECT 1'))]),
            )
          }
        } else if (tag === 83) {
          // Sync -> ReadyForQuery('I')
          writer.enqueue(frameMsg(90, new Uint8Array([73])))
        } else if (tag === 88) {
          writer.end()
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
  assertCond(typeof addr === 'object' && addr !== null, 'expected TCP server AddressInfo')
  if (typeof addr !== 'object' || addr === null) return

  const client = await PgClient.connect({
    host: '127.0.0.1',
    port: addr.port,
    user: 'postgres',
    database: 'postgres',
    ssl: { mode: 'disable' },
  })

  try {
    // Run 1: cache miss (text), Run 2: cache hit (binary zero-copy)
    const rText = await client.query('SELECT native_wide')
    assertCond(rText.rows.length === 1, '1-byte frag text row count')
    const rt0 = rText.rows[0]
    assertCond(rt0 !== undefined, '1-byte frag text row present')
    if (rt0 !== undefined) {
      assertEq(rt0.get('i4'), 123456, 'frag text i4')
      assertEq(rt0.get('i8'), 9007199254740993n, 'frag text i8')
      assertEq(rt0.get('num'), '1234.56', 'frag text num')
      assertEq(rt0.get('txt'), 'native-1byte', 'frag text txt')
      assertEq(rt0.get('u'), '550e8400-e29b-41d4-a716-446655440000', 'frag text uuid')
      assertEq(rt0.get('b'), true, 'frag text bool')
      assertEq(rt0.get('nil'), null, 'frag text nil')
    }

    const rBin = await client.query('SELECT native_wide')
    assertCond(binaryReads === 1, '1-byte frag hit binary zero-copy path')
    assertCond(rBin.rows.length === 2, '1-byte frag binary row count')
    const rb1 = rBin.rows[1]
    assertCond(rb1 !== undefined, '1-byte frag binary row 1 present')
    if (rb1 !== undefined) {
      assertEq(rb1.get('i4'), 123456, 'frag bin i4')
      assertEq(rb1.get('i8'), 9007199254740993n, 'frag bin i8')
      assertEq(rb1.get('num'), '1234.56', 'frag bin num')
      assertEq(rb1.get('txt'), 'native-1byte', 'frag bin txt')
      assertEq(rb1.get('u'), '550e8400-e29b-41d4-a716-446655440000', 'frag bin uuid')
      assertEq(rb1.get('b'), true, 'frag bin bool')
      const bVal = rb1.get('bin')
      assertCond(
        bVal instanceof Uint8Array && bVal.length === 4 && bVal[0] === 0 && bVal[3] === 255,
        'frag bin bytea',
      )
      assertEq(rb1.get('nil'), null, 'frag bin nil')
    }
  } finally {
    await client.close()
    for (const s of sockets) {
      s.destroy()
    }
    await new Promise<void>((resolve) => {
      server.close(() => resolve())
    })
  }
}

// ---------------------------------------------------------------------------
// (b) Live negative TLS / SCRAM / ALPN matrix against the 4 PG 17 containers
// ---------------------------------------------------------------------------

async function testLiveNegativeTlsScramMatrix(
  tlsPort: number,
  noTlsPort: number,
  wrongHostPort: number,
  expiredPort: number,
  certDir: string,
): Promise<void> {
  const ca = readFileSync(`${certDir}/ca.crt`, 'utf8')
  const untrustedCa = readFileSync(`${certDir}/untrusted-ca.crt`, 'utf8')

  await expectConnError('verify-full vs pg-wronghost', PG_ERR_TLS_FAILED, () =>
    PgClient.connect({
      host: '127.0.0.1',
      port: wrongHostPort,
      user: 'postgres',
      password: 'hyperpg_secret',
      database: 'hyperpg_test',
      ssl: { mode: 'verify-full', ca, servername: 'localhost' },
    }),
  )

  {
    const c = await PgClient.connect({
      host: '127.0.0.1',
      port: wrongHostPort,
      user: 'postgres',
      password: 'hyperpg_secret',
      database: 'hyperpg_test',
      ssl: { mode: 'verify-ca', ca },
    })
    try {
      const r = await c.query('SELECT 1 AS ok')
      assertEq(r.rows[0]?.get('ok'), 1, 'verify-ca vs pg-wronghost')
    } finally {
      await c.close()
    }
  }

  await expectConnError('verify-ca untrusted CA', PG_ERR_TLS_FAILED, () =>
    PgClient.connect({
      host: '127.0.0.1',
      port: tlsPort,
      user: 'postgres',
      password: 'hyperpg_secret',
      database: 'hyperpg_test',
      ssl: { mode: 'verify-ca', ca: untrustedCa },
    }),
  )

  await expectConnError('verify-ca expired cert', PG_ERR_TLS_FAILED, () =>
    PgClient.connect({
      host: '127.0.0.1',
      port: expiredPort,
      user: 'postgres',
      password: 'hyperpg_secret',
      database: 'hyperpg_test',
      ssl: { mode: 'verify-ca', ca },
    }),
  )

  await expectConnError('sslmode=require vs pg-notls', PG_ERR_TLS_FAILED, () =>
    PgClient.connect({
      host: '127.0.0.1',
      port: noTlsPort,
      user: 'postgres',
      password: 'hyperpg_secret',
      database: 'hyperpg_test',
      ssl: { mode: 'require' },
    }),
  )

  {
    const c = await PgClient.connect({
      host: '127.0.0.1',
      port: noTlsPort,
      user: 'postgres',
      password: 'hyperpg_secret',
      database: 'hyperpg_test',
      ssl: { mode: 'prefer' },
    })
    try {
      const r = await c.query('SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()')
      assertEq(r.rows[0]?.get('ssl'), false, 'sslmode=prefer cleartext fallback')
    } finally {
      await c.close()
    }
  }

  {
    const c = await PgClient.connect({
      host: '127.0.0.1',
      port: tlsPort,
      user: 'postgres',
      password: 'hyperpg_secret',
      database: 'hyperpg_test',
      ssl: { mode: 'verify-full', negotiation: 'direct', ca, servername: 'localhost' },
      channelBinding: 'require',
    })
    try {
      const r = await c.query('SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()')
      assertEq(r.rows[0]?.get('ssl'), true, 'direct ALPN active')
    } finally {
      await c.close()
    }
  }

  await expectConnError('direct ALPN vs pg-notls', PG_ERR_TLS_FAILED, () =>
    PgClient.connect({
      host: '127.0.0.1',
      port: noTlsPort,
      user: 'postgres',
      password: 'hyperpg_secret',
      database: 'hyperpg_test',
      ssl: { mode: 'require', negotiation: 'direct' },
    }),
  )

  await expectConnError('channelBinding=require plaintext', PG_ERR_AUTH_FAILED, () =>
    PgClient.connect({
      host: '127.0.0.1',
      port: noTlsPort,
      user: 'postgres',
      password: 'hyperpg_secret',
      database: 'hyperpg_test',
      ssl: { mode: 'disable' },
      channelBinding: 'require',
    }),
  )

  await expectConnError('channelBinding=require md5', PG_ERR_AUTH_FAILED, () =>
    PgClient.connect({
      host: '127.0.0.1',
      port: tlsPort,
      user: 'pgmd5',
      password: 'md5_secret',
      database: 'hyperpg_test',
      ssl: { mode: 'verify-ca', ca },
      channelBinding: 'require',
    }),
  )

  await expectConnError('channelBinding=require trust', PG_ERR_AUTH_FAILED, () =>
    PgClient.connect({
      host: '127.0.0.1',
      port: tlsPort,
      user: 'pgtrust',
      database: 'hyperpg_test',
      ssl: { mode: 'verify-ca', ca },
      channelBinding: 'require',
    }),
  )
}

// ---------------------------------------------------------------------------
// (c) Live 1,000-row wide binary zero-copy decode + libpq_pipeline error recovery
// ---------------------------------------------------------------------------

async function testLiveWideBinaryAndPipeline(tlsPort: number, certDir: string): Promise<void> {
  const ca = readFileSync(`${certDir}/ca.crt`, 'utf8')
  const client = await PgClient.connect({
    host: '127.0.0.1',
    port: tlsPort,
    user: 'postgres',
    password: 'hyperpg_secret',
    database: 'hyperpg_test',
    ssl: { mode: 'verify-full', ca, servername: 'localhost' },
    channelBinding: 'require',
  })

  try {
    const wideSql =
      "SELECT g::int4 AS i4, (g::int8 + 9007199254740000) AS i8, (g::numeric + 0.25) AS num, ('row_' || g::text) AS txt, (g % 2 = 0) AS b FROM generate_series(1, $1::int4) AS g"
    // Warm prepared statement cache (text), then read 1,000 rows via binary zero-copy path
    const warm = await client.query(wideSql, [1])
    assertCond(warm.rows.length === 1, 'wide binary warmup 1 row')

    const wide = await client.query(wideSql, [1000])
    assertCond(wide.rows.length === 1000, 'wide binary 1000 rows')
    assertEq(wide.rows[0]?.get('i4'), 1, 'row 0 i4')
    assertEq(wide.rows[0]?.get('i8'), 9007199254740001n, 'row 0 i8')
    assertEq(wide.rows[0]?.get('num'), '1.25', 'row 0 num')
    assertEq(wide.rows[0]?.get('txt'), 'row_1', 'row 0 txt')
    assertEq(wide.rows[0]?.get('b'), false, 'row 0 b')

    assertEq(wide.rows[999]?.get('i4'), 1000, 'row 999 i4')
    assertEq(wide.rows[999]?.get('i8'), 9007199254741000n, 'row 999 i8')
    assertEq(wide.rows[999]?.get('num'), '1000.25', 'row 999 num')
    assertEq(wide.rows[999]?.get('txt'), 'row_1000', 'row 999 txt')
    assertEq(wide.rows[999]?.get('b'), true, 'row 999 b')

    // libpq_pipeline mid-pipeline error recovery
    const items: readonly PipelineItem[] = [
      { sql: 'SELECT 1 AS a' },
      { sql: 'SELECT 1 / 0 AS boom' },
      { sql: 'SELECT 2 AS b' },
    ]
    const pipeRes = await client.pipeline(items)
    assertCond(pipeRes.length === 3, 'pipeline length 3')
    const p0 = pipeRes[0]
    const p1 = pipeRes[1]
    const p2 = pipeRes[2]
    assertCond(p0 !== undefined && p0.kind === 'ok', 'pipeline item 0 ok')
    let p1DivZero = false
    if (p1 !== undefined && p1.kind === 'err') {
      const p1Err = p1.error
      if (p1Err instanceof PgDatabaseError && p1Err.sqlState === '22012') {
        p1DivZero = true
      }
    }
    assertCond(p1DivZero, 'pipeline item 1 div-by-zero err')
    assertCond(p2 !== undefined && p2.kind === 'aborted', 'pipeline item 2 aborted')

    const recovered = await client.query('SELECT 99 AS ok')
    assertEq(recovered.rows[0]?.get('ok'), 99, 'recovered after mid-pipeline error')
  } finally {
    await client.close()
  }
}

// ---------------------------------------------------------------------------
// (d) Live PgBouncer 30-concurrent-query + transaction/savepoint test
// ---------------------------------------------------------------------------

async function testLivePgBouncer(pgbouncerPort: number): Promise<void> {
  const pool = new PgPool({
    host: '127.0.0.1',
    port: pgbouncerPort,
    user: 'postgres',
    password: 'hyperpg_secret',
    database: 'hyperpg_test',
    pgbouncerMode: true,
    max: 6,
    ssl: { mode: 'disable' },
  })
  const tableName = `t10_native_pgb_${Date.now()}`

  try {
    const concurrent: Promise<number>[] = []
    for (let i = 1; i <= 30; i++) {
      const n = i
      concurrent.push(
        pool.query('SELECT ($1::int4 + 100) AS v', [n]).then((r) => {
          const val = r.rows[0]?.get('v')
          return typeof val === 'number' ? val : -1
        }),
      )
    }
    const vals = await Promise.all(concurrent)
    for (let i = 0; i < 30; i++) {
      assertCond(vals[i] === i + 101, `pgbouncer concurrent query ${i + 1}`)
    }

    await pool.simple(`CREATE TABLE ${tableName} (id int4 PRIMARY KEY, v text NOT NULL)`)
    await pool.transaction(async (tx) => {
      await tx.query(`INSERT INTO ${tableName} VALUES ($1, $2)`, [1, 'committed'])
      await tx.savepoint(async (sp) => {
        await sp.query(`INSERT INTO ${tableName} VALUES ($1, $2)`, [2, 'sp-ok'])
      })
      let rolledBack = false
      try {
        await tx.savepoint(async (sp) => {
          await sp.query(`INSERT INTO ${tableName} VALUES ($1, $2)`, [3, 'sp-abort'])
          throw new Error('rollback-sp')
        })
      } catch {
        rolledBack = true
      }
      assertCond(rolledBack, 'pgbouncer savepoint rollback')
    })

    const countRes = await pool.query(`SELECT count(*)::int4 AS cnt FROM ${tableName}`)
    assertEq(countRes.rows[0]?.get('cnt'), 2, 'pgbouncer tx + savepoint count')
  } finally {
    try {
      await pool.simple(`DROP TABLE IF EXISTS ${tableName}`)
    } catch {
      // Ignore cleanup errors
    }
    await pool.close()
  }
}

async function main(): Promise<void> {
  await testNativeOneByteFragmentation()

  const tlsPort = readPortEnv('CONF_PG_TLS_PORT')
  const noTlsPort = readPortEnv('CONF_PG_NOTLS_PORT')
  const wrongHostPort = readPortEnv('CONF_PG_WRONGHOST_PORT')
  const expiredPort = readPortEnv('CONF_PG_EXPIRED_PORT')
  const pgbouncerPort = readPortEnv('CONF_PGBOUNCER_PORT')
  const certDir = env['CONF_CERT_DIR']

  if (
    tlsPort !== undefined &&
    noTlsPort !== undefined &&
    wrongHostPort !== undefined &&
    expiredPort !== undefined &&
    certDir !== undefined &&
    certDir.length > 0
  ) {
    await testLiveNegativeTlsScramMatrix(tlsPort, noTlsPort, wrongHostPort, expiredPort, certDir)
    await testLiveWideBinaryAndPipeline(tlsPort, certDir)
  }

  if (pgbouncerPort !== undefined) {
    await testLivePgBouncer(pgbouncerPort)
  }

  console.log('HYPER_PG_NATIVE_CONFORMANCE_OK')
}

await main()
