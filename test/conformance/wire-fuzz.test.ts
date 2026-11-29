// Adversarial wire-protocol fuzzing, 1-byte TCP fragmentation, framing-vs-decode
// error boundary, and malformed binary codec conformance tests.

import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { hmacSha256, pbkdf2Sha256, toBase64 } from '../../src/auth/crypto-primitives.ts'
import {
  OID_BOOL,
  OID_BYTEA,
  OID_INT4,
  OID_INT8,
  OID_NUMERIC,
  OID_TEXT,
  OID_TIMESTAMPTZ,
  OID_UUID,
  PG_ERR_INVALID_MESSAGE,
  PG_ERR_MALFORMED_VALUE,
  PG_ERR_MAX_MESSAGE_SIZE,
  PgClient,
  PgProtocolError,
  copyOut,
  runTransaction,
} from '../../src/index.ts'
import type { NotificationEvent, PgDiagnosticFields } from '../../src/index.ts'
import {
  INT64_MAX,
  US_PER_DAY,
  decodeArrayBinary,
  decodeBoolBinary,
  decodeDateBinary,
  decodeFloat4Binary,
  decodeFloat8Binary,
  decodeInetBinary,
  decodeInt2Binary,
  decodeInt4Binary,
  decodeInt8Binary,
  decodeIntervalBinary,
  decodeJsonbBinary,
  decodeNumericBinary,
  decodeTimeBinary,
  decodeTimestampBinary,
  decodeTimestamptzBinary,
  decodeTimetzBinary,
  decodeUuidBinary,
  encodeBoolBinary,
  encodeByteaBinary,
  encodeInt4Binary,
  encodeInt8Binary,
  encodeNumericBinary,
  encodeTextBinary,
  encodeTimestamptzBinary,
  encodeUuidBinary,
} from '../../src/types/binary.ts'
import { WireDecoder, scanDataRowInPlace } from '../../src/wire/decoder.ts'
import { concatChunks } from '../../src/wire/encoder.ts'
import {
  FrontendFrameReader,
  type MockColumnSpec,
  createByteByByteWriter,
  cstr,
  decodeUtf8,
  frame,
  msgAuthOk,
  msgAuthSasl,
  msgAuthSaslContinue,
  msgAuthSaslFinal,
  msgBackendKeyData,
  msgBindComplete,
  msgCloseComplete,
  msgCommandComplete,
  msgCopyData,
  msgCopyDone,
  msgCopyOutResponse,
  msgDataRow,
  msgDiagnostic,
  msgNoData,
  msgNotification,
  msgParameterDescription,
  msgParameterStatus,
  msgParseComplete,
  msgPortalSuspended,
  msgReadyForQuery,
  msgRowDescription,
  parseBindPayload,
  parseExecutePayload,
  parseParsePayload,
  readCStringAt,
  readI32,
  startMockPgServer,
  utf8,
  writeI16,
  writeI32,
} from './mock-pg.ts'

function isProtocolError(code: number): (err: unknown) => boolean {
  return (err: unknown): boolean => err instanceof PgProtocolError && err.code === code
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

function rawFrameWithLen(tag: number, declaredLen: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(5 + payload.length)
  out[0] = tag
  writeI32(out, 1, declaredLen)
  out.set(payload, 5)
  return out
}

describe('1-byte TCP fragmentation conformance', () => {
  it('handles SCRAM-SHA-256, wide text/binary rows, simple, pipeline, PgCursor, copyOut, and async notices/notifications at 1 byte per write', async () => {
    const password = 'frag-secret-password'
    const salt = new Uint8Array([11, 22, 33, 44, 55, 66, 77, 88, 99, 100, 111, 122])
    const iterations = 4096

    const wideSql = 'SELECT wide_row'
    const wideCols: readonly MockColumnSpec[] = [
      { name: 'i4', typeOid: OID_INT4, format: 0 },
      { name: 'i8', typeOid: OID_INT8, format: 0 },
      { name: 'num', typeOid: OID_NUMERIC, format: 0 },
      { name: 'txt', typeOid: OID_TEXT, format: 0 },
      { name: 'u', typeOid: OID_UUID, format: 0 },
      { name: 'ts', typeOid: OID_TIMESTAMPTZ, format: 0 },
      { name: 'b', typeOid: OID_BOOL, format: 0 },
      { name: 'bin', typeOid: OID_BYTEA, format: 0 },
      { name: 'nil', typeOid: OID_TEXT, format: 0 },
    ]
    const tsDate0 = new Date('2026-06-15T12:34:56.789Z')
    const tsDate1 = new Date('2000-01-01T00:00:00.000Z')
    const uuid0 = '550e8400-e29b-41d4-a716-446655440000'
    const uuid1 = '00000000-0000-0000-0000-000000000001'
    const bin0 = new Uint8Array([0, 1, 127, 255])

    const wideTextRow0: readonly (Uint8Array | null)[] = [
      utf8('42'),
      utf8('9007199254740993'),
      utf8('12345678901234567890.54321'),
      utf8('hello-1byte-frag'),
      utf8(uuid0),
      utf8('2026-06-15 12:34:56.789+00'),
      utf8('t'),
      utf8('\\x00017fff'),
      null,
    ]
    const wideBinRow0: readonly (Uint8Array | null)[] = [
      encodeInt4Binary(42),
      encodeInt8Binary(9007199254740993n),
      encodeNumericBinary('12345678901234567890.54321'),
      encodeTextBinary('hello-1byte-frag'),
      encodeUuidBinary(uuid0),
      encodeTimestamptzBinary(tsDate0),
      encodeBoolBinary(true),
      encodeByteaBinary(bin0),
      null,
    ]
    const wideBinRow1: readonly (Uint8Array | null)[] = [
      encodeInt4Binary(-7),
      encodeInt8Binary(-9007199254740993n),
      encodeNumericBinary('-0.0005'),
      encodeTextBinary(''),
      encodeUuidBinary(uuid1),
      encodeTimestamptzBinary(tsDate1),
      encodeBoolBinary(false),
      encodeByteaBinary(new Uint8Array(0)),
      null,
    ]

    let binaryHitsSeen = 0

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      const writer = createByteByByteWriter(sock)
      let clientFirstBare = ''
      let serverFirst = ''
      const stmtSql = new Map<string, string>()
      const portalSql = new Map<string, string>()
      const portalFormats = new Map<string, readonly number[]>()
      const cursorOffsets = new Map<string, number>()
      let txStatus: 'I' | 'T' = 'I'

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          writer.enqueue(msgAuthSasl(['SCRAM-SHA-256']))
        }

        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break

          if (msg.tag === 'p') {
            if (clientFirstBare === '') {
              const mech = readCStringAt(msg.payload, 0)
              const respLen = readI32(msg.payload, mech.next)
              const clientFirst = decodeUtf8(
                msg.payload.subarray(mech.next + 4, mech.next + 4 + respLen),
              )
              const comma2 = clientFirst.indexOf(',,')
              clientFirstBare = clientFirst.slice(comma2 + 2)
              const rIdx = clientFirstBare.indexOf('r=')
              const cNonce = clientFirstBare.slice(rIdx + 2)
              serverFirst = `r=${cNonce}FragNonce99,s=${toBase64(salt)},i=${iterations}`
              writer.enqueue(msgAuthSaslContinue(serverFirst))
            } else {
              const clientFinal = decodeUtf8(msg.payload)
              const pIdx = clientFinal.lastIndexOf(',p=')
              const clientFinalWithoutProof = clientFinal.slice(0, pIdx)
              const saltedPassword = pbkdf2Sha256(utf8(password), salt, iterations)
              const serverKey = hmacSha256(saltedPassword, utf8('Server Key'))
              const authMsg = utf8(`${clientFirstBare},${serverFirst},${clientFinalWithoutProof}`)
              const serverSig = hmacSha256(serverKey, authMsg)
              writer.enqueue(
                concatChunks([
                  msgAuthSaslFinal(`v=${toBase64(serverSig)}`),
                  msgAuthOk(),
                  msgParameterStatus('server_version', '17.2'),
                  msgParameterStatus('client_encoding', 'UTF8'),
                  msgBackendKeyData(2468, 13579),
                  msgDiagnostic('N', [
                    ['V', 'NOTICE'],
                    ['C', '00000'],
                    ['M', 'startup-frag-notice'],
                  ]),
                  msgNotification(2468, 'frag_chan', 'startup-notify'),
                  msgReadyForQuery('I'),
                ]),
              )
            }
          } else if (msg.tag === 'Q') {
            const sql = readCStringAt(msg.payload, 0).value
            if (sql === 'BEGIN') {
              txStatus = 'T'
              writer.enqueue(concatChunks([msgCommandComplete('BEGIN'), msgReadyForQuery('T')]))
            } else if (sql === 'COMMIT') {
              txStatus = 'I'
              writer.enqueue(concatChunks([msgCommandComplete('COMMIT'), msgReadyForQuery('I')]))
            } else {
              writer.enqueue(
                concatChunks([
                  msgRowDescription([{ name: 'a', typeOid: OID_INT4, format: 0 }]),
                  msgDataRow([utf8('1')]),
                  msgCommandComplete('SELECT 1'),
                  msgRowDescription([{ name: 'b', typeOid: OID_TEXT, format: 0 }]),
                  msgDataRow([utf8('two')]),
                  msgCommandComplete('SELECT 1'),
                  msgReadyForQuery(txStatus),
                ]),
              )
            }
          } else if (msg.tag === 'P') {
            const parsed = parseParsePayload(msg.payload)
            stmtSql.set(parsed.stmt, parsed.sql)
            writer.enqueue(msgParseComplete())
          } else if (msg.tag === 'D') {
            const kind = String.fromCharCode(msg.payload[0] ?? 0)
            const name = readCStringAt(msg.payload, 1).value
            const sql = kind === 'P' ? (portalSql.get(name) ?? '') : (stmtSql.get(name) ?? '')
            if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') {
              if (kind === 'S') {
                writer.enqueue(concatChunks([msgParameterDescription([]), msgNoData()]))
              } else {
                writer.enqueue(msgNoData())
              }
            } else if (sql === wideSql) {
              if (kind === 'S') {
                writer.enqueue(
                  concatChunks([msgParameterDescription([]), msgRowDescription(wideCols)]),
                )
              } else {
                writer.enqueue(msgRowDescription(wideCols))
              }
            } else if (sql === 'SELECT cur_item') {
              const curCols: readonly MockColumnSpec[] = [
                { name: 'n', typeOid: OID_INT4, format: 0 },
              ]
              if (kind === 'S') {
                writer.enqueue(
                  concatChunks([msgParameterDescription([]), msgRowDescription(curCols)]),
                )
              } else {
                writer.enqueue(msgRowDescription(curCols))
              }
            } else {
              const cols: readonly MockColumnSpec[] = [{ name: 'v', typeOid: OID_INT4, format: 0 }]
              if (kind === 'S') {
                writer.enqueue(concatChunks([msgParameterDescription([]), msgRowDescription(cols)]))
              } else {
                writer.enqueue(msgRowDescription(cols))
              }
            }
          } else if (msg.tag === 'B') {
            const bound = parseBindPayload(msg.payload)
            const sql = stmtSql.get(bound.stmt) ?? ''
            portalSql.set(bound.portal, sql)
            portalFormats.set(bound.portal, bound.resultFormats)
            if (sql === 'SELECT cur_item') {
              cursorOffsets.set(bound.portal, 0)
            }
            writer.enqueue(msgBindComplete())
          } else if (msg.tag === 'E') {
            const exec = parseExecutePayload(msg.payload)
            const sql = portalSql.get(exec.portal) ?? ''
            const fmts = portalFormats.get(exec.portal) ?? [0]
            if (sql === 'BEGIN') {
              txStatus = 'T'
              writer.enqueue(msgCommandComplete('BEGIN'))
            } else if (sql === 'COMMIT') {
              txStatus = 'I'
              writer.enqueue(msgCommandComplete('COMMIT'))
            } else if (sql === 'ROLLBACK') {
              txStatus = 'I'
              writer.enqueue(msgCommandComplete('ROLLBACK'))
            } else if (sql === wideSql) {
              const isBinary = fmts.length === wideCols.length && fmts[0] === 1
              if (isBinary) {
                binaryHitsSeen += 1
                writer.enqueue(
                  concatChunks([
                    msgDiagnostic('N', [
                      ['V', 'NOTICE'],
                      ['C', '00000'],
                      ['M', 'mid-query-notice'],
                    ]),
                    msgNotification(2468, 'frag_chan', 'mid-query-notify'),
                    msgDataRow(wideBinRow0),
                    msgDataRow(wideBinRow1),
                    msgCommandComplete('SELECT 2'),
                  ]),
                )
              } else {
                writer.enqueue(
                  concatChunks([msgDataRow(wideTextRow0), msgCommandComplete('SELECT 1')]),
                )
              }
            } else if (sql === 'SELECT cur_item') {
              const allVals = [10, 20, 30]
              const off = cursorOffsets.get(exec.portal) ?? 0
              const limit = exec.maxRows > 0 ? exec.maxRows : allVals.length
              const end = Math.min(allVals.length, off + limit)
              const frames: Uint8Array[] = []
              for (let i = off; i < end; i++) {
                frames.push(msgDataRow([utf8(String(allVals[i] ?? 0))]))
              }
              cursorOffsets.set(exec.portal, end)
              if (end < allVals.length) {
                frames.push(msgPortalSuspended())
              } else {
                frames.push(msgCommandComplete(`SELECT ${end - off}`))
              }
              writer.enqueue(concatChunks(frames))
            } else if (sql.startsWith('COPY ')) {
              writer.enqueue(
                concatChunks([
                  msgCopyOutResponse(0, [0]),
                  msgCopyData(utf8('1,alpha\n')),
                  msgCopyData(utf8('2,beta\n')),
                  msgCopyDone(),
                  msgCommandComplete('COPY 2'),
                ]),
              )
            } else {
              writer.enqueue(concatChunks([msgDataRow([utf8('9')]), msgCommandComplete('SELECT 1')]))
            }
          } else if (msg.tag === 'C') {
            writer.enqueue(msgCloseComplete())
          } else if (msg.tag === 'S') {
            writer.enqueue(msgReadyForQuery(txStatus))
          } else if (msg.tag === 'X') {
            writer.end()
          }
        }
      })
    })

    const notices: PgDiagnosticFields[] = []
    const notifications: NotificationEvent[] = []
    const client = new PgClient({
      host: '127.0.0.1',
      port: server.port,
      user: 'frag_user',
      password,
      database: 'frag_db',
      ssl: { mode: 'disable' },
    })
    client.onNotice((n) => notices.push(n))
    client.onNotification((n) => notifications.push(n))

    try {
      await client.connect()
      assert.equal(client.getParameterStatus('server_version'), '17.2')
      assert.equal(client.backendPid, 2468)
      assert.equal(client.backendSecretKey, 13579)

      // 1. Cache-miss text query
      const textRes = await client.query(wideSql)
      assert.equal(textRes.rows.length, 1)
      const r0Text = textRes.rows[0]
      assert.ok(r0Text !== undefined)
      assert.equal(r0Text.get('i4'), 42)
      assert.equal(r0Text.get('i8'), 9007199254740993n)
      assert.equal(r0Text.get('num'), '12345678901234567890.54321')
      assert.equal(r0Text.get('txt'), 'hello-1byte-frag')
      assert.equal(r0Text.get('u'), uuid0)
      const tsText = r0Text.get('ts')
      assert.ok(tsText instanceof Date && tsText.getTime() === tsDate0.getTime())
      assert.equal(r0Text.get('b'), true)
      assert.deepEqual(r0Text.get('bin'), bin0)
      assert.equal(r0Text.get('nil'), null)

      // 2. Cache-hit binary query hitting zero-copy activeRowHandler fast path
      const binRes = await client.query(wideSql)
      assert.equal(binaryHitsSeen, 1)
      assert.equal(binRes.rows.length, 2)
      const r0Bin = binRes.rows[0]
      const r1Bin = binRes.rows[1]
      assert.ok(r0Bin !== undefined && r1Bin !== undefined)
      assert.equal(r0Bin.get('i4'), 42)
      assert.equal(r0Bin.get('i8'), 9007199254740993n)
      assert.equal(r0Bin.get('num'), '12345678901234567890.54321')
      assert.equal(r0Bin.get('txt'), 'hello-1byte-frag')
      assert.equal(r0Bin.get('u'), uuid0)
      const tsBin0 = r0Bin.get('ts')
      assert.ok(tsBin0 instanceof Date && tsBin0.getTime() === tsDate0.getTime())
      assert.equal(r0Bin.get('b'), true)
      assert.deepEqual(r0Bin.get('bin'), bin0)
      assert.equal(r0Bin.get('nil'), null)

      assert.equal(r1Bin.get('i4'), -7)
      assert.equal(r1Bin.get('i8'), -9007199254740993n)
      assert.equal(r1Bin.get('num'), '-0.0005')
      assert.equal(r1Bin.get('txt'), '')
      assert.equal(r1Bin.get('u'), uuid1)
      const tsBin1 = r1Bin.get('ts')
      assert.ok(tsBin1 instanceof Date && tsBin1.getTime() === tsDate1.getTime())
      assert.equal(r1Bin.get('b'), false)
      assert.deepEqual(r1Bin.get('bin'), new Uint8Array(0))
      assert.equal(r1Bin.get('nil'), null)

      // 3. simple()
      const simpleRes = await client.simple('SELECT 1; SELECT 2')
      assert.equal(simpleRes.length, 2)
      assert.equal(simpleRes[0]?.rows[0]?.get('a'), 1)
      assert.equal(simpleRes[1]?.rows[0]?.get('b'), 'two')

      // 4. pipeline() mixing cached binary and uncached text
      const pipeRes = await client.pipeline([{ sql: wideSql }, { sql: 'SELECT 9' }])
      assert.equal(pipeRes.length, 2)
      assert.equal(pipeRes[0]?.kind, 'ok')
      if (pipeRes[0]?.kind === 'ok') {
        assert.equal(pipeRes[0].result.rows.length, 2)
        assert.equal(pipeRes[0].result.rows[0]?.get('i4'), 42)
      }
      assert.equal(pipeRes[1]?.kind, 'ok')
      if (pipeRes[1]?.kind === 'ok') {
        assert.equal(pipeRes[1].result.rows[0]?.get('v'), 9)
      }
      assert.equal(binaryHitsSeen, 2)

      // 5. PgCursor via runTransaction
      const cursorVals: number[] = []
      await runTransaction(client, async (tx) => {
        const cur = await tx.cursor('SELECT cur_item', [], { batchSize: 2 })
        for await (const batch of cur) {
          for (let i = 0; i < batch.length; i++) {
            const v = batch[i]?.get('n')
            if (typeof v === 'number') cursorVals.push(v)
          }
        }
      })
      assert.deepEqual(cursorVals, [10, 20, 30])

      // 6. copyOut
      const copied: string[] = []
      for await (const chunk of copyOut(client, 'COPY items TO STDOUT WITH (FORMAT csv)')) {
        copied.push(decodeUtf8(chunk))
      }
      assert.equal(copied.join(''), '1,alpha\n2,beta\n')

      // 7. Async notices and notifications received across 1-byte boundaries
      assert.equal(notices.length, 3) // startup + 2 binary wide queries
      assert.equal(notices[0]?.message, 'startup-frag-notice')
      assert.equal(notices[1]?.message, 'mid-query-notice')
      assert.equal(notifications.length, 3)
      assert.equal(notifications[0]?.payload, 'startup-notify')
      assert.equal(notifications[1]?.payload, 'mid-query-notify')
    } finally {
      await client.close()
      await server.close()
    }
  })
})

describe('Adversarial WireDecoder rejection suite', () => {
  it('rejects msgLen < 4, msgLen > maxMessageBytes, unknown tags, unterminated C-strings, bad format codes, negative counts, and bad DataRow colLen', () => {
    // msgLen < 4 (0, 3, -1)
    for (const badLen of [0, 3, -1]) {
      const dec = new WireDecoder()
      dec.push(rawFrameWithLen(90, badLen, new Uint8Array(4)))
      assert.throws(() => dec.nextMessage(), isProtocolError(PG_ERR_INVALID_MESSAGE))
    }

    // msgLen > maxMessageBytes -> PG_ERR_MAX_MESSAGE_SIZE (2003)
    {
      const dec = new WireDecoder(32)
      dec.push(rawFrameWithLen(67, 64, new Uint8Array(60)))
      assert.throws(() => dec.nextMessage(), isProtocolError(PG_ERR_MAX_MESSAGE_SIZE))
    }

    // Unknown backend tags
    for (const tag of [0x3f, 0xff, 0x00, 0x01]) {
      const dec = new WireDecoder()
      dec.push(rawFrameWithLen(tag, 4, new Uint8Array(0)))
      assert.throws(() => dec.nextMessage(), isProtocolError(PG_ERR_INVALID_MESSAGE))
    }

    // Unterminated C-strings across ParameterStatus, CommandComplete, RowDescription, NotificationResponse, ErrorResponse, AuthenticationSASL
    const unterminatedFrames: readonly Uint8Array[] = [
      frame('S', utf8('no_nul_name')),
      frame('S', concatChunks([cstr('key'), utf8('no_nul_val')])),
      frame('C', utf8('SELECT 1')),
      frame('T', concatChunks([new Uint8Array([0, 1]), utf8('unterminated_col')])),
      frame('A', concatChunks([new Uint8Array([0, 0, 0, 1]), utf8('no_nul_chan')])),
      frame('E', concatChunks([new Uint8Array([77]), utf8('unterminated_err')])),
      frame('R', concatChunks([new Uint8Array([0, 0, 0, 10]), utf8('SCRAM-SHA-256')])),
    ]
    for (let i = 0; i < unterminatedFrames.length; i++) {
      const bad = unterminatedFrames[i]
      if (bad === undefined) continue
      const dec = new WireDecoder()
      dec.push(bad)
      assert.throws(() => dec.nextMessage(), isProtocolError(PG_ERR_INVALID_MESSAGE))
    }

    // Invalid format codes (2, -1) in RowDescription and Copy*Response
    for (const badFmt of [2, -1]) {
      // RowDescription
      const meta = new Uint8Array(18)
      writeI16(meta, 16, badFmt)
      const rd = frame('T', concatChunks([new Uint8Array([0, 1]), cstr('c'), meta]))
      const decRd = new WireDecoder()
      decRd.push(rd)
      assert.throws(() => decRd.nextMessage(), isProtocolError(PG_ERR_INVALID_MESSAGE))

      // CopyOutResponse column format
      const copyBadCol = new Uint8Array(5)
      copyBadCol[0] = 0
      writeI16(copyBadCol, 1, 1)
      writeI16(copyBadCol, 3, badFmt)
      const decCopy = new WireDecoder()
      decCopy.push(frame('H', copyBadCol))
      assert.throws(() => decCopy.nextMessage(), isProtocolError(PG_ERR_INVALID_MESSAGE))
    }
    // CopyInResponse overall format = 2
    {
      const dec = new WireDecoder()
      dec.push(frame('G', new Uint8Array([2, 0, 0])))
      assert.throws(() => dec.nextMessage(), isProtocolError(PG_ERR_INVALID_MESSAGE))
    }

    // Negative counts in RowDescription, ParameterDescription, DataRow, NegotiateProtocolVersion, CopyOutResponse
    const negI16 = new Uint8Array(2)
    writeI16(negI16, 0, -1)
    const negI32 = new Uint8Array(4)
    writeI32(negI32, 0, -1)
    const negFrames: readonly Uint8Array[] = [
      frame('T', negI16),
      frame('t', negI16),
      frame('D', negI16),
      frame('v', concatChunks([new Uint8Array(4), negI32])),
      frame('H', concatChunks([new Uint8Array([0]), negI16])),
    ]
    for (let i = 0; i < negFrames.length; i++) {
      const bad = negFrames[i]
      if (bad === undefined) continue
      const dec = new WireDecoder()
      dec.push(bad)
      assert.throws(() => dec.nextMessage(), isProtocolError(PG_ERR_INVALID_MESSAGE))
    }

    // DataRow colLen < -1 (-2, -100) and pos + colLen > end
    for (const badColLen of [-2, -100, 9999]) {
      const payload = new Uint8Array(6)
      writeI16(payload, 0, 1)
      writeI32(payload, 2, badColLen)

      const dec1 = new WireDecoder()
      dec1.push(frame('D', payload))
      assert.throws(() => dec1.nextMessage(), isProtocolError(PG_ERR_INVALID_MESSAGE))

      assert.throws(
        () => scanDataRowInPlace(payload, 0, payload.length, () => {}),
        isProtocolError(PG_ERR_INVALID_MESSAGE),
      )
    }

    // Invalid ReadyForQuery status byte & unexpected SSL response byte
    {
      const dec = new WireDecoder()
      dec.push(frame('Z', new Uint8Array([88]))) // 'X' invalid tx status
      assert.throws(() => dec.nextMessage(), isProtocolError(PG_ERR_INVALID_MESSAGE))

      const decSsl = new WireDecoder()
      decSsl.push(new Uint8Array([63])) // '?'
      assert.throws(() => decSsl.readSslResponse(), isProtocolError(PG_ERR_INVALID_MESSAGE))
    }
  })
})

describe('Framing-vs-decode error boundary on live PgClient zero-copy fast path', () => {
  it('fails connection with fatal PG_ERR_INVALID_MESSAGE (2001) when a corrupt DataRow follows an int8 overflow row (2004)', async () => {
    let queryCount = 0

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgBackendKeyData(500, 600), msgReadyForQuery('I')]))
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
                msgRowDescription([{ name: 'id', typeOid: OID_INT8, format: 0 }]),
              ]),
            )
          } else if (msg.tag === 'B') {
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            queryCount += 1
            if (queryCount === 1) {
              // Warm the prepared cache with a valid safe int8 in text mode
              sock.write(concatChunks([msgDataRow([utf8('42')]), msgCommandComplete('SELECT 1')]))
            } else {
              // Cache-hit zero-copy binary fast path:
              // Row 1: valid binary DataRow triggering PG_ERR_INT8_OVERFLOW (2004)
              const overflowRow = msgDataRow([encodeInt8Binary(9007199254740993n)])
              // Row 2: corrupt DataRow framing (colCount = 1, colLen = 9999 past frame end)
              const corruptPayload = new Uint8Array(6)
              writeI16(corruptPayload, 0, 1)
              writeI32(corruptPayload, 2, 9999)
              const corruptRow = frame('D', corruptPayload)
              sock.write(
                concatChunks([
                  overflowRow,
                  corruptRow,
                  msgCommandComplete('SELECT 2'),
                  msgReadyForQuery('I'),
                ]),
              )
            }
          } else if (msg.tag === 'S') {
            if (queryCount === 1) {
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
      int8AsNumber: true,
    })

    try {
      // Run 1: warm LRU cache
      const r1 = await client.query('SELECT id FROM big')
      assert.equal(r1.rows[0]?.get('id'), 42)

      // Run 2: cache hit hits activeRowHandler; corrupt framing MUST beat decodeError (2004)
      await assert.rejects(
        () => client.query('SELECT id FROM big'),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_INVALID_MESSAGE,
      )
      assert.equal(client.isConnected, false)
      assert.equal(client.isClosed, true)
    } finally {
      client.destroy()
      await server.close()
    }
  })
})

describe('Malformed binary codec payloads (PG_ERR_MALFORMED_VALUE 2002)', () => {
  it('rejects malformed binary inputs across all built-in scalar, temporal, network, jsonb, and array decoders', () => {
    const is2002 = isProtocolError(PG_ERR_MALFORMED_VALUE)
    const utf8Dec = new TextDecoder()

    // bool
    assert.throws(() => decodeBoolBinary(new Uint8Array(0)), is2002)
    assert.throws(() => decodeBoolBinary(new Uint8Array([0, 1])), is2002)
    assert.throws(() => decodeBoolBinary(new Uint8Array([2])), is2002)
    assert.throws(() => decodeBoolBinary(new Uint8Array([255])), is2002)

    // int2, int4, int8
    assert.throws(() => decodeInt2Binary(new Uint8Array(1)), is2002)
    assert.throws(() => decodeInt2Binary(new Uint8Array(3)), is2002)
    assert.throws(() => decodeInt4Binary(new Uint8Array(2)), is2002)
    assert.throws(() => decodeInt4Binary(new Uint8Array(5)), is2002)
    assert.throws(() => decodeInt8Binary(new Uint8Array(7)), is2002)
    assert.throws(() => decodeInt8Binary(new Uint8Array(9)), is2002)

    // float4, float8
    assert.throws(() => decodeFloat4Binary(new Uint8Array(2)), is2002)
    assert.throws(() => decodeFloat4Binary(new Uint8Array(8)), is2002)
    assert.throws(() => decodeFloat8Binary(new Uint8Array(4)), is2002)
    assert.throws(() => decodeFloat8Binary(new Uint8Array(9)), is2002)

    // numeric: truncated header, length mismatch, bad sign, bad dscale, digit > 9999
    assert.throws(() => decodeNumericBinary(new Uint8Array(7)), is2002)
    {
      // ndigits=2 declared, only 1 digit present
      const trunc = new Uint8Array(10)
      writeI16(trunc, 0, 2)
      assert.throws(() => decodeNumericBinary(trunc), is2002)

      // invalid sign 0x1234
      const badSign = new Uint8Array(8)
      writeI16(badSign, 4, 0x1234)
      assert.throws(() => decodeNumericBinary(badSign), is2002)

      // dscale > 0x3fff
      const badDscale = new Uint8Array(8)
      writeI16(badDscale, 6, 0x4000)
      assert.throws(() => decodeNumericBinary(badDscale), is2002)

      // base-10000 digit = 10000 (> 9999)
      const badDigit = new Uint8Array(10)
      writeI16(badDigit, 0, 1)
      writeI16(badDigit, 8, 10000)
      assert.throws(() => decodeNumericBinary(badDigit), is2002)
    }

    // uuid
    assert.throws(() => decodeUuidBinary(new Uint8Array(0)), is2002)
    assert.throws(() => decodeUuidBinary(new Uint8Array(15)), is2002)
    assert.throws(() => decodeUuidBinary(new Uint8Array(17)), is2002)

    // date
    assert.throws(() => decodeDateBinary(new Uint8Array(3)), is2002)
    assert.throws(() => decodeDateBinary(new Uint8Array(5)), is2002)

    // time
    assert.throws(() => decodeTimeBinary(new Uint8Array(7)), is2002)
    {
      const negTime = new Uint8Array(8)
      writeI64(negTime, 0, -1n)
      assert.throws(() => decodeTimeBinary(negTime), is2002)

      const overTime = new Uint8Array(8)
      writeI64(overTime, 0, US_PER_DAY + 1n)
      assert.throws(() => decodeTimeBinary(overTime), is2002)
    }

    // timetz
    assert.throws(() => decodeTimetzBinary(new Uint8Array(11)), is2002)
    assert.throws(() => decodeTimetzBinary(new Uint8Array(13)), is2002)
    {
      const overTz = new Uint8Array(12)
      writeI64(overTz, 0, US_PER_DAY + 1n)
      assert.throws(() => decodeTimetzBinary(overTz), is2002)
    }

    // timestamp & timestamptz
    assert.throws(() => decodeTimestampBinary(new Uint8Array(7)), is2002)
    assert.throws(() => decodeTimestampBinary(new Uint8Array(9)), is2002)
    assert.throws(() => decodeTimestamptzBinary(new Uint8Array(7)), is2002)
    assert.throws(() => decodeTimestamptzBinary(new Uint8Array(9)), is2002)
    {
      // Exceeds JS Date range in 'date' mode (not infinity)
      const hugeTstz = new Uint8Array(8)
      writeI64(hugeTstz, 0, INT64_MAX - 1n)
      assert.throws(() => decodeTimestamptzBinary(hugeTstz, 'date'), is2002)
    }

    // interval
    assert.throws(() => decodeIntervalBinary(new Uint8Array(15)), is2002)
    assert.throws(() => decodeIntervalBinary(new Uint8Array(17)), is2002)

    // inet / cidr
    assert.throws(() => decodeInetBinary(new Uint8Array(3)), is2002)
    assert.throws(() => decodeInetBinary(new Uint8Array([99, 32, 0, 4, 1, 2, 3, 4])), is2002)
    assert.throws(() => decodeInetBinary(new Uint8Array([2, 33, 0, 4, 1, 2, 3, 4])), is2002)
    assert.throws(() => decodeInetBinary(new Uint8Array([2, 32, 0, 3, 1, 2, 3])), is2002)
    assert.throws(() => decodeInetBinary(new Uint8Array([3, 129, 1, 16, ...new Uint8Array(16)])), is2002)
    assert.throws(() => decodeInetBinary(new Uint8Array([3, 64, 1, 16, ...new Uint8Array(15)])), is2002)

    // jsonb
    assert.throws(() => decodeJsonbBinary(new Uint8Array(0), utf8Dec), is2002)
    assert.throws(() => decodeJsonbBinary(new Uint8Array([0, 123, 125]), utf8Dec), is2002)
    assert.throws(() => decodeJsonbBinary(new Uint8Array([2, 123, 125]), utf8Dec), is2002)

    // binary arrays
    assert.throws(() => decodeArrayBinary(new Uint8Array(11), utf8Dec, decodeInt4Binary), is2002)
    {
      // negative ndim
      const negDim = new Uint8Array(12)
      writeI32(negDim, 0, -1)
      assert.throws(() => decodeArrayBinary(negDim, utf8Dec, decodeInt4Binary), is2002)

      // ndim=0 with trailing bytes
      const emptyExtra = new Uint8Array(13)
      assert.throws(() => decodeArrayBinary(emptyExtra, utf8Dec, decodeInt4Binary), is2002)

      // truncated dimension table
      const truncDim = new Uint8Array(16)
      writeI32(truncDim, 0, 1)
      assert.throws(() => decodeArrayBinary(truncDim, utf8Dec, decodeInt4Binary), is2002)

      // negative dimension length
      const negCount = new Uint8Array(20)
      writeI32(negCount, 0, 1)
      writeI32(negCount, 12, -2)
      assert.throws(() => decodeArrayBinary(negCount, utf8Dec, decodeInt4Binary), is2002)

      // element len = -2 (invalid)
      const badElemLen = new Uint8Array(24)
      writeI32(badElemLen, 0, 1)
      writeI32(badElemLen, 8, OID_INT4)
      writeI32(badElemLen, 12, 1)
      writeI32(badElemLen, 16, 1)
      writeI32(badElemLen, 20, -2)
      assert.throws(() => decodeArrayBinary(badElemLen, utf8Dec, decodeInt4Binary), is2002)

      // element len past buffer end
      const overElem = new Uint8Array(24)
      writeI32(overElem, 0, 1)
      writeI32(overElem, 8, OID_INT4)
      writeI32(overElem, 12, 1)
      writeI32(overElem, 16, 1)
      writeI32(overElem, 20, 40)
      assert.throws(() => decodeArrayBinary(overElem, utf8Dec, decodeInt4Binary), is2002)

      // trailing unread bytes after valid element
      const trailing = new Uint8Array(29)
      writeI32(trailing, 0, 1)
      writeI32(trailing, 8, OID_INT4)
      writeI32(trailing, 12, 1)
      writeI32(trailing, 16, 1)
      writeI32(trailing, 20, 4)
      writeI32(trailing, 24, 7)
      assert.throws(() => decodeArrayBinary(trailing, utf8Dec, decodeInt4Binary), is2002)

      // malformed inner element payload (3 bytes for int4)
      const badInner = new Uint8Array(27)
      writeI32(badInner, 0, 1)
      writeI32(badInner, 8, OID_INT4)
      writeI32(badInner, 12, 1)
      writeI32(badInner, 16, 1)
      writeI32(badInner, 20, 3)
      assert.throws(() => decodeArrayBinary(badInner, utf8Dec, decodeInt4Binary), is2002)
    }
  })
})
