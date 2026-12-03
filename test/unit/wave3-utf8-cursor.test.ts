import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import { describe, it } from 'node:test'
import { flushCursorToBuffer } from '../../src/client/client.ts'
import {
  decodeDataRowBufferInPlace,
  type DecodeErrorBox,
  type DecodeRowSink,
} from '../../src/client/row-decoder.ts'
import {
  PG_ERR_INT8_OVERFLOW,
  PG_ERR_INVALID_MESSAGE,
  PgProtocolError,
  parseDiagnosticFields,
} from '../../src/errors.ts'
import { parseTextArray, parseTextArrayBytes } from '../../src/types/array-lexer.ts'
import {
  decodeJsonbBinaryAt,
  decodeTextBinaryAt,
  encodeInt8Binary,
} from '../../src/types/binary.ts'
import { OID_INT8, OID_JSONB, OID_TEXT, OID_TEXT_ARRAY } from '../../src/types/oids.ts'
import { TypeRegistry } from '../../src/types/registry.ts'
import { encodeIntervalText } from '../../src/types/text.ts'
import { createUtf8Decoder, utf8Text } from '../../src/types/utf8.ts'
import { WireDecoder } from '../../src/wire/decoder.ts'
import { WireWriteCursor, concatChunks } from '../../src/wire/encoder.ts'
import type { PgFieldDescription, PgFormatCode } from '../../src/wire/messages.ts'

function writeI32(buf: Uint8Array, off: number, val: number): void {
  buf[off] = (val >>> 24) & 0xff
  buf[off + 1] = (val >>> 16) & 0xff
  buf[off + 2] = (val >>> 8) & 0xff
  buf[off + 3] = val & 0xff
}

function writeI16(buf: Uint8Array, off: number, val: number): void {
  buf[off] = (val >>> 8) & 0xff
  buf[off + 1] = val & 0xff
}

function wireFrame(tag: string, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(1 + 4 + payload.length)
  out[0] = tag.charCodeAt(0)
  writeI32(out, 1, 4 + payload.length)
  out.set(payload, 5)
  return out
}

describe('shared utf8Text: BOM preservation and U+FFFD replacement', () => {
  const bomBytesArr = [0xef, 0xbb, 0xbf, 0x68, 0x69] // "\uFEFFhi"
  const invalidBytesArr = [0x61, 0xff, 0xfe, 0x62] // "a\uFFFD\uFFFDb"

  it('preserves leading BOM and replaces invalid UTF-8 with U+FFFD for both Buffer and plain Uint8Array', () => {
    const decoder = createUtf8Decoder()
    const bomBuf = Buffer.from(bomBytesArr)
    const bomU8 = new Uint8Array(bomBytesArr)
    const invBuf = Buffer.from(invalidBytesArr)
    const invU8 = new Uint8Array(invalidBytesArr)

    assert.equal(utf8Text(bomBuf, 0, bomBuf.length, decoder), '\uFEFFhi')
    assert.equal(utf8Text(bomU8, 0, bomU8.length, decoder), '\uFEFFhi')
    assert.equal(utf8Text(invBuf, 0, invBuf.length, decoder), 'a\uFFFD\uFFFDb')
    assert.equal(utf8Text(invU8, 0, invU8.length, decoder), 'a\uFFFD\uFFFDb')
    assert.equal(utf8Text(bomBuf, 0, 0, decoder), '')
    assert.equal(utf8Text(bomU8, 0, 0, decoder), '')
  })

  it('preserves BOM and emits U+FFFD across TypeRegistry text, binary, array, and public decodeColumn', () => {
    const reg = new TypeRegistry()
    const bomBuf = Buffer.from(bomBytesArr)
    const bomU8 = new Uint8Array(bomBytesArr)
    const invBuf = Buffer.from(invalidBytesArr)
    const invU8 = new Uint8Array(invalidBytesArr)

    // Public decodeColumn: text format (0)
    assert.equal(reg.decodeColumn(OID_TEXT, 0, bomBuf), '\uFEFFhi')
    assert.equal(reg.decodeColumn(OID_TEXT, 0, bomU8), '\uFEFFhi')
    assert.equal(reg.decodeColumn(OID_TEXT, 0, invBuf), 'a\uFFFD\uFFFDb')
    assert.equal(reg.decodeColumn(OID_TEXT, 0, invU8), 'a\uFFFD\uFFFDb')

    // Public decodeColumn: binary format (1) for OID_TEXT
    assert.equal(reg.decodeColumn(OID_TEXT, 1, bomBuf), '\uFEFFhi')
    assert.equal(reg.decodeColumn(OID_TEXT, 1, bomU8), '\uFEFFhi')
    assert.equal(reg.decodeColumn(OID_TEXT, 1, invBuf), 'a\uFFFD\uFFFDb')
    assert.equal(reg.decodeColumn(OID_TEXT, 1, invU8), 'a\uFFFD\uFFFDb')

    // Binary OID_JSONB (version byte 1 + payload)
    const jsonbBomBuf = Buffer.from([1, ...bomBytesArr])
    const jsonbBomU8 = new Uint8Array([1, ...bomBytesArr])
    const jsonbInvBuf = Buffer.from([1, ...invalidBytesArr])
    const jsonbInvU8 = new Uint8Array([1, ...invalidBytesArr])
    assert.equal(reg.decodeColumn(OID_JSONB, 1, jsonbBomBuf), '\uFEFFhi')
    assert.equal(reg.decodeColumn(OID_JSONB, 1, jsonbBomU8), '\uFEFFhi')
    assert.equal(reg.decodeColumn(OID_JSONB, 1, jsonbInvBuf), 'a\uFFFD\uFFFDb')
    assert.equal(reg.decodeColumn(OID_JSONB, 1, jsonbInvU8), 'a\uFFFD\uFFFDb')

    // Direct binary helpers
    const dec = createUtf8Decoder()
    assert.equal(decodeTextBinaryAt(bomBuf, 0, bomBuf.length, dec), '\uFEFFhi')
    assert.equal(decodeTextBinaryAt(bomU8, 0, bomU8.length, dec), '\uFEFFhi')
    assert.equal(decodeJsonbBinaryAt(jsonbBomU8, 0, jsonbBomU8.length, dec), '\uFEFFhi')

    // Text array via decodeColumn and array-lexer
    const arrLiteral = Buffer.from([
      0x7b, // '{'
      ...bomBytesArr, // unquoted \uFEFFhi
      0x2c, // ','
      0x22, // '"'
      ...bomBytesArr, // quoted "\uFEFFhi"
      0x22, // '"'
      0x2c, // ','
      ...invalidBytesArr, // unquoted invalid UTF-8
      0x7d, // '}'
    ])
    assert.deepEqual(reg.decodeColumn(OID_TEXT_ARRAY, 0, arrLiteral), [
      '\uFEFFhi',
      '\uFEFFhi',
      'a\uFFFD\uFFFDb',
    ])
    assert.deepEqual(
      parseTextArrayBytes(new Uint8Array(arrLiteral), 0, arrLiteral.length, dec, (s) => s),
      ['\uFEFFhi', '\uFEFFhi', 'a\uFFFD\uFFFDb'],
    )
    assert.deepEqual(
      parseTextArray('{\uFEFFhi,"\uFEFFhi"}', (s) => s),
      ['\uFEFFhi', '\uFEFFhi'],
    )
  })

  it('preserves BOM and emits U+FFFD in parseDiagnosticFields and WireDecoder without aliasing copied DataRow bytes', () => {
    const dec = createUtf8Decoder()
    const diagPayload = new Uint8Array([
      77, // 'M' message
      ...bomBytesArr,
      0,
      68, // 'D' detail
      ...invalidBytesArr,
      0,
      0,
    ])
    const diag = parseDiagnosticFields(diagPayload, 0, diagPayload.length, dec)
    assert.equal(diag.message, '\uFEFFhi')
    assert.equal(diag.detail, 'a\uFFFD\uFFFDb')

    const wire = new WireDecoder()
    const paramStatusPayload = concatChunks([
      new Uint8Array([...bomBytesArr, 0]),
      new Uint8Array([...invalidBytesArr, 0]),
    ])
    wire.push(wireFrame('S', paramStatusPayload))
    const msg1 = wire.nextMessage()
    assert.ok(msg1 !== null && msg1.kind === 'ParameterStatus')
    assert.equal(msg1.name, '\uFEFFhi')
    assert.equal(msg1.value, 'a\uFFFD\uFFFDb')

    // Verify DataRow bytes are copied (not Buffer.slice views aliased to WireDecoder.buf)
    const dataRow1Payload = new Uint8Array(2 + 4 + 4)
    writeI16(dataRow1Payload, 0, 1)
    writeI32(dataRow1Payload, 2, 4)
    dataRow1Payload.set([1, 2, 3, 4], 6)
    wire.push(wireFrame('D', dataRow1Payload))
    const rowMsg = wire.nextMessage()
    assert.ok(rowMsg !== null && rowMsg.kind === 'DataRow')
    const col0 = rowMsg.columns[0]
    assert.ok(col0 instanceof Uint8Array)

    // Push another frame that reuses WireDecoder's internal buffer from offset 0
    const dataRow2Payload = new Uint8Array(2 + 4 + 4)
    writeI16(dataRow2Payload, 0, 1)
    writeI32(dataRow2Payload, 2, 4)
    dataRow2Payload.set([9, 9, 9, 9], 6)
    wire.push(wireFrame('D', dataRow2Payload))
    const rowMsg2 = wire.nextMessage()
    assert.ok(rowMsg2 !== null && rowMsg2.kind === 'DataRow')
    // First DataRow bytes must still be [1, 2, 3, 4]
    assert.deepEqual(col0, new Uint8Array([1, 2, 3, 4]))
    assert.deepEqual(rowMsg2.columns[0], new Uint8Array([9, 9, 9, 9]))
  })
})

describe('flushCursorToBuffer post-write cursor swap', () => {
  it('replaces the cursor with a fresh buffer when sock.writableLength > 0 after write', () => {
    let cursor = new WireWriteCursor()
    const firstCursor = cursor
    const queued: Uint8Array[] = []
    const fakeSock = {
      writableLength: 0,
      write(bytes: Uint8Array): Promise<void> | undefined {
        queued.push(bytes)
        this.writableLength += bytes.length
        return undefined
      },
    }

    cursor.writeSimpleQuery('SELECT 1')
    const expectedFirst = cursor.toUint8Array()
    let swaps = 0
    const pending1 = flushCursorToBuffer(
      cursor,
      fakeSock,
      (bytes) => fakeSock.write(bytes),
      (next) => {
        swaps += 1
        cursor = next
      },
    )
    assert.equal(pending1, undefined)
    assert.equal(swaps, 1)
    assert.notEqual(cursor, firstCursor)

    // Write a different query into the new cursor; queued[0] must remain untouched
    cursor.writeSimpleQuery('SELECT 999999')
    const expectedSecond = cursor.toUint8Array()
    flushCursorToBuffer(
      cursor,
      fakeSock,
      (bytes) => fakeSock.write(bytes),
      (next) => {
        swaps += 1
        cursor = next
      },
    )
    assert.equal(swaps, 2)
    assert.deepEqual(queued[0], expectedFirst)
    assert.deepEqual(queued[1], expectedSecond)
  })

  it('resets and reuses the same cursor when sock.writableLength === 0 after write', () => {
    let cursor = new WireWriteCursor()
    const original = cursor
    const fakeSock = {
      writableLength: 0,
      write(_bytes: Uint8Array): Promise<void> | undefined {
        return undefined
      },
    }

    cursor.writeSimpleQuery('SELECT 1')
    let swaps = 0
    flushCursorToBuffer(
      cursor,
      fakeSock,
      (bytes) => fakeSock.write(bytes),
      (next) => {
        swaps += 1
        cursor = next
      },
    )
    assert.equal(swaps, 0)
    assert.equal(cursor, original)
    assert.equal(cursor.length, 0)
  })
})

describe('encodeIntervalText safe-integer and BigInt paths', () => {
  it('encodes safe-integer and large BigInt microsecond intervals identically', () => {
    assert.equal(encodeIntervalText({ months: 0, days: 0, microseconds: 0n }), '00:00:00')
    assert.equal(
      encodeIntervalText({ months: 1, days: 2, microseconds: 3_661_250_000n }),
      '1 mons 2 days 01:01:01.25',
    )
    assert.equal(
      encodeIntervalText({ months: 0, days: 0, microseconds: -500_000n }),
      '-00:00:00.5',
    )
    // Exact Number.MAX_SAFE_INTEGER boundary (9_007_199_254_740_991 us)
    assert.equal(
      encodeIntervalText({ months: 0, days: 0, microseconds: 9_007_199_254_740_991n }),
      '2501999:47:34.740991',
    )
    // Above Number.MAX_SAFE_INTEGER (BigInt fallback path)
    assert.equal(
      encodeIntervalText({ months: 0, days: 0, microseconds: 10_000_000_000_000_000n }),
      '2777777:46:40',
    )
    assert.equal(
      encodeIntervalText({ months: 0, days: 0, microseconds: -10_000_000_000_000_001n }),
      '-2777777:46:40.000001',
    )
  })
})

describe('decodeDataRowBufferInPlace framing-vs-decode boundary', () => {
  it('still validates later DataRow framing after a decode or callback error for both collect and each sinks', () => {
    const reg = new TypeRegistry({ int8AsNumber: true })
    const fields: readonly PgFieldDescription[] = [
      {
        name: 'id',
        tableOid: 0,
        columnAttr: 1,
        typeOid: OID_INT8,
        typeSize: 8,
        typeModifier: -1,
        format: 1,
      },
    ]
    const formats: readonly PgFormatCode[] = [1]
    const codecs = reg.resolveColumnCodecs(fields)

    const makeSingleColPayload = (bytes: Uint8Array): Uint8Array => {
      const out = new Uint8Array(2 + 4 + bytes.length)
      writeI16(out, 0, 1)
      writeI32(out, 2, bytes.length)
      out.set(bytes, 6)
      return out
    }
    const overflowPayload = makeSingleColPayload(encodeInt8Binary(9007199254740993n))
    const validPayload = makeSingleColPayload(encodeInt8Binary(42n))
    const corruptPayload = new Uint8Array(6)
    writeI16(corruptPayload, 0, 1)
    writeI32(corruptPayload, 2, 9999)

    const isInvalidMessage = (err: unknown): boolean =>
      err instanceof PgProtocolError && err.code === PG_ERR_INVALID_MESSAGE

    // collect sink: int8 overflow captured, valid next row skipped, corrupt next row throws 2001
    const collectSink: DecodeRowSink = { kind: 'collect', rowMode: 'both', rows: [], rawRows: [] }
    const collectErr: DecodeErrorBox = { error: undefined }
    decodeDataRowBufferInPlace(
      overflowPayload,
      0,
      overflowPayload.length,
      reg,
      fields,
      formats,
      codecs,
      collectSink,
      collectErr,
    )
    assert.ok(
      collectErr.error instanceof PgProtocolError &&
        collectErr.error.code === PG_ERR_INT8_OVERFLOW,
    )
    decodeDataRowBufferInPlace(
      validPayload,
      0,
      validPayload.length,
      reg,
      fields,
      formats,
      codecs,
      collectSink,
      collectErr,
    )
    assert.equal(collectSink.rows.length, 0)
    assert.equal(collectSink.rawRows.length, 0)
    assert.throws(
      () =>
        decodeDataRowBufferInPlace(
          corruptPayload,
          0,
          corruptPayload.length,
          reg,
          fields,
          formats,
          codecs,
          collectSink,
          collectErr,
        ),
      isInvalidMessage,
    )

    // each sink: callback throw captured, valid next row skipped, corrupt next row throws 2001
    let eachCalls = 0
    const eachSink: DecodeRowSink = {
      kind: 'each',
      scratch: [],
      onRow: (): void => {
        eachCalls += 1
        throw new Error('user callback failed')
      },
    }
    const eachErr: DecodeErrorBox = { error: undefined }
    decodeDataRowBufferInPlace(
      validPayload,
      0,
      validPayload.length,
      reg,
      fields,
      formats,
      codecs,
      eachSink,
      eachErr,
    )
    assert.equal(eachCalls, 1)
    assert.ok(eachErr.error instanceof Error && eachErr.error.message === 'user callback failed')
    decodeDataRowBufferInPlace(
      validPayload,
      0,
      validPayload.length,
      reg,
      fields,
      formats,
      codecs,
      eachSink,
      eachErr,
    )
    assert.equal(eachCalls, 1)
    assert.throws(
      () =>
        decodeDataRowBufferInPlace(
          corruptPayload,
          0,
          corruptPayload.length,
          reg,
          fields,
          formats,
          codecs,
          eachSink,
          eachErr,
        ),
      isInvalidMessage,
    )
  })
})
