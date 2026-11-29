import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  PG_ERR_INVALID_MESSAGE,
  PG_ERR_MALFORMED_VALUE,
  PG_ERR_MAX_MESSAGE_SIZE,
  PgProtocolError,
} from '../../src/errors.ts'
import { WireDecoder, scanDataRowInPlace } from '../../src/wire/decoder.ts'
import {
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
import type { BackendMessage } from '../../src/wire/messages.ts'

function frame(tag: string, payload: Uint8Array): Uint8Array {
  const msgLen = 4 + payload.length
  const out = new Uint8Array(1 + msgLen)
  out[0] = tag.charCodeAt(0)
  out[1] = (msgLen >>> 24) & 0xff
  out[2] = (msgLen >>> 16) & 0xff
  out[3] = (msgLen >>> 8) & 0xff
  out[4] = msgLen & 0xff
  out.set(payload, 5)
  return out
}

function int32Bytes(n: number): Uint8Array {
  const out = new Uint8Array(4)
  out[0] = (n >>> 24) & 0xff
  out[1] = (n >>> 16) & 0xff
  out[2] = (n >>> 8) & 0xff
  out[3] = n & 0xff
  return out
}

function int16Bytes(n: number): Uint8Array {
  const out = new Uint8Array(2)
  out[0] = (n >>> 8) & 0xff
  out[1] = n & 0xff
  return out
}

function cstr(s: string): Uint8Array {
  const encoded = new TextEncoder().encode(s)
  const out = new Uint8Array(encoded.length + 1)
  out.set(encoded, 0)
  out[encoded.length] = 0
  return out
}

describe('PostgreSQL v3.0 frontend wire encoders', () => {
  it('encodes all frontend message types accurately and owns copied param bytes', () => {
    assert.deepEqual(
      encodeSSLRequest(),
      new Uint8Array([0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]),
    )
    assert.deepEqual(
      encodeCancelRequest(1234, 5678),
      concatChunks([int32Bytes(16), int32Bytes(80877102), int32Bytes(1234), int32Bytes(5678)]),
    )

    const startup = encodeStartupMessage([
      ['user', 'postgres'],
      ['database', 'mydb'],
    ])
    const expectedStartupBody = concatChunks([
      int32Bytes(196608),
      cstr('user'),
      cstr('postgres'),
      cstr('database'),
      cstr('mydb'),
      new Uint8Array([0]),
    ])
    assert.deepEqual(startup, concatChunks([int32Bytes(4 + expectedStartupBody.length), expectedStartupBody]))

    assert.deepEqual(encodePasswordMessage('secret'), frame('p', cstr('secret')))

    const saslInitBytes = new Uint8Array([1, 2, 3])
    assert.deepEqual(
      encodeSASLInitialResponse('SCRAM-SHA-256', saslInitBytes),
      frame('p', concatChunks([cstr('SCRAM-SHA-256'), int32Bytes(3), saslInitBytes])),
    )
    assert.deepEqual(
      encodeSASLInitialResponse('SCRAM-SHA-256', null),
      frame('p', concatChunks([cstr('SCRAM-SHA-256'), int32Bytes(-1)])),
    )

    const saslResp = new Uint8Array([9, 8, 7])
    assert.deepEqual(encodeSASLResponse(saslResp), frame('p', saslResp))
    assert.deepEqual(encodeSimpleQuery('SELECT 1'), frame('Q', cstr('SELECT 1')))
    assert.deepEqual(
      encodeParse('s1', 'SELECT $1', [23]),
      frame('P', concatChunks([cstr('s1'), cstr('SELECT $1'), int16Bytes(1), int32Bytes(23)])),
    )

    // Owned copy check for Bind & CopyData
    const callerParam = new Uint8Array([10, 20, 30])
    const bindMsg = encodeBind('p1', 's1', [1], [callerParam, null], [0, 1])
    callerParam[0] = 99
    assert.deepEqual(
      bindMsg,
      frame(
        'B',
        concatChunks([
          cstr('p1'),
          cstr('s1'),
          int16Bytes(1),
          int16Bytes(1),
          int16Bytes(2),
          int32Bytes(3),
          new Uint8Array([10, 20, 30]),
          int32Bytes(-1),
          int16Bytes(2),
          int16Bytes(0),
          int16Bytes(1),
        ]),
      ),
    )

    assert.deepEqual(encodeDescribe('S', 's1'), frame('D', concatChunks([new Uint8Array([83]), cstr('s1')])))
    assert.deepEqual(encodeExecute('p1', 100), frame('E', concatChunks([cstr('p1'), int32Bytes(100)])))
    assert.deepEqual(encodeClose('P', 'p1'), frame('C', concatChunks([new Uint8Array([80]), cstr('p1')])))
    assert.deepEqual(encodeFlush(), frame('H', new Uint8Array(0)))
    assert.deepEqual(encodeSync(), frame('S', new Uint8Array(0)))

    const copyChunk = new Uint8Array([4, 5, 6])
    const copyMsg = encodeCopyData(copyChunk)
    copyChunk[0] = 77
    assert.deepEqual(copyMsg, frame('d', new Uint8Array([4, 5, 6])))
    assert.deepEqual(encodeCopyDone(), frame('c', new Uint8Array(0)))
    assert.deepEqual(encodeCopyFail('aborted'), frame('f', cstr('aborted')))
    assert.deepEqual(encodeTerminate(), frame('X', new Uint8Array(0)))
  })

  it('rejects NUL bytes in all C-string encoder fields with PG_ERR_MALFORMED_VALUE (2002)', () => {
    const cases: readonly (() => Uint8Array)[] = [
      () => encodeStartupMessage([['user', 'a\0b']]),
      () => encodePasswordMessage('pass\0word'),
      () => encodeSASLInitialResponse('SCRAM\0', null),
      () => encodeSimpleQuery('SELECT \0'),
      () => encodeParse('s\0', 'SELECT 1', []),
      () => encodeParse('s1', 'SELECT \0', []),
      () => encodeBind('p\0', 's1', [], [], []),
      () => encodeDescribe('S', 's\0'),
      () => encodeExecute('p\0', 0),
      () => encodeClose('S', 's\0'),
      () => encodeCopyFail('err\0'),
    ]
    for (let i = 0; i < cases.length; i++) {
      const fn = cases[i]
      if (fn === undefined) continue
      assert.throws(
        fn,
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
      )
    }
  })
})

describe('WireDecoder', () => {
  it('decodes all backend message variants and SSLRequest responses', () => {
    // SSLRequest 'S', 'N', 'E', and invalid byte
    const sslDec = new WireDecoder()
    sslDec.push(new Uint8Array([83])) // 'S'
    assert.deepEqual(sslDec.readSslResponse(), { kind: 'ssl', accepted: true })
    sslDec.push(new Uint8Array([78])) // 'N'
    assert.deepEqual(sslDec.readSslResponse(), { kind: 'ssl', accepted: false })

    const errFrame = frame('E', concatChunks([new Uint8Array([86]), cstr('FATAL'), new Uint8Array([67]), cstr('08000'), new Uint8Array([77]), cstr('no ssl'), new Uint8Array([0])]))
    sslDec.push(errFrame.subarray(0, 4))
    assert.equal(sslDec.readSslResponse(), null)
    sslDec.push(errFrame.subarray(4))
    const sslErr = sslDec.readSslResponse()
    assert.ok(sslErr !== null && sslErr.kind === 'message' && sslErr.message.kind === 'ErrorResponse')
    assert.equal(sslErr.message.fields.message, 'no ssl')

    sslDec.push(new Uint8Array([63])) // '?'
    assert.throws(
      () => sslDec.readSslResponse(),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_INVALID_MESSAGE,
    )

    // Full backend message suite
    const frames: Uint8Array[] = [
      frame('R', int32Bytes(0)),
      frame('R', int32Bytes(3)),
      frame('R', concatChunks([int32Bytes(5), new Uint8Array([1, 2, 3, 4])])),
      frame('R', concatChunks([int32Bytes(10), cstr('SCRAM-SHA-256'), cstr('SCRAM-SHA-256-PLUS'), new Uint8Array([0])])),
      frame('R', concatChunks([int32Bytes(11), new Uint8Array([65, 66])])),
      frame('R', concatChunks([int32Bytes(12), new Uint8Array([67, 68])])),
      frame('R', int32Bytes(99)),
      frame('K', concatChunks([int32Bytes(101), int32Bytes(202)])),
      frame('S', concatChunks([cstr('client_encoding'), cstr('UTF8')])),
      frame('Z', new Uint8Array([73])),
      frame('Z', new Uint8Array([84])),
      frame('Z', new Uint8Array([69])),
      frame(
        'T',
        concatChunks([
          int16Bytes(1),
          cstr('id'),
          int32Bytes(16384),
          int16Bytes(1),
          int32Bytes(23),
          int16Bytes(4),
          int32Bytes(-1),
          int16Bytes(1),
        ]),
      ),
      frame('t', concatChunks([int16Bytes(2), int32Bytes(23), int32Bytes(25)])),
      frame('D', concatChunks([int16Bytes(2), int32Bytes(2), new Uint8Array([49, 50]), int32Bytes(-1)])),
      frame('C', cstr('SELECT 1')),
      frame('I', new Uint8Array(0)),
      frame('1', new Uint8Array(0)),
      frame('2', new Uint8Array(0)),
      frame('3', new Uint8Array(0)),
      frame('n', new Uint8Array(0)),
      frame('s', new Uint8Array(0)),
      frame('N', concatChunks([new Uint8Array([86]), cstr('NOTICE'), new Uint8Array([77]), cstr('hi'), new Uint8Array([0])])),
      frame('A', concatChunks([int32Bytes(77), cstr('events'), cstr('payload')])),
      frame('v', concatChunks([int32Bytes(0), int32Bytes(2), cstr('_pq_.a'), cstr('_pq_.b')])),
      frame('G', concatChunks([new Uint8Array([0]), int16Bytes(2), int16Bytes(0), int16Bytes(0)])),
      frame('H', concatChunks([new Uint8Array([1]), int16Bytes(1), int16Bytes(1)])),
      frame('W', concatChunks([new Uint8Array([0]), int16Bytes(0)])),
      frame('d', new Uint8Array([11, 22, 33])),
      frame('c', new Uint8Array(0)),
    ]

    const stream = concatChunks(frames)

    // 1-byte streaming fuzz
    const dec1 = new WireDecoder()
    const out1: BackendMessage[] = []
    for (let i = 0; i < stream.length; i++) {
      dec1.push(stream.subarray(i, i + 1))
      let msg = dec1.nextMessage()
      while (msg !== null) {
        out1.push(msg)
        msg = dec1.nextMessage()
      }
    }
    assert.equal(dec1.bufferedBytes, 0)
    assert.equal(out1.length, frames.length)

    // Deterministic pseudo-random chunk sizes
    const dec2 = new WireDecoder()
    const out2: BackendMessage[] = []
    let seed = 0x12345678
    let offset = 0
    while (offset < stream.length) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0
      const step = 1 + (seed % 19)
      const end = offset + step > stream.length ? stream.length : offset + step
      dec2.push(stream.subarray(offset, end))
      offset = end
      let msg = dec2.nextMessage()
      while (msg !== null) {
        out2.push(msg)
        msg = dec2.nextMessage()
      }
    }
    assert.deepEqual(out2, out1)

    // Spot check NegotiateProtocolVersion ('v') and NoticeResponse ('N')
    const neg = out1[24]
    assert.ok(neg !== undefined && neg.kind === 'NegotiateProtocolVersion')
    assert.equal(neg.newestMinorVersion, 0)
    assert.deepEqual(neg.unrecognizedOptions, ['_pq_.a', '_pq_.b'])
  })

  it('rejects msgLen < 4 (2001) and msgLen > maxMessageBytes (2003) before allocation', () => {
    const decSmall = new WireDecoder(1024)
    decSmall.push(concatChunks([new Uint8Array([67]), int32Bytes(3)]))
    assert.throws(
      () => decSmall.nextMessage(),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_INVALID_MESSAGE,
    )

    const decCap = new WireDecoder(1024)
    decCap.push(concatChunks([new Uint8Array([68]), int32Bytes(2048)]))
    assert.throws(
      () => decCap.nextMessage(),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MAX_MESSAGE_SIZE,
    )
  })

  it('shrinks oversized buffer to 0 when drained and compacts to 16384 on small unread tail', () => {
    const dec = new WireDecoder()
    const largePayload = new Uint8Array(80_000)
    const largeFrame = frame('d', largePayload)
    const smallTail = frame('Z', new Uint8Array([73]))

    // Push large frame + partial small tail so tail remains unread after first nextMessage
    dec.push(concatChunks([largeFrame, smallTail.subarray(0, 3)]))
    assert.ok(dec.bufferCapacity > 65536)

    const first = dec.nextMessage()
    assert.ok(first !== null && first.kind === 'CopyData')
    assert.equal(first.data.length, 80_000)
    // Tail compaction: buffer > 65536 with unread tail (3 bytes <= 16384) compacts to 16384
    assert.equal(dec.bufferedBytes, 3)
    assert.equal(dec.bufferCapacity, 16384)

    dec.push(smallTail.subarray(3))
    const second = dec.nextMessage()
    assert.deepEqual(second, { kind: 'ReadyForQuery', txStatus: 'I' })
    assert.equal(dec.bufferedBytes, 0)

    // Full drain shrink: oversized buffer (> 65536) resets to 0 capacity when completely drained
    dec.push(largeFrame)
    assert.ok(dec.bufferCapacity > 65536)
    const third = dec.nextMessage()
    assert.ok(third !== null && third.kind === 'CopyData')
    assert.equal(dec.bufferedBytes, 0)
    assert.equal(dec.bufferCapacity, 0)
  })

  it('scans DataRow frames in-place via nextMessageWithRowHandler and scanDataRowInPlace', () => {
    const dec = new WireDecoder()
    const row1 = frame(
      'D',
      concatChunks([
        int16Bytes(3),
        int32Bytes(2),
        new Uint8Array([49, 50]),
        int32Bytes(-1),
        int32Bytes(0),
      ]),
    )
    const row2 = frame('D', concatChunks([int16Bytes(1), int32Bytes(1), new Uint8Array([65])]))
    const done = frame('C', cstr('SELECT 2'))
    dec.push(concatChunks([row1, row2, done]))

    const scannedRows: (readonly (string | null)[])[] = []
    const utf8 = new TextDecoder()
    const onRow = (buf: Uint8Array, start: number, end: number): void => {
      const cells: (string | null)[] = []
      const count = scanDataRowInPlace(buf, start, end, (_colIndex, cellBuf, offset, length) => {
        if (length === -1) {
          cells.push(null)
        } else {
          cells.push(utf8.decode(cellBuf.subarray(offset, offset + length)))
        }
      })
      // Simulate trailing missing column fill for 3-column schema
      for (let i = count; i < 3; i++) {
        cells.push(null)
      }
      scannedRows.push(cells)
    }

    assert.equal(dec.nextMessageWithRowHandler(onRow), 'handled')
    assert.equal(dec.nextMessageWithRowHandler(onRow), 'handled')
    assert.deepEqual(dec.nextMessageWithRowHandler(onRow), {
      kind: 'CommandComplete',
      tag: 'SELECT 2',
    })
    assert.equal(dec.nextMessageWithRowHandler(onRow), null)
    assert.deepEqual(scannedRows, [
      ['12', null, ''],
      ['A', null, null],
    ])

    // Corrupt colLen < -1 throws PG_ERR_INVALID_MESSAGE (2001)
    const badColLen = frame('D', concatChunks([int16Bytes(1), int32Bytes(-2)]))
    const decBad = new WireDecoder()
    decBad.push(badColLen)
    assert.throws(
      () => decBad.nextMessageWithRowHandler(onRow),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_INVALID_MESSAGE,
    )

    // Truncated DataRow column payload throws PG_ERR_INVALID_MESSAGE (2001)
    const truncated = frame('D', concatChunks([int16Bytes(1), int32Bytes(10), new Uint8Array([1, 2])]))
    const decTrunc = new WireDecoder()
    decTrunc.push(truncated)
    assert.throws(
      () => decTrunc.nextMessageWithRowHandler(onRow),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_INVALID_MESSAGE,
    )
  })
})
