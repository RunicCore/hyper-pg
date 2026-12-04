import { validateNoNul } from '../ident.ts'
import type { PgFormatCode } from './messages.ts'

const PROTOCOL_VERSION_3_0 = 196608 // 0x00030000
const SSL_REQUEST_CODE = 80877103 // 0x04d2162f
const CANCEL_REQUEST_CODE = 80877102 // 0x04d2162e
const DEFAULT_CURSOR_CAPACITY = 4096
const CURSOR_SHRINK_THRESHOLD = 65536

function writeInt16BEAt(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = (value >>> 8) & 0xff
  buf[offset + 1] = value & 0xff
}

function writeInt32BEAt(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = (value >>> 24) & 0xff
  buf[offset + 1] = (value >>> 16) & 0xff
  buf[offset + 2] = (value >>> 8) & 0xff
  buf[offset + 3] = value & 0xff
}

export class WireWriteCursor {
  private buf: Uint8Array
  private pos = 0
  private readonly initialCapacity: number
  private readonly textEncoder = new TextEncoder()
  private readonly floatScratch = new Uint8Array(8)
  private readonly floatView = new DataView(this.floatScratch.buffer)

  constructor(initialCapacity = DEFAULT_CURSOR_CAPACITY) {
    const cap =
      Number.isInteger(initialCapacity) && initialCapacity > 0
        ? initialCapacity
        : DEFAULT_CURSOR_CAPACITY
    this.initialCapacity = cap
    this.buf = new Uint8Array(cap)
  }

  get length(): number {
    return this.pos
  }

  get capacity(): number {
    return this.buf.length
  }

  reset(): void {
    this.pos = 0
  }

  shrinkIfOversized(): void {
    if (this.buf.length > CURSOR_SHRINK_THRESHOLD) {
      this.buf = new Uint8Array(this.initialCapacity)
      this.pos = 0
    }
  }

  view(): Uint8Array {
    return this.buf.subarray(0, this.pos)
  }

  toUint8Array(): Uint8Array {
    return this.buf.slice(0, this.pos)
  }

  writeByte(value: number): void {
    this.ensureCapacity(1)
    this.buf[this.pos] = value & 0xff
    this.pos += 1
  }

  writeInt16BE(value: number): void {
    this.ensureCapacity(2)
    writeInt16BEAt(this.buf, this.pos, value)
    this.pos += 2
  }

  writeInt32BE(value: number): void {
    this.ensureCapacity(4)
    writeInt32BEAt(this.buf, this.pos, value)
    this.pos += 4
  }

  writeInt64BE(value: bigint): void {
    this.ensureCapacity(8)
    const v = value < 0n ? value + (1n << 64n) : value
    this.buf[this.pos] = Number((v >> 56n) & 0xffn)
    this.buf[this.pos + 1] = Number((v >> 48n) & 0xffn)
    this.buf[this.pos + 2] = Number((v >> 40n) & 0xffn)
    this.buf[this.pos + 3] = Number((v >> 32n) & 0xffn)
    this.buf[this.pos + 4] = Number((v >> 24n) & 0xffn)
    this.buf[this.pos + 5] = Number((v >> 16n) & 0xffn)
    this.buf[this.pos + 6] = Number((v >> 8n) & 0xffn)
    this.buf[this.pos + 7] = Number(v & 0xffn)
    this.pos += 8
  }

  writeFloat32BE(value: number): void {
    this.ensureCapacity(4)
    this.floatView.setFloat32(0, value, false)
    this.buf[this.pos] = this.floatScratch[0] ?? 0
    this.buf[this.pos + 1] = this.floatScratch[1] ?? 0
    this.buf[this.pos + 2] = this.floatScratch[2] ?? 0
    this.buf[this.pos + 3] = this.floatScratch[3] ?? 0
    this.pos += 4
  }

  writeFloat64BE(value: number): void {
    this.ensureCapacity(8)
    this.floatView.setFloat64(0, value, false)
    this.buf[this.pos] = this.floatScratch[0] ?? 0
    this.buf[this.pos + 1] = this.floatScratch[1] ?? 0
    this.buf[this.pos + 2] = this.floatScratch[2] ?? 0
    this.buf[this.pos + 3] = this.floatScratch[3] ?? 0
    this.buf[this.pos + 4] = this.floatScratch[4] ?? 0
    this.buf[this.pos + 5] = this.floatScratch[5] ?? 0
    this.buf[this.pos + 6] = this.floatScratch[6] ?? 0
    this.buf[this.pos + 7] = this.floatScratch[7] ?? 0
    this.pos += 8
  }

  writeBytes(data: Uint8Array): void {
    if (data.length === 0) {
      return
    }
    this.ensureCapacity(data.length)
    this.buf.set(data, this.pos)
    this.pos += data.length
  }

  writeLengthPrefixedBytes(data: Uint8Array): void {
    this.writeInt32BE(data.length)
    this.writeBytes(data)
  }

  writeUtf8LengthPrefixed(value: string): void {
    if (value.length === 0) {
      this.writeInt32BE(0)
      return
    }
    this.ensureCapacity(4 + value.length * 3)
    const lenPos = this.pos
    this.pos += 4
    const encoded = this.textEncoder.encodeInto(value, this.buf.subarray(this.pos))
    const written = encoded.written ?? 0
    writeInt32BEAt(this.buf, lenPos, written)
    this.pos += written
  }

  writeCString(value: string, label: string): void {
    validateNoNul(value, label)
    if (value.length === 0) {
      this.ensureCapacity(1)
      this.buf[this.pos] = 0
      this.pos += 1
      return
    }
    this.ensureCapacity(value.length * 3 + 1)
    const encoded = this.textEncoder.encodeInto(value, this.buf.subarray(this.pos))
    this.pos += encoded.written ?? 0
    this.buf[this.pos] = 0
    this.pos += 1
  }

  writeSSLRequest(): void {
    this.ensureCapacity(8)
    writeInt32BEAt(this.buf, this.pos, 8)
    writeInt32BEAt(this.buf, this.pos + 4, SSL_REQUEST_CODE)
    this.pos += 8
  }

  writeCancelRequest(processId: number, secretKey: number): void {
    this.ensureCapacity(16)
    writeInt32BEAt(this.buf, this.pos, 16)
    writeInt32BEAt(this.buf, this.pos + 4, CANCEL_REQUEST_CODE)
    writeInt32BEAt(this.buf, this.pos + 8, processId)
    writeInt32BEAt(this.buf, this.pos + 12, secretKey)
    this.pos += 16
  }

  writeStartupMessage(params: readonly (readonly [string, string])[]): void {
    const startPos = this.pos
    try {
      this.ensureCapacity(8)
      const lenPos = this.pos
      this.pos += 4
      this.writeInt32BE(PROTOCOL_VERSION_3_0)
      for (let i = 0; i < params.length; i++) {
        const pair = params[i]
        if (pair === undefined) continue
        this.writeCString(pair[0], 'startup parameter name')
        this.writeCString(pair[1], 'startup parameter value')
      }
      this.writeByte(0)
      writeInt32BEAt(this.buf, lenPos, this.pos - lenPos)
    } catch (err) {
      this.pos = startPos
      throw err
    }
  }

  writePasswordMessage(password: string): void {
    const startPos = this.pos
    try {
      const lenPos = this.beginFrame(112) // 'p'
      this.writeCString(password, 'password')
      this.endFrame(lenPos)
    } catch (err) {
      this.pos = startPos
      throw err
    }
  }

  writeSASLInitialResponse(mechanism: string, initialResponse: Uint8Array | null): void {
    const startPos = this.pos
    try {
      const lenPos = this.beginFrame(112) // 'p'
      this.writeCString(mechanism, 'SASL mechanism')
      if (initialResponse === null) {
        this.writeInt32BE(-1)
      } else {
        this.writeInt32BE(initialResponse.length)
        this.writeBytes(initialResponse)
      }
      this.endFrame(lenPos)
    } catch (err) {
      this.pos = startPos
      throw err
    }
  }

  writeSASLResponse(data: Uint8Array): void {
    const lenPos = this.beginFrame(112) // 'p'
    this.writeBytes(data)
    this.endFrame(lenPos)
  }

  writeSimpleQuery(sql: string): void {
    const startPos = this.pos
    try {
      const lenPos = this.beginFrame(81) // 'Q'
      this.writeCString(sql, 'SQL query')
      this.endFrame(lenPos)
    } catch (err) {
      this.pos = startPos
      throw err
    }
  }

  writeParse(statementName: string, sql: string, paramOids: readonly number[]): void {
    const startPos = this.pos
    try {
      const lenPos = this.beginFrame(80) // 'P'
      this.writeCString(statementName, 'statement name')
      this.writeCString(sql, 'SQL query')
      this.writeInt16BE(paramOids.length)
      if (paramOids.length > 0) {
        this.ensureCapacity(paramOids.length * 4)
        for (let i = 0; i < paramOids.length; i++) {
          writeInt32BEAt(this.buf, this.pos, paramOids[i] ?? 0)
          this.pos += 4
        }
      }
      this.endFrame(lenPos)
    } catch (err) {
      this.pos = startPos
      throw err
    }
  }

  writeBind(
    portalName: string,
    statementName: string,
    paramFormats: readonly PgFormatCode[],
    params: readonly (Uint8Array | null)[],
    resultFormats: readonly PgFormatCode[],
  ): void {
    const startPos = this.pos
    try {
      const lenPos = this.beginFrame(66) // 'B'
      this.writeCString(portalName, 'portal name')
      this.writeCString(statementName, 'statement name')

      this.writeInt16BE(paramFormats.length)
      if (paramFormats.length > 0) {
        this.ensureCapacity(paramFormats.length * 2)
        for (let i = 0; i < paramFormats.length; i++) {
          writeInt16BEAt(this.buf, this.pos, paramFormats[i] ?? 0)
          this.pos += 2
        }
      }

      this.writeInt16BE(params.length)
      for (let i = 0; i < params.length; i++) {
        const p = params[i]
        if (p === null || p === undefined) {
          this.writeInt32BE(-1)
        } else {
          this.writeInt32BE(p.length)
          this.writeBytes(p)
        }
      }

      this.writeInt16BE(resultFormats.length)
      if (resultFormats.length > 0) {
        this.ensureCapacity(resultFormats.length * 2)
        for (let i = 0; i < resultFormats.length; i++) {
          writeInt16BEAt(this.buf, this.pos, resultFormats[i] ?? 0)
          this.pos += 2
        }
      }

      this.endFrame(lenPos)
    } catch (err) {
      this.pos = startPos
      throw err
    }
  }

  writeBindCustom(
    portalName: string,
    statementName: string,
    paramCount: number,
    writeParamFormats: (cursor: WireWriteCursor) => void,
    writeParamValues: (cursor: WireWriteCursor) => void,
    resultFormats: readonly PgFormatCode[],
  ): void {
    const startPos = this.pos
    try {
      const lenPos = this.beginFrame(66) // 'B'
      this.writeCString(portalName, 'portal name')
      this.writeCString(statementName, 'statement name')

      this.writeInt16BE(paramCount)
      if (paramCount > 0) {
        writeParamFormats(this)
      }

      this.writeInt16BE(paramCount)
      if (paramCount > 0) {
        writeParamValues(this)
      }

      this.writeInt16BE(resultFormats.length)
      if (resultFormats.length > 0) {
        this.ensureCapacity(resultFormats.length * 2)
        for (let i = 0; i < resultFormats.length; i++) {
          writeInt16BEAt(this.buf, this.pos, resultFormats[i] ?? 0)
          this.pos += 2
        }
      }

      this.endFrame(lenPos)
    } catch (err) {
      this.pos = startPos
      throw err
    }
  }

  writeDescribe(target: 'S' | 'P', name: string): void {
    const startPos = this.pos
    try {
      const lenPos = this.beginFrame(68) // 'D'
      this.writeByte(target === 'S' ? 83 : 80)
      this.writeCString(name, 'describe target name')
      this.endFrame(lenPos)
    } catch (err) {
      this.pos = startPos
      throw err
    }
  }

  writeExecute(portalName: string, maxRows: number): void {
    const startPos = this.pos
    try {
      const lenPos = this.beginFrame(69) // 'E'
      this.writeCString(portalName, 'portal name')
      this.writeInt32BE(maxRows)
      this.endFrame(lenPos)
    } catch (err) {
      this.pos = startPos
      throw err
    }
  }

  writeClose(target: 'S' | 'P', name: string): void {
    const startPos = this.pos
    try {
      const lenPos = this.beginFrame(67) // 'C'
      this.writeByte(target === 'S' ? 83 : 80)
      this.writeCString(name, 'close target name')
      this.endFrame(lenPos)
    } catch (err) {
      this.pos = startPos
      throw err
    }
  }

  writeFlush(): void {
    this.writeEmptyTagged(72) // 'H'
  }

  writeSync(): void {
    this.writeEmptyTagged(83) // 'S'
  }

  writeCopyData(data: Uint8Array): void {
    const lenPos = this.beginFrame(100) // 'd'
    this.writeBytes(data)
    this.endFrame(lenPos)
  }

  writeCopyDone(): void {
    this.writeEmptyTagged(99) // 'c'
  }

  writeCopyFail(message: string): void {
    const startPos = this.pos
    try {
      const lenPos = this.beginFrame(102) // 'f'
      this.writeCString(message, 'CopyFail message')
      this.endFrame(lenPos)
    } catch (err) {
      this.pos = startPos
      throw err
    }
  }

  writeTerminate(): void {
    this.writeEmptyTagged(88) // 'X'
  }

  private ensureCapacity(extra: number): void {
    const needed = this.pos + extra
    if (needed <= this.buf.length) {
      return
    }
    let nextCap = this.buf.length > 0 ? this.buf.length : 256
    while (nextCap < needed) {
      nextCap *= 2
    }
    const next = new Uint8Array(nextCap)
    if (this.pos > 0) {
      next.set(this.buf.subarray(0, this.pos), 0)
    }
    this.buf = next
  }

  private beginFrame(tag: number): number {
    this.ensureCapacity(5)
    this.buf[this.pos] = tag & 0xff
    const lenPos = this.pos + 1
    this.pos += 5
    return lenPos
  }

  private endFrame(lenPos: number): void {
    writeInt32BEAt(this.buf, lenPos, this.pos - lenPos)
  }

  private writeEmptyTagged(tag: number): void {
    this.ensureCapacity(5)
    this.buf[this.pos] = tag & 0xff
    writeInt32BEAt(this.buf, this.pos + 1, 4)
    this.pos += 5
  }
}

export function encodeSSLRequest(): Uint8Array {
  const c = new WireWriteCursor(8)
  c.writeSSLRequest()
  return c.toUint8Array()
}

export function encodeCancelRequest(processId: number, secretKey: number): Uint8Array {
  const c = new WireWriteCursor(16)
  c.writeCancelRequest(processId, secretKey)
  return c.toUint8Array()
}

export function encodeStartupMessage(
  params: readonly (readonly [string, string])[],
): Uint8Array {
  const c = new WireWriteCursor(256)
  c.writeStartupMessage(params)
  return c.toUint8Array()
}

export function encodePasswordMessage(password: string): Uint8Array {
  const c = new WireWriteCursor(Math.max(32, password.length * 3 + 6))
  c.writePasswordMessage(password)
  return c.toUint8Array()
}

export function encodeSASLInitialResponse(
  mechanism: string,
  initialResponse: Uint8Array | null,
): Uint8Array {
  const c = new WireWriteCursor(
    Math.max(64, mechanism.length * 3 + 10 + (initialResponse === null ? 0 : initialResponse.length)),
  )
  c.writeSASLInitialResponse(mechanism, initialResponse)
  return c.toUint8Array()
}

export function encodeSASLResponse(data: Uint8Array): Uint8Array {
  const c = new WireWriteCursor(5 + data.length)
  c.writeSASLResponse(data)
  return c.toUint8Array()
}

export function encodeSimpleQuery(sql: string): Uint8Array {
  const c = new WireWriteCursor(Math.max(64, sql.length * 3 + 6))
  c.writeSimpleQuery(sql)
  return c.toUint8Array()
}

export function encodeParse(
  statementName: string,
  sql: string,
  paramOids: readonly number[],
): Uint8Array {
  const c = new WireWriteCursor(
    Math.max(64, (statementName.length + sql.length) * 3 + 9 + paramOids.length * 4),
  )
  c.writeParse(statementName, sql, paramOids)
  return c.toUint8Array()
}

export function encodeBind(
  portalName: string,
  statementName: string,
  paramFormats: readonly PgFormatCode[],
  params: readonly (Uint8Array | null)[],
  resultFormats: readonly PgFormatCode[],
): Uint8Array {
  let paramBytes = 0
  for (let i = 0; i < params.length; i++) {
    const p = params[i]
    paramBytes += 4 + (p !== null && p !== undefined ? p.length : 0)
  }
  const c = new WireWriteCursor(
    Math.max(
      64,
      (portalName.length + statementName.length) * 3 +
        13 +
        paramFormats.length * 2 +
        paramBytes +
        resultFormats.length * 2,
    ),
  )
  c.writeBind(portalName, statementName, paramFormats, params, resultFormats)
  return c.toUint8Array()
}

export function encodeDescribe(target: 'S' | 'P', name: string): Uint8Array {
  const c = new WireWriteCursor(Math.max(32, name.length * 3 + 7))
  c.writeDescribe(target, name)
  return c.toUint8Array()
}

export function encodeExecute(portalName: string, maxRows: number): Uint8Array {
  const c = new WireWriteCursor(Math.max(32, portalName.length * 3 + 10))
  c.writeExecute(portalName, maxRows)
  return c.toUint8Array()
}

export function encodeClose(target: 'S' | 'P', name: string): Uint8Array {
  const c = new WireWriteCursor(Math.max(32, name.length * 3 + 7))
  c.writeClose(target, name)
  return c.toUint8Array()
}

export function encodeFlush(): Uint8Array {
  const c = new WireWriteCursor(5)
  c.writeFlush()
  return c.toUint8Array()
}

export function encodeSync(): Uint8Array {
  const c = new WireWriteCursor(5)
  c.writeSync()
  return c.toUint8Array()
}

export function encodeCopyData(data: Uint8Array): Uint8Array {
  const c = new WireWriteCursor(5 + data.length)
  c.writeCopyData(data)
  return c.toUint8Array()
}

export function encodeCopyDone(): Uint8Array {
  const c = new WireWriteCursor(5)
  c.writeCopyDone()
  return c.toUint8Array()
}

export function encodeCopyFail(message: string): Uint8Array {
  const c = new WireWriteCursor(Math.max(32, message.length * 3 + 6))
  c.writeCopyFail(message)
  return c.toUint8Array()
}

export function encodeTerminate(): Uint8Array {
  const c = new WireWriteCursor(5)
  c.writeTerminate()
  return c.toUint8Array()
}

export function concatChunks(chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0
  for (let i = 0; i < chunks.length; i++) {
    const c = chunks[i]
    if (c !== undefined) total += c.length
  }
  const out = new Uint8Array(total)
  let offset = 0
  for (let i = 0; i < chunks.length; i++) {
    const c = chunks[i]
    if (c !== undefined && c.length > 0) {
      out.set(c, offset)
      offset += c.length
    }
  }
  return out
}
