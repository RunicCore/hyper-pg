import { Buffer } from '#buffer'
import { U8x16 } from '#simd'
import {
  PG_ERR_INVALID_MESSAGE,
  PG_ERR_MAX_MESSAGE_SIZE,
  parseDiagnosticFields,
  pgProtocolError,
} from '../errors.ts'
import { copyBytes, createUtf8Decoder, utf8Text } from '../types/utf8.ts'
import type {
  BackendMessage,
  PgFieldDescription,
  PgFormatCode,
  PgTxStatus,
} from './messages.ts'

const DEFAULT_MAX_MESSAGE_BYTES = 512 * 1024 * 1024
const SHRINK_THRESHOLD_BYTES = 65536
const COMPACT_TAIL_BYTES = 16384
const INITIAL_BUFFER_BYTES = 4096

export type SslResponseResult =
  | { readonly kind: 'ssl'; readonly accepted: boolean }
  | { readonly kind: 'message'; readonly message: BackendMessage }

function readByteChecked(buf: Uint8Array, pos: number, end: number): number {
  if (pos >= end) {
    throw pgProtocolError(PG_ERR_INVALID_MESSAGE, 'Truncated PostgreSQL wire message')
  }
  const b = buf[pos]
  if (b === undefined) {
    throw pgProtocolError(PG_ERR_INVALID_MESSAGE, 'Truncated PostgreSQL wire message')
  }
  return b
}

function readInt16BE(buf: Uint8Array, pos: number, end: number): number {
  if (pos + 2 > end) {
    throw pgProtocolError(PG_ERR_INVALID_MESSAGE, 'Truncated Int16 in PostgreSQL wire message')
  }
  const b0 = buf[pos] ?? 0
  const b1 = buf[pos + 1] ?? 0
  const v = (b0 << 8) | b1
  return (v & 0x8000) !== 0 ? v - 0x10000 : v
}

function readInt32BE(buf: Uint8Array, pos: number, end: number): number {
  if (pos + 4 > end) {
    throw pgProtocolError(PG_ERR_INVALID_MESSAGE, 'Truncated Int32 in PostgreSQL wire message')
  }
  const b0 = buf[pos] ?? 0
  const b1 = buf[pos + 1] ?? 0
  const b2 = buf[pos + 2] ?? 0
  const b3 = buf[pos + 3] ?? 0
  return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
}

function readUint32BE(buf: Uint8Array, pos: number, end: number): number {
  return readInt32BE(buf, pos, end) >>> 0
}

function parseFormatCode(value: number): PgFormatCode {
  if (value === 0) return 0
  if (value === 1) return 1
  throw pgProtocolError(PG_ERR_INVALID_MESSAGE, `Invalid PostgreSQL format code: ${value}`)
}

function readCStringEnd(buf: Uint8Array, pos: number, end: number): number {
  const nulPos = pos >= buf.length ? -1 : U8x16.findByte(buf, pos, 0)
  if (nulPos === -1 || nulPos >= end) {
    throw pgProtocolError(PG_ERR_INVALID_MESSAGE, 'Unterminated C-string in PostgreSQL wire message')
  }
  return nulPos
}

export type DataRowCellVisitor = (
  colIndex: number,
  buf: Uint8Array,
  offset: number,
  length: number,
) => void

export function scanDataRowInPlace(
  buf: Uint8Array,
  start: number,
  end: number,
  onCell: DataRowCellVisitor,
): number {
  const count = readInt16BE(buf, start, end)
  if (count < 0) {
    throw pgProtocolError(PG_ERR_INVALID_MESSAGE, `Negative DataRow column count: ${count}`)
  }
  let pos = start + 2
  for (let i = 0; i < count; i++) {
    const colLen = readInt32BE(buf, pos, end)
    pos += 4
    if (colLen === -1) {
      onCell(i, buf, pos, -1)
    } else if (colLen < 0 || pos + colLen > end) {
      throw pgProtocolError(PG_ERR_INVALID_MESSAGE, `Invalid DataRow column length: ${colLen}`)
    } else {
      onCell(i, buf, pos, colLen)
      pos += colLen
    }
  }
  return count
}

export class WireDecoder {
  private buf: Uint8Array = Buffer.allocUnsafe(0)
  private readPos = 0
  private writePos = 0
  private readonly maxMessageBytes: number
  private readonly textDecoder = createUtf8Decoder()

  constructor(maxMessageBytes = DEFAULT_MAX_MESSAGE_BYTES) {
    if (!Number.isInteger(maxMessageBytes) || maxMessageBytes < 4) {
      throw pgProtocolError(
        PG_ERR_INVALID_MESSAGE,
        `maxMessageBytes must be an integer >= 4 (got ${maxMessageBytes})`,
      )
    }
    this.maxMessageBytes = maxMessageBytes
  }

  get bufferedBytes(): number {
    return this.writePos - this.readPos
  }

  get bufferCapacity(): number {
    return this.buf.length
  }

  push(chunk: Uint8Array): void {
    if (chunk.length === 0) {
      return
    }
    const unread = this.writePos - this.readPos
    const needed = unread + chunk.length

    if (this.buf.length - this.writePos >= chunk.length) {
      this.buf.set(chunk, this.writePos)
      this.writePos += chunk.length
      return
    }

    if (this.buf.length >= needed) {
      if (unread > 0 && this.readPos > 0) {
        const src = this.buf
        const offset = this.readPos
        for (let i = 0; i < unread; i += 1) {
          src[i] = src[offset + i] ?? 0
        }
      }
      this.buf.set(chunk, unread)
      this.readPos = 0
      this.writePos = needed
      return
    }

    let nextCap = this.buf.length === 0 ? INITIAL_BUFFER_BYTES : this.buf.length
    while (nextCap < needed) {
      nextCap *= 2
    }
    const next = Buffer.allocUnsafe(nextCap)
    if (unread > 0) {
      next.set(this.buf.subarray(this.readPos, this.writePos), 0)
    }
    next.set(chunk, unread)
    this.buf = next
    this.readPos = 0
    this.writePos = needed
  }

  readSslResponse(): SslResponseResult | null {
    if (this.writePos - this.readPos < 1) {
      return null
    }
    const first = this.buf[this.readPos]
    if (first === 83) {
      // 'S'
      this.readPos += 1
      this.maybeCompactOrShrink()
      return { kind: 'ssl', accepted: true }
    }
    if (first === 78) {
      // 'N'
      this.readPos += 1
      this.maybeCompactOrShrink()
      return { kind: 'ssl', accepted: false }
    }
    if (first === 69) {
      // 'E' (ErrorResponse)
      const message = this.nextMessage()
      return message === null ? null : { kind: 'message', message }
    }
    throw pgProtocolError(
      PG_ERR_INVALID_MESSAGE,
      `Unexpected SSLRequest response byte: ${String(first)}`,
    )
  }

  private readNextFrameEnd(): number {
    const unread = this.writePos - this.readPos
    if (unread < 5) {
      return -1
    }
    const msgLen = readInt32BE(this.buf, this.readPos + 1, this.writePos)
    if (msgLen < 4) {
      throw pgProtocolError(
        PG_ERR_INVALID_MESSAGE,
        `Invalid PostgreSQL message length: ${msgLen}`,
      )
    }
    if (msgLen > this.maxMessageBytes) {
      throw pgProtocolError(
        PG_ERR_MAX_MESSAGE_SIZE,
        `PostgreSQL message length ${msgLen} exceeds maxMessageBytes (${this.maxMessageBytes})`,
      )
    }
    const totalLen = 1 + msgLen
    if (unread < totalLen) {
      return -1
    }
    return this.readPos + totalLen
  }

  nextMessage(): BackendMessage | null {
    const payloadEnd = this.readNextFrameEnd()
    if (payloadEnd === -1) {
      return null
    }
    const tag = this.buf[this.readPos] ?? 0
    const payloadStart = this.readPos + 5
    const message = this.decodeMessage(tag, payloadStart, payloadEnd)

    this.readPos = payloadEnd
    this.maybeCompactOrShrink()
    return message
  }

  nextMessageWithRowHandler(
    onDataRow: (buf: Uint8Array, payloadStart: number, payloadEnd: number) => void,
  ): BackendMessage | 'handled' | null {
    const payloadEnd = this.readNextFrameEnd()
    if (payloadEnd === -1) {
      return null
    }
    const tag = this.buf[this.readPos] ?? 0
    const payloadStart = this.readPos + 5
    if (tag === 68) {
      // 'D' DataRow: invoke handler before advancing readPos or compacting this.buf
      onDataRow(this.buf, payloadStart, payloadEnd)
      this.readPos = payloadEnd
      this.maybeCompactOrShrink()
      return 'handled'
    }
    const message = this.decodeMessage(tag, payloadStart, payloadEnd)
    this.readPos = payloadEnd
    this.maybeCompactOrShrink()
    return message
  }

  private maybeCompactOrShrink(): void {
    if (this.readPos === this.writePos) {
      this.readPos = 0
      this.writePos = 0
      if (this.buf.length > SHRINK_THRESHOLD_BYTES) {
        this.buf = Buffer.allocUnsafe(0)
      }
      return
    }
    const unread = this.writePos - this.readPos
    if (this.buf.length > SHRINK_THRESHOLD_BYTES && unread <= COMPACT_TAIL_BYTES) {
      const next = Buffer.allocUnsafe(COMPACT_TAIL_BYTES)
      next.set(this.buf.subarray(this.readPos, this.writePos), 0)
      this.buf = next
      this.readPos = 0
      this.writePos = unread
    }
  }

  private decodeMessage(tag: number, start: number, end: number): BackendMessage {
    switch (tag) {
      case 82: // 'R' Authentication*
        return this.decodeAuthentication(start, end)
      case 75: // 'K' BackendKeyData
        return this.decodeBackendKeyData(start, end)
      case 83: // 'S' ParameterStatus
        return this.decodeParameterStatus(start, end)
      case 90: // 'Z' ReadyForQuery
        return this.decodeReadyForQuery(start, end)
      case 84: // 'T' RowDescription
        return this.decodeRowDescription(start, end)
      case 116: // 't' ParameterDescription
        return this.decodeParameterDescription(start, end)
      case 68: // 'D' DataRow
        return this.decodeDataRow(start, end)
      case 67: // 'C' CommandComplete
        return this.decodeCommandComplete(start, end)
      case 73: // 'I' EmptyQueryResponse
        return { kind: 'EmptyQueryResponse' }
      case 49: // '1' ParseComplete
        return { kind: 'ParseComplete' }
      case 50: // '2' BindComplete
        return { kind: 'BindComplete' }
      case 51: // '3' CloseComplete
        return { kind: 'CloseComplete' }
      case 110: // 'n' NoData
        return { kind: 'NoData' }
      case 115: // 's' PortalSuspended
        return { kind: 'PortalSuspended' }
      case 69: // 'E' ErrorResponse
        return {
          kind: 'ErrorResponse',
          fields: parseDiagnosticFields(this.buf, start, end, this.textDecoder),
        }
      case 78: // 'N' NoticeResponse
        return {
          kind: 'NoticeResponse',
          fields: parseDiagnosticFields(this.buf, start, end, this.textDecoder),
        }
      case 65: // 'A' NotificationResponse
        return this.decodeNotificationResponse(start, end)
      case 118: // 'v' NegotiateProtocolVersion
        return this.decodeNegotiateProtocolVersion(start, end)
      case 71: // 'G' CopyInResponse
        return this.decodeCopyResponse('CopyInResponse', start, end)
      case 72: // 'H' CopyOutResponse
        return this.decodeCopyResponse('CopyOutResponse', start, end)
      case 87: // 'W' CopyBothResponse
        return this.decodeCopyResponse('CopyBothResponse', start, end)
      case 100: // 'd' CopyData
        return { kind: 'CopyData', data: copyBytes(this.buf, start, end) }
      case 99: // 'c' CopyDone
        return { kind: 'CopyDone' }
      default:
        throw pgProtocolError(
          PG_ERR_INVALID_MESSAGE,
          `Unknown PostgreSQL backend message tag: 0x${tag.toString(16)}`,
        )
    }
  }

  private decodeAuthentication(start: number, end: number): BackendMessage {
    const authType = readInt32BE(this.buf, start, end)
    const pos = start + 4
    switch (authType) {
      case 0:
        return { kind: 'AuthenticationOk' }
      case 3:
        return { kind: 'AuthenticationCleartextPassword' }
      case 5: {
        if (pos + 4 > end) {
          throw pgProtocolError(
            PG_ERR_INVALID_MESSAGE,
            'Truncated AuthenticationMD5Password salt',
          )
        }
        return {
          kind: 'AuthenticationMD5Password',
          salt: copyBytes(this.buf, pos, pos + 4),
        }
      }
      case 10: {
        const mechanisms: string[] = []
        let cur = pos
        while (cur < end) {
          if (this.buf[cur] === 0) {
            break
          }
          const nul = readCStringEnd(this.buf, cur, end)
          mechanisms.push(utf8Text(this.buf, cur, nul - cur, this.textDecoder))
          cur = nul + 1
        }
        return { kind: 'AuthenticationSASL', mechanisms }
      }
      case 11:
        return {
          kind: 'AuthenticationSASLContinue',
          data: copyBytes(this.buf, pos, end),
        }
      case 12:
        return {
          kind: 'AuthenticationSASLFinal',
          data: copyBytes(this.buf, pos, end),
        }
      default:
        return { kind: 'AuthenticationUnsupported', authType }
    }
  }

  private decodeBackendKeyData(start: number, end: number): BackendMessage {
    if (end - start !== 8) {
      throw pgProtocolError(
        PG_ERR_INVALID_MESSAGE,
        `Invalid BackendKeyData payload length: ${end - start}`,
      )
    }
    const processId = readInt32BE(this.buf, start, end)
    const secretKey = readInt32BE(this.buf, start + 4, end)
    return { kind: 'BackendKeyData', processId, secretKey }
  }

  private decodeParameterStatus(start: number, end: number): BackendMessage {
    const nameEnd = readCStringEnd(this.buf, start, end)
    const name = utf8Text(this.buf, start, nameEnd - start, this.textDecoder)
    const valStart = nameEnd + 1
    const valEnd = readCStringEnd(this.buf, valStart, end)
    const value = utf8Text(this.buf, valStart, valEnd - valStart, this.textDecoder)
    return { kind: 'ParameterStatus', name, value }
  }

  private decodeReadyForQuery(start: number, end: number): BackendMessage {
    if (end - start !== 1) {
      throw pgProtocolError(
        PG_ERR_INVALID_MESSAGE,
        `Invalid ReadyForQuery payload length: ${end - start}`,
      )
    }
    const statusByte = readByteChecked(this.buf, start, end)
    let txStatus: PgTxStatus
    if (statusByte === 73) {
      txStatus = 'I'
    } else if (statusByte === 84) {
      txStatus = 'T'
    } else if (statusByte === 69) {
      txStatus = 'E'
    } else {
      throw pgProtocolError(
        PG_ERR_INVALID_MESSAGE,
        `Invalid ReadyForQuery transaction status byte: ${statusByte}`,
      )
    }
    return { kind: 'ReadyForQuery', txStatus }
  }

  private decodeRowDescription(start: number, end: number): BackendMessage {
    const count = readInt16BE(this.buf, start, end)
    if (count < 0) {
      throw pgProtocolError(PG_ERR_INVALID_MESSAGE, `Negative RowDescription field count: ${count}`)
    }
    const fields: PgFieldDescription[] = []
    let pos = start + 2
    for (let i = 0; i < count; i++) {
      const nameEnd = readCStringEnd(this.buf, pos, end)
      const name = utf8Text(this.buf, pos, nameEnd - pos, this.textDecoder)
      pos = nameEnd + 1
      const tableOid = readUint32BE(this.buf, pos, end)
      pos += 4
      const columnAttr = readInt16BE(this.buf, pos, end)
      pos += 2
      const typeOid = readUint32BE(this.buf, pos, end)
      pos += 4
      const typeSize = readInt16BE(this.buf, pos, end)
      pos += 2
      const typeModifier = readInt32BE(this.buf, pos, end)
      pos += 4
      const format = parseFormatCode(readInt16BE(this.buf, pos, end))
      pos += 2
      fields.push({
        name,
        tableOid,
        columnAttr,
        typeOid,
        typeSize,
        typeModifier,
        format,
      })
    }
    return { kind: 'RowDescription', fields }
  }

  private decodeParameterDescription(start: number, end: number): BackendMessage {
    const count = readInt16BE(this.buf, start, end)
    if (count < 0) {
      throw pgProtocolError(
        PG_ERR_INVALID_MESSAGE,
        `Negative ParameterDescription count: ${count}`,
      )
    }
    const oids: number[] = []
    let pos = start + 2
    for (let i = 0; i < count; i++) {
      oids.push(readUint32BE(this.buf, pos, end))
      pos += 4
    }
    return { kind: 'ParameterDescription', oids }
  }

  private decodeDataRow(start: number, end: number): BackendMessage {
    const columns: (Uint8Array | null)[] = []
    scanDataRowInPlace(this.buf, start, end, (_colIndex, buf, offset, length) => {
      if (length === -1) {
        columns.push(null)
      } else {
        columns.push(copyBytes(buf, offset, offset + length))
      }
    })
    return { kind: 'DataRow', columns }
  }

  private decodeCommandComplete(start: number, end: number): BackendMessage {
    const tagEnd = readCStringEnd(this.buf, start, end)
    const tag = utf8Text(this.buf, start, tagEnd - start, this.textDecoder)
    return { kind: 'CommandComplete', tag }
  }

  private decodeNotificationResponse(start: number, end: number): BackendMessage {
    const processId = readInt32BE(this.buf, start, end)
    const chanStart = start + 4
    const chanEnd = readCStringEnd(this.buf, chanStart, end)
    const channel = utf8Text(this.buf, chanStart, chanEnd - chanStart, this.textDecoder)
    const payloadStart = chanEnd + 1
    const payloadEnd = readCStringEnd(this.buf, payloadStart, end)
    const payload = utf8Text(this.buf, payloadStart, payloadEnd - payloadStart, this.textDecoder)
    return { kind: 'NotificationResponse', processId, channel, payload }
  }

  private decodeNegotiateProtocolVersion(start: number, end: number): BackendMessage {
    const newestMinorVersion = readInt32BE(this.buf, start, end)
    const count = readInt32BE(this.buf, start + 4, end)
    if (count < 0) {
      throw pgProtocolError(
        PG_ERR_INVALID_MESSAGE,
        `Negative NegotiateProtocolVersion option count: ${count}`,
      )
    }
    const unrecognizedOptions: string[] = []
    let pos = start + 8
    for (let i = 0; i < count; i++) {
      const optEnd = readCStringEnd(this.buf, pos, end)
      unrecognizedOptions.push(utf8Text(this.buf, pos, optEnd - pos, this.textDecoder))
      pos = optEnd + 1
    }
    return {
      kind: 'NegotiateProtocolVersion',
      newestMinorVersion,
      unrecognizedOptions,
    }
  }

  private decodeCopyResponse(
    kind: 'CopyInResponse' | 'CopyOutResponse' | 'CopyBothResponse',
    start: number,
    end: number,
  ): BackendMessage {
    const overallFormat = parseFormatCode(readByteChecked(this.buf, start, end))
    const count = readInt16BE(this.buf, start + 1, end)
    if (count < 0) {
      throw pgProtocolError(PG_ERR_INVALID_MESSAGE, `Negative ${kind} column count: ${count}`)
    }
    const columnFormats: PgFormatCode[] = []
    let pos = start + 3
    for (let i = 0; i < count; i++) {
      columnFormats.push(parseFormatCode(readInt16BE(this.buf, pos, end)))
      pos += 2
    }
    return { kind, overallFormat, columnFormats }
  }
}
