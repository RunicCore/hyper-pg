import { Buffer } from '#buffer'
import { validateNoNul } from '../ident.ts'
import type { PgFormatCode } from './messages.ts'

const PROTOCOL_VERSION_3_0 = 196608 // 0x00030000
const SSL_REQUEST_CODE = 80877103 // 0x04d2162f
const CANCEL_REQUEST_CODE = 80877102 // 0x04d2162e

function writeInt16BE(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = (value >>> 8) & 0xff
  buf[offset + 1] = value & 0xff
}

function writeInt32BE(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = (value >>> 24) & 0xff
  buf[offset + 1] = (value >>> 16) & 0xff
  buf[offset + 2] = (value >>> 8) & 0xff
  buf[offset + 3] = value & 0xff
}

function encodeCString(value: string, label: string): Uint8Array {
  validateNoNul(value, label)
  return Buffer.from(value, 'utf8')
}

function encodeEmptyTagged(tag: number): Uint8Array {
  const out = new Uint8Array(5)
  out[0] = tag
  writeInt32BE(out, 1, 4)
  return out
}

export function encodeSSLRequest(): Uint8Array {
  const out = new Uint8Array(8)
  writeInt32BE(out, 0, 8)
  writeInt32BE(out, 4, SSL_REQUEST_CODE)
  return out
}

export function encodeCancelRequest(processId: number, secretKey: number): Uint8Array {
  const out = new Uint8Array(16)
  writeInt32BE(out, 0, 16)
  writeInt32BE(out, 4, CANCEL_REQUEST_CODE)
  writeInt32BE(out, 8, processId)
  writeInt32BE(out, 12, secretKey)
  return out
}

export function encodeStartupMessage(
  params: readonly (readonly [string, string])[],
): Uint8Array {
  const encodedPairs: Uint8Array[] = []
  let bodyLen = 4 + 4 + 1 // length + protocol version + final NUL
  for (let i = 0; i < params.length; i++) {
    const pair = params[i]
    if (pair === undefined) continue
    const kBytes = encodeCString(pair[0], 'startup parameter name')
    const vBytes = encodeCString(pair[1], 'startup parameter value')
    encodedPairs.push(kBytes, vBytes)
    bodyLen += kBytes.length + 1 + vBytes.length + 1
  }

  const out = new Uint8Array(bodyLen)
  writeInt32BE(out, 0, bodyLen)
  writeInt32BE(out, 4, PROTOCOL_VERSION_3_0)
  let pos = 8
  for (let i = 0; i < encodedPairs.length; i++) {
    const part = encodedPairs[i]
    if (part === undefined) continue
    out.set(part, pos)
    pos += part.length
    out[pos] = 0
    pos += 1
  }
  out[pos] = 0
  return out
}

export function encodePasswordMessage(password: string): Uint8Array {
  const bytes = encodeCString(password, 'password')
  const msgLen = 4 + bytes.length + 1
  const out = new Uint8Array(1 + msgLen)
  out[0] = 112 // 'p'
  writeInt32BE(out, 1, msgLen)
  out.set(bytes, 5)
  out[5 + bytes.length] = 0
  return out
}

export function encodeSASLInitialResponse(
  mechanism: string,
  initialResponse: Uint8Array | null,
): Uint8Array {
  const mechBytes = encodeCString(mechanism, 'SASL mechanism')
  const respLen = initialResponse === null ? 0 : initialResponse.length
  const msgLen = 4 + mechBytes.length + 1 + 4 + respLen
  const out = new Uint8Array(1 + msgLen)
  out[0] = 112 // 'p'
  writeInt32BE(out, 1, msgLen)
  let pos = 5
  out.set(mechBytes, pos)
  pos += mechBytes.length
  out[pos] = 0
  pos += 1
  if (initialResponse === null) {
    writeInt32BE(out, pos, -1)
  } else {
    writeInt32BE(out, pos, initialResponse.length)
    pos += 4
    out.set(initialResponse, pos)
  }
  return out
}

export function encodeSASLResponse(data: Uint8Array): Uint8Array {
  const msgLen = 4 + data.length
  const out = new Uint8Array(1 + msgLen)
  out[0] = 112 // 'p'
  writeInt32BE(out, 1, msgLen)
  out.set(data, 5)
  return out
}

export function encodeSimpleQuery(sql: string): Uint8Array {
  const sqlBytes = encodeCString(sql, 'SQL query')
  const msgLen = 4 + sqlBytes.length + 1
  const out = new Uint8Array(1 + msgLen)
  out[0] = 81 // 'Q'
  writeInt32BE(out, 1, msgLen)
  out.set(sqlBytes, 5)
  out[5 + sqlBytes.length] = 0
  return out
}

export function encodeParse(
  statementName: string,
  sql: string,
  paramOids: readonly number[],
): Uint8Array {
  const nameBytes = encodeCString(statementName, 'statement name')
  const sqlBytes = encodeCString(sql, 'SQL query')
  const msgLen = 4 + nameBytes.length + 1 + sqlBytes.length + 1 + 2 + paramOids.length * 4
  const out = new Uint8Array(1 + msgLen)
  out[0] = 80 // 'P'
  writeInt32BE(out, 1, msgLen)
  let pos = 5
  out.set(nameBytes, pos)
  pos += nameBytes.length
  out[pos] = 0
  pos += 1
  out.set(sqlBytes, pos)
  pos += sqlBytes.length
  out[pos] = 0
  pos += 1
  writeInt16BE(out, pos, paramOids.length)
  pos += 2
  for (let i = 0; i < paramOids.length; i++) {
    writeInt32BE(out, pos, paramOids[i] ?? 0)
    pos += 4
  }
  return out
}

export function encodeBind(
  portalName: string,
  statementName: string,
  paramFormats: readonly PgFormatCode[],
  params: readonly (Uint8Array | null)[],
  resultFormats: readonly PgFormatCode[],
): Uint8Array {
  const portalBytes = encodeCString(portalName, 'portal name')
  const stmtBytes = encodeCString(statementName, 'statement name')

  let paramsByteLen = 0
  for (let i = 0; i < params.length; i++) {
    const p = params[i]
    paramsByteLen += 4
    if (p !== null && p !== undefined) {
      paramsByteLen += p.length
    }
  }

  const msgLen =
    4 +
    portalBytes.length +
    1 +
    stmtBytes.length +
    1 +
    2 +
    paramFormats.length * 2 +
    2 +
    paramsByteLen +
    2 +
    resultFormats.length * 2

  const out = new Uint8Array(1 + msgLen)
  out[0] = 66 // 'B'
  writeInt32BE(out, 1, msgLen)
  let pos = 5

  out.set(portalBytes, pos)
  pos += portalBytes.length
  out[pos] = 0
  pos += 1

  out.set(stmtBytes, pos)
  pos += stmtBytes.length
  out[pos] = 0
  pos += 1

  writeInt16BE(out, pos, paramFormats.length)
  pos += 2
  for (let i = 0; i < paramFormats.length; i++) {
    writeInt16BE(out, pos, paramFormats[i] ?? 0)
    pos += 2
  }

  writeInt16BE(out, pos, params.length)
  pos += 2
  for (let i = 0; i < params.length; i++) {
    const p = params[i]
    if (p === null || p === undefined) {
      writeInt32BE(out, pos, -1)
      pos += 4
    } else {
      writeInt32BE(out, pos, p.length)
      pos += 4
      out.set(p, pos)
      pos += p.length
    }
  }

  writeInt16BE(out, pos, resultFormats.length)
  pos += 2
  for (let i = 0; i < resultFormats.length; i++) {
    writeInt16BE(out, pos, resultFormats[i] ?? 0)
    pos += 2
  }

  return out
}

export function encodeDescribe(target: 'S' | 'P', name: string): Uint8Array {
  const nameBytes = encodeCString(name, 'describe target name')
  const msgLen = 4 + 1 + nameBytes.length + 1
  const out = new Uint8Array(1 + msgLen)
  out[0] = 68 // 'D'
  writeInt32BE(out, 1, msgLen)
  out[5] = target === 'S' ? 83 : 80
  out.set(nameBytes, 6)
  out[6 + nameBytes.length] = 0
  return out
}

export function encodeExecute(portalName: string, maxRows: number): Uint8Array {
  const portalBytes = encodeCString(portalName, 'portal name')
  const msgLen = 4 + portalBytes.length + 1 + 4
  const out = new Uint8Array(1 + msgLen)
  out[0] = 69 // 'E'
  writeInt32BE(out, 1, msgLen)
  let pos = 5
  out.set(portalBytes, pos)
  pos += portalBytes.length
  out[pos] = 0
  pos += 1
  writeInt32BE(out, pos, maxRows)
  return out
}

export function encodeClose(target: 'S' | 'P', name: string): Uint8Array {
  const nameBytes = encodeCString(name, 'close target name')
  const msgLen = 4 + 1 + nameBytes.length + 1
  const out = new Uint8Array(1 + msgLen)
  out[0] = 67 // 'C'
  writeInt32BE(out, 1, msgLen)
  out[5] = target === 'S' ? 83 : 80
  out.set(nameBytes, 6)
  out[6 + nameBytes.length] = 0
  return out
}

export function encodeFlush(): Uint8Array {
  return encodeEmptyTagged(72) // 'H'
}

export function encodeSync(): Uint8Array {
  return encodeEmptyTagged(83) // 'S'
}

export function encodeCopyData(data: Uint8Array): Uint8Array {
  const msgLen = 4 + data.length
  const out = new Uint8Array(1 + msgLen)
  out[0] = 100 // 'd'
  writeInt32BE(out, 1, msgLen)
  out.set(data, 5)
  return out
}

export function encodeCopyDone(): Uint8Array {
  return encodeEmptyTagged(99) // 'c'
}

export function encodeCopyFail(message: string): Uint8Array {
  const msgBytes = encodeCString(message, 'CopyFail message')
  const msgLen = 4 + msgBytes.length + 1
  const out = new Uint8Array(1 + msgLen)
  out[0] = 102 // 'f'
  writeInt32BE(out, 1, msgLen)
  out.set(msgBytes, 5)
  out[5 + msgBytes.length] = 0
  return out
}

export function encodeTerminate(): Uint8Array {
  return encodeEmptyTagged(88) // 'X'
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
