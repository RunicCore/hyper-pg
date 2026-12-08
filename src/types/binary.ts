// PostgreSQL binary wire protocol decoders and encoders for all built-in scalar and array OIDs.
// Strict mode only: zero `any`, zero `as` casts, zero module-level heap state, zero regexes.

import { Buffer } from '#buffer'
import type { TimestamptzMode } from '../config.ts'
import {
  PG_ERR_INT8_OVERFLOW,
  PG_ERR_MALFORMED_VALUE,
  assertNever,
  pgProtocolError,
} from '../errors.ts'
import { validateNoNul } from '../ident.ts'
import { copyBytes, createUtf8Decoder, utf8Text, type Utf8Decoder } from './utf8.ts'
import { isPgInterval, isPgParamArray, isPgTypedParam } from './values.ts'
import type { PgInterval, PgParam, PgTimestampValue, PgValue } from './values.ts'

export const INT64_MAX = 9223372036854775807n
export const INT64_MIN = -9223372036854775808n
export const INT32_MAX = 2147483647
export const INT32_MIN = -2147483648
export const INT16_MAX = 32767
export const INT16_MIN = -32768
export const UINT32_MAX = 4294967295

export const MIN_SAFE_INT_BIGINT = -9007199254740991n
export const MAX_SAFE_INT_BIGINT = 9007199254740991n

// Days from Unix epoch (1970-01-01) to PostgreSQL epoch (2000-01-01)
export const PG_EPOCH_UNIX_DAYS = 10957
export const PG_EPOCH_UNIX_US = 946684800000000n
export const US_PER_DAY = 86400000000n
export const US_PER_HOUR = 3600000000n
export const US_PER_MINUTE = 60000000n
export const US_PER_SECOND = 1000000n
const JS_DATE_MAX_MS = 8640000000000000n
const JS_DATE_MIN_MS = -8640000000000000n

const NUMERIC_POS = 0x0000
const NUMERIC_NEG = 0x4000
const NUMERIC_NAN = 0xc000
const NUMERIC_PINF = 0xd000
const NUMERIC_NINF = 0xf000

const PGSQL_AF_INET = 2
const PGSQL_AF_INET6 = 3

// ---------------------------------------------------------------------------
// Low-level BE byte helpers
// ---------------------------------------------------------------------------

function readUint16BE(bytes: Uint8Array, offset: number): number {
  const b0 = bytes[offset] ?? 0
  const b1 = bytes[offset + 1] ?? 0
  return (b0 << 8) | b1
}

function readInt16BE(bytes: Uint8Array, offset: number): number {
  const v = readUint16BE(bytes, offset)
  return (v & 0x8000) !== 0 ? v - 0x10000 : v
}

function readInt32BE(bytes: Uint8Array, offset: number): number {
  const b0 = bytes[offset] ?? 0
  const b1 = bytes[offset + 1] ?? 0
  const b2 = bytes[offset + 2] ?? 0
  const b3 = bytes[offset + 3] ?? 0
  return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
}

function readUint32BE(bytes: Uint8Array, offset: number): number {
  return readInt32BE(bytes, offset) >>> 0
}

function readInt64BE(bytes: Uint8Array, offset: number): bigint {
  const b0 = BigInt(bytes[offset] ?? 0)
  const b1 = BigInt(bytes[offset + 1] ?? 0)
  const b2 = BigInt(bytes[offset + 2] ?? 0)
  const b3 = BigInt(bytes[offset + 3] ?? 0)
  const b4 = BigInt(bytes[offset + 4] ?? 0)
  const b5 = BigInt(bytes[offset + 5] ?? 0)
  const b6 = BigInt(bytes[offset + 6] ?? 0)
  const b7 = BigInt(bytes[offset + 7] ?? 0)
  const unsigned =
    (b0 << 56n) |
    (b1 << 48n) |
    (b2 << 40n) |
    (b3 << 32n) |
    (b4 << 24n) |
    (b5 << 16n) |
    (b6 << 8n) |
    b7
  return (b0 & 0x80n) !== 0n ? unsigned - (1n << 64n) : unsigned
}

function writeUint16BE(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = (value >>> 8) & 0xff
  buf[offset + 1] = value & 0xff
}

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

function writeUint32BE(buf: Uint8Array, offset: number, value: number): void {
  writeInt32BE(buf, offset, value)
}

function writeInt64BE(buf: Uint8Array, offset: number, value: bigint): void {
  const v = value < 0n ? value + (1n << 64n) : value
  buf[offset] = Number((v >> 56n) & 0xffn)
  buf[offset + 1] = Number((v >> 48n) & 0xffn)
  buf[offset + 2] = Number((v >> 40n) & 0xffn)
  buf[offset + 3] = Number((v >> 32n) & 0xffn)
  buf[offset + 4] = Number((v >> 24n) & 0xffn)
  buf[offset + 5] = Number((v >> 16n) & 0xffn)
  buf[offset + 6] = Number((v >> 8n) & 0xffn)
  buf[offset + 7] = Number(v & 0xffn)
}

function hexByteCode(nibble: number): number {
  return nibble < 10 ? 48 + nibble : 87 + nibble
}

export function hexDigitValue(code: number): number {
  if (code >= 48 && code <= 57) return code - 48
  if (code >= 65 && code <= 70) return code - 55
  if (code >= 97 && code <= 102) return code - 87
  return -1
}

export function asciiLower(input: string): string {
  let out = ''
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i)
    if (ch >= 65 && ch <= 90) {
      out += String.fromCharCode(ch + 32)
    } else {
      out += input.charAt(i)
    }
  }
  return out
}

export function trimAscii(input: string): string {
  let start = 0
  let end = input.length
  while (start < end && input.charCodeAt(start) <= 32) {
    start += 1
  }
  while (end > start && input.charCodeAt(end - 1) <= 32) {
    end -= 1
  }
  return start === 0 && end === input.length ? input : input.slice(start, end)
}

function pad2(n: number): string {
  return n < 10 ? `0${n}` : `${n}`
}

function pad4(n: number): string {
  if (n < 10) return `000${n}`
  if (n < 100) return `00${n}`
  if (n < 1000) return `0${n}`
  return `${n}`
}

function pad6(n: number): string {
  const s = `${n}`
  if (s.length >= 6) return s
  return `${'0'.repeat(6 - s.length)}${s}`
}

function formatYear(year: number): string {
  if (year < 0) {
    return `-${pad4(-year)}`
  }
  return pad4(year)
}

// ---------------------------------------------------------------------------
// Proleptic Gregorian civil calendar arithmetic (Howard Hinnant)
// ---------------------------------------------------------------------------

export interface CivilDate {
  readonly year: number
  readonly month: number
  readonly day: number
}

export function daysFromCivil(year: number, month: number, day: number): number {
  const y = month <= 2 ? year - 1 : year
  const era = Math.floor(y / 400)
  const yoe = y - era * 400
  const m = month > 2 ? month - 3 : month + 9
  const doy = Math.floor((153 * m + 2) / 5) + day - 1
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy
  return era * 146097 + doe - 719468
}

export function civilFromDays(z: number): CivilDate {
  const zz = z + 719468
  const era = Math.floor(zz / 146097)
  const doe = zz - era * 146097
  const yoe = Math.floor(
    (doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365,
  )
  const y = yoe + era * 400
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100))
  const mp = Math.floor((5 * doy + 2) / 153)
  const day = doy - Math.floor((153 * mp + 2) / 5) + 1
  const month = mp < 10 ? mp + 3 : mp - 9
  const year = month <= 2 ? y + 1 : y
  return { year, month, day }
}

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0
}

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 1:
    case 3:
    case 5:
    case 7:
    case 8:
    case 10:
    case 12:
      return 31
    case 4:
    case 6:
    case 9:
    case 11:
      return 30
    case 2:
      return isLeapYear(year) ? 29 : 28
    default:
      return 0
  }
}

function parseUnsignedDigits(
  str: string,
  pos: number,
  minDigits: number,
  maxDigits: number,
): { readonly value: number; readonly nextPos: number } {
  let i = pos
  let value = 0
  while (i < str.length && i - pos < maxDigits) {
    const c = str.charCodeAt(i)
    if (c < 48 || c > 57) break
    value = value * 10 + (c - 48)
    i += 1
  }
  if (i - pos < minDigits) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid numeric field in "${str}"`)
  }
  return { value, nextPos: i }
}

function formatTimeOfDayUs(us: bigint): string {
  const hours = Number(us / US_PER_HOUR)
  const remAfterH = us % US_PER_HOUR
  const minutes = Number(remAfterH / US_PER_MINUTE)
  const remAfterM = remAfterH % US_PER_MINUTE
  const seconds = Number(remAfterM / US_PER_SECOND)
  const fracUs = Number(remAfterM % US_PER_SECOND)
  const base = `${pad2(hours)}:${pad2(minutes)}:${pad2(seconds)}`
  if (fracUs === 0) {
    return base
  }
  let fracStr = pad6(fracUs)
  let end = fracStr.length
  while (end > 0 && fracStr.charCodeAt(end - 1) === 48) {
    end -= 1
  }
  fracStr = fracStr.slice(0, end)
  return `${base}.${fracStr}`
}

export function parseIsoDateString(raw: string): {
  readonly kind: 'date'
  readonly year: number
  readonly month: number
  readonly day: number
} | { readonly kind: 'infinity' } | { readonly kind: '-infinity' } {
  const s = trimAscii(raw)
  const lower = asciiLower(s)
  if (lower === 'infinity') return { kind: 'infinity' }
  if (lower === '-infinity') return { kind: '-infinity' }

  let body = s
  let isBc = false
  if (body.length >= 3) {
    const tail = asciiLower(body.slice(body.length - 3))
    if (tail === ' bc') {
      isBc = true
      body = trimAscii(body.slice(0, body.length - 3))
    }
  }

  let pos = 0
  let negative = false
  if (pos < body.length && body.charCodeAt(pos) === 45) {
    negative = true
    pos += 1
  }
  const yRes = parseUnsignedDigits(body, pos, 1, 7)
  pos = yRes.nextPos
  if (pos >= body.length || body.charCodeAt(pos) !== 45) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid ISO date: "${raw}"`)
  }
  pos += 1
  const mRes = parseUnsignedDigits(body, pos, 2, 2)
  pos = mRes.nextPos
  if (pos >= body.length || body.charCodeAt(pos) !== 45) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid ISO date: "${raw}"`)
  }
  pos += 1
  const dRes = parseUnsignedDigits(body, pos, 2, 2)
  pos = dRes.nextPos
  if (pos !== body.length) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Unexpected trailing characters in date: "${raw}"`)
  }

  let year = negative ? -yRes.value : yRes.value
  if (isBc) {
    if (negative || yRes.value <= 0) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid BC date: "${raw}"`)
    }
    // 1 BC = astronomical year 0, 2 BC = -1
    year = 1 - yRes.value
  }
  const month = mRes.value
  const day = dRes.value
  if (month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Out-of-range calendar date: "${raw}"`)
  }
  return { kind: 'date', year, month, day }
}

function parseTimeOfDayAt(
  str: string,
  startPos: number,
): { readonly microseconds: bigint; readonly nextPos: number } {
  const hRes = parseUnsignedDigits(str, startPos, 2, 2)
  let pos = hRes.nextPos
  if (pos >= str.length || str.charCodeAt(pos) !== 58) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid time string: "${str}"`)
  }
  pos += 1
  const mRes = parseUnsignedDigits(str, pos, 2, 2)
  pos = mRes.nextPos
  if (pos >= str.length || str.charCodeAt(pos) !== 58) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid time string: "${str}"`)
  }
  pos += 1
  const sRes = parseUnsignedDigits(str, pos, 2, 2)
  pos = sRes.nextPos

  let fracUs = 0
  if (pos < str.length && str.charCodeAt(pos) === 46) {
    pos += 1
    const fracStart = pos
    let scale = 100000
    while (pos < str.length) {
      const c = str.charCodeAt(pos)
      if (c < 48 || c > 57) break
      if (scale > 0) {
        fracUs += (c - 48) * scale
        scale = Math.floor(scale / 10)
      }
      pos += 1
    }
    if (pos === fracStart) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Empty fractional seconds in "${str}"`)
    }
  }

  const h = hRes.value
  const m = mRes.value
  const s = sRes.value
  const valid24 = h === 24 && m === 0 && s === 0 && fracUs === 0
  if (!valid24 && (h > 23 || m > 59 || s > 59)) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Out-of-range time: "${str}"`)
  }
  const totalUs =
    BigInt(h) * US_PER_HOUR +
    BigInt(m) * US_PER_MINUTE +
    BigInt(s) * US_PER_SECOND +
    BigInt(fracUs)
  return { microseconds: totalUs, nextPos: pos }
}

function parseTzOffsetEastSecondsAt(
  str: string,
  startPos: number,
): { readonly eastSeconds: number; readonly nextPos: number } {
  if (startPos >= str.length) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Missing timezone offset in "${str}"`)
  }
  const c0 = str.charCodeAt(startPos)
  if (c0 === 90 || c0 === 122) {
    // 'Z' / 'z'
    return { eastSeconds: 0, nextPos: startPos + 1 }
  }
  if (c0 !== 43 && c0 !== 45) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid timezone offset in "${str}"`)
  }
  const sign = c0 === 43 ? 1 : -1
  let pos = startPos + 1
  const hRes = parseUnsignedDigits(str, pos, 2, 2)
  pos = hRes.nextPos
  let minutes = 0
  let seconds = 0
  if (pos < str.length && str.charCodeAt(pos) === 58) {
    pos += 1
    const mRes = parseUnsignedDigits(str, pos, 2, 2)
    minutes = mRes.value
    pos = mRes.nextPos
    if (pos < str.length && str.charCodeAt(pos) === 58) {
      pos += 1
      const sRes = parseUnsignedDigits(str, pos, 2, 2)
      seconds = sRes.value
      pos = sRes.nextPos
    }
  } else if (pos + 2 <= str.length) {
    const next0 = str.charCodeAt(pos)
    if (next0 >= 48 && next0 <= 57) {
      const mRes = parseUnsignedDigits(str, pos, 2, 2)
      minutes = mRes.value
      pos = mRes.nextPos
    }
  }
  if (hRes.value > 15 || minutes > 59 || seconds > 59) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Out-of-range timezone offset in "${str}"`)
  }
  return { eastSeconds: sign * (hRes.value * 3600 + minutes * 60 + seconds), nextPos: pos }
}

export function parseIsoTimestampToPgMicros(
  raw: string,
  requireTz: boolean,
): { readonly kind: 'micros'; readonly pgUs: bigint } | { readonly kind: 'infinity' } | { readonly kind: '-infinity' } {
  const s = trimAscii(raw)
  const lower = asciiLower(s)
  if (lower === 'infinity') return { kind: 'infinity' }
  if (lower === '-infinity') return { kind: '-infinity' }

  let body = s
  let isBc = false
  if (body.length >= 3 && asciiLower(body.slice(body.length - 3)) === ' bc') {
    isBc = true
    body = trimAscii(body.slice(0, body.length - 3))
  }

  // Find separator 'T', 't', or ' ' between date and time
  let sepIdx = -1
  for (let i = 1; i < body.length; i++) {
    const c = body.charCodeAt(i)
    if (c === 84 || c === 116 || c === 32) {
      sepIdx = i
      break
    }
  }
  if (sepIdx === -1) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid ISO timestamp: "${raw}"`)
  }
  const datePart = body.slice(0, sepIdx)
  const parsedDate = parseIsoDateString(isBc ? `${datePart} BC` : datePart)
  if (parsedDate.kind !== 'date') {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid ISO timestamp date: "${raw}"`)
  }
  const timeRes = parseTimeOfDayAt(body, sepIdx + 1)
  let pos = timeRes.nextPos

  let eastOffsetSec = 0
  if (pos < body.length) {
    const tzRes = parseTzOffsetEastSecondsAt(body, pos)
    eastOffsetSec = tzRes.eastSeconds
    pos = tzRes.nextPos
  } else if (requireTz) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Missing timezone offset in timestamptz: "${raw}"`,
    )
  }

  if (pos !== body.length) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Unexpected trailing characters in timestamp: "${raw}"`,
    )
  }

  const unixDays = daysFromCivil(parsedDate.year, parsedDate.month, parsedDate.day)
  const pgDays = BigInt(unixDays - PG_EPOCH_UNIX_DAYS)
  const localPgUs = pgDays * US_PER_DAY + timeRes.microseconds
  const utcPgUs = localPgUs - BigInt(eastOffsetSec) * US_PER_SECOND
  return { kind: 'micros', pgUs: utcPgUs }
}

// ---------------------------------------------------------------------------
// bool (16)
// ---------------------------------------------------------------------------

export function decodeBoolBinaryAt(bytes: Uint8Array, off: number, len: number): boolean {
  if (len !== 1) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary bool length: ${len} (expected 1)`,
    )
  }
  const b = bytes[off]
  if (b === 0) return false
  if (b === 1) return true
  throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid binary bool byte: ${String(b)}`)
}

export function decodeBoolBinary(bytes: Uint8Array): boolean {
  return decodeBoolBinaryAt(bytes, 0, bytes.length)
}

export function validateBoolBinaryParam(value: PgParam): boolean {
  if (typeof value !== 'boolean') {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Expected boolean for bool binary parameter`)
  }
  return value
}

export function encodeBoolBinary(value: PgParam): Uint8Array {
  const b = validateBoolBinaryParam(value)
  const out = new Uint8Array(1)
  out[0] = b ? 1 : 0
  return out
}

// ---------------------------------------------------------------------------
// int2 (21), int4 (23), oid (26), int8 (20)
// ---------------------------------------------------------------------------

export function decodeInt2BinaryAt(bytes: Uint8Array, off: number, len: number): number {
  if (len !== 2) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary int2 length: ${len} (expected 2)`,
    )
  }
  return readInt16BE(bytes, off)
}

export function decodeInt2Binary(bytes: Uint8Array): number {
  return decodeInt2BinaryAt(bytes, 0, bytes.length)
}

export function validateInt2BinaryParam(value: PgParam): number {
  let n: number
  if (typeof value === 'number') {
    n = value
  } else if (typeof value === 'bigint') {
    if (value < BigInt(INT16_MIN) || value > BigInt(INT16_MAX)) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `int2 value out of range: ${value.toString()}`)
    }
    n = Number(value)
  } else {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected integer for int2 binary parameter')
  }
  if (!Number.isInteger(n) || n < INT16_MIN || n > INT16_MAX) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `int2 value out of range: ${n}`)
  }
  return n
}

export function encodeInt2Binary(value: PgParam): Uint8Array {
  const n = validateInt2BinaryParam(value)
  const out = new Uint8Array(2)
  writeInt16BE(out, 0, n)
  return out
}

export function decodeInt4BinaryAt(bytes: Uint8Array, off: number, len: number): number {
  if (len !== 4) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary int4 length: ${len} (expected 4)`,
    )
  }
  return readInt32BE(bytes, off)
}

export function decodeInt4Binary(bytes: Uint8Array): number {
  return decodeInt4BinaryAt(bytes, 0, bytes.length)
}

export function validateInt4BinaryParam(value: PgParam): number {
  let n: number
  if (typeof value === 'number') {
    n = value
  } else if (typeof value === 'bigint') {
    if (value < BigInt(INT32_MIN) || value > BigInt(INT32_MAX)) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `int4 value out of range: ${value.toString()}`)
    }
    n = Number(value)
  } else {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected integer for int4 binary parameter')
  }
  if (!Number.isInteger(n) || n < INT32_MIN || n > INT32_MAX) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `int4 value out of range: ${n}`)
  }
  return n
}

export function encodeInt4Binary(value: PgParam): Uint8Array {
  const n = validateInt4BinaryParam(value)
  const out = new Uint8Array(4)
  writeInt32BE(out, 0, n)
  return out
}

export function decodeOidBinaryAt(bytes: Uint8Array, off: number, len: number): number {
  if (len !== 4) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary oid length: ${len} (expected 4)`,
    )
  }
  return readUint32BE(bytes, off)
}

export function decodeOidBinary(bytes: Uint8Array): number {
  return decodeOidBinaryAt(bytes, 0, bytes.length)
}

export function encodeOidBinary(value: PgParam): Uint8Array {
  let n: number
  if (typeof value === 'number') {
    n = value
  } else if (typeof value === 'bigint') {
    if (value < 0n || value > BigInt(UINT32_MAX)) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `oid value out of range: ${value.toString()}`)
    }
    n = Number(value)
  } else {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected integer for oid binary parameter')
  }
  if (!Number.isInteger(n) || n < 0 || n > UINT32_MAX) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `oid value out of range: ${n}`)
  }
  const out = new Uint8Array(4)
  writeUint32BE(out, 0, n)
  return out
}

function readInt8CheckedAt(bytes: Uint8Array, off: number, len: number): bigint {
  if (len !== 8) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary int8 length: ${len} (expected 8)`,
    )
  }
  return readInt64BE(bytes, off)
}

function int8BigIntToSafeNumber(big: bigint): number {
  if (big < MIN_SAFE_INT_BIGINT || big > MAX_SAFE_INT_BIGINT) {
    throw pgProtocolError(
      PG_ERR_INT8_OVERFLOW,
      `int8 value ${big.toString()} exceeds JavaScript safe integer range`,
    )
  }
  return Number(big)
}

export function decodeInt8BinaryAt(
  bytes: Uint8Array,
  off: number,
  len: number,
  asNumber: boolean,
): bigint | number {
  const big = readInt8CheckedAt(bytes, off, len)
  return asNumber ? int8BigIntToSafeNumber(big) : big
}

export function decodeInt8Binary(bytes: Uint8Array): bigint {
  return readInt8CheckedAt(bytes, 0, bytes.length)
}

export function decodeInt8AsNumberBinary(bytes: Uint8Array): number {
  return int8BigIntToSafeNumber(readInt8CheckedAt(bytes, 0, bytes.length))
}

export function validateInt8BinaryParam(value: PgParam): bigint {
  let big: bigint
  if (typeof value === 'bigint') {
    big = value
  } else if (typeof value === 'number') {
    if (!Number.isInteger(value) || !Number.isSafeInteger(value)) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `int8 number must be a safe integer: ${value}`)
    }
    big = BigInt(value)
  } else {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected bigint or safe integer for int8 binary parameter')
  }
  if (big < INT64_MIN || big > INT64_MAX) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `int8 value out of range: ${big.toString()}`)
  }
  return big
}

export function encodeInt8Binary(value: PgParam): Uint8Array {
  const big = validateInt8BinaryParam(value)
  const out = new Uint8Array(8)
  writeInt64BE(out, 0, big)
  return out
}

// ---------------------------------------------------------------------------
// float4 (700), float8 (701)
// ---------------------------------------------------------------------------

export function decodeFloat4BinaryAt(
  bytes: Uint8Array,
  off: number,
  len: number,
  scratch8: Uint8Array,
  view8: DataView,
): number {
  if (len !== 4) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary float4 length: ${len} (expected 4)`,
    )
  }
  scratch8[0] = bytes[off] ?? 0
  scratch8[1] = bytes[off + 1] ?? 0
  scratch8[2] = bytes[off + 2] ?? 0
  scratch8[3] = bytes[off + 3] ?? 0
  return view8.getFloat32(0, false)
}

export function decodeFloat4Binary(bytes: Uint8Array): number {
  if (bytes.length !== 4) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary float4 length: ${bytes.length} (expected 4)`,
    )
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, 4)
  return view.getFloat32(0, false)
}

export function validateFloat4BinaryParam(value: PgParam): number {
  if (typeof value !== 'number') {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected number for float4 binary parameter')
  }
  return value
}

export function encodeFloat4Binary(value: PgParam): Uint8Array {
  const n = validateFloat4BinaryParam(value)
  const out = new Uint8Array(4)
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength)
  view.setFloat32(0, n, false)
  return out
}

export function decodeFloat8BinaryAt(
  bytes: Uint8Array,
  off: number,
  len: number,
  scratch8: Uint8Array,
  view8: DataView,
): number {
  if (len !== 8) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary float8 length: ${len} (expected 8)`,
    )
  }
  scratch8[0] = bytes[off] ?? 0
  scratch8[1] = bytes[off + 1] ?? 0
  scratch8[2] = bytes[off + 2] ?? 0
  scratch8[3] = bytes[off + 3] ?? 0
  scratch8[4] = bytes[off + 4] ?? 0
  scratch8[5] = bytes[off + 5] ?? 0
  scratch8[6] = bytes[off + 6] ?? 0
  scratch8[7] = bytes[off + 7] ?? 0
  return view8.getFloat64(0, false)
}

export function decodeFloat8Binary(bytes: Uint8Array): number {
  if (bytes.length !== 8) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary float8 length: ${bytes.length} (expected 8)`,
    )
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, 8)
  return view.getFloat64(0, false)
}

export function validateFloat8BinaryParam(value: PgParam): number {
  if (typeof value !== 'number') {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected number for float8 binary parameter')
  }
  return value
}

export function encodeFloat8Binary(value: PgParam): Uint8Array {
  const n = validateFloat8BinaryParam(value)
  const out = new Uint8Array(8)
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength)
  view.setFloat64(0, n, false)
  return out
}

// ---------------------------------------------------------------------------
// numeric (1700) — PostgreSQL base-10000 wire format
// ---------------------------------------------------------------------------

export function decodeNumericBinaryAt(bytes: Uint8Array, off: number, len: number): string {
  if (len < 8) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Truncated binary numeric header: ${len} bytes`,
    )
  }
  const ndigits = readUint16BE(bytes, off)
  const weight = readInt16BE(bytes, off + 2)
  const sign = readUint16BE(bytes, off + 4)
  const dscale = readUint16BE(bytes, off + 6)

  if (len !== 8 + ndigits * 2) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary numeric length: ${len} (expected ${8 + ndigits * 2})`,
    )
  }

  if (sign === NUMERIC_NAN) return 'NaN'
  if (sign === NUMERIC_PINF) return 'Infinity'
  if (sign === NUMERIC_NINF) return '-Infinity'
  if (sign !== NUMERIC_POS && sign !== NUMERIC_NEG) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid binary numeric sign: 0x${sign.toString(16)}`)
  }
  if (dscale > 0x3fff) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid binary numeric dscale: ${dscale}`)
  }

  const digitsOff = off + 8
  // Validate all base-10000 digits first
  for (let i = 0; i < ndigits; i++) {
    const d = readUint16BE(bytes, digitsOff + i * 2)
    if (d > 9999) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid base-10000 numeric digit: ${d}`)
    }
  }

  let intPart = ''
  if (ndigits === 0 || weight < 0) {
    intPart = '0'
  } else {
    for (let i = 0; i <= weight; i++) {
      const d = i < ndigits ? readUint16BE(bytes, digitsOff + i * 2) : 0
      if (i === 0) {
        intPart += `${d}`
      } else {
        intPart += pad4(d)
      }
    }
  }

  let result = sign === NUMERIC_NEG ? `-${intPart}` : intPart

  if (dscale > 0) {
    let frac = ''
    let g = -1
    while (frac.length < dscale) {
      const idx = weight - g
      const d = idx >= 0 && idx < ndigits ? readUint16BE(bytes, digitsOff + idx * 2) : 0
      frac += pad4(d)
      g -= 1
    }
    result += `.${frac.slice(0, dscale)}`
  }

  return result
}

export function decodeNumericBinary(bytes: Uint8Array): string {
  return decodeNumericBinaryAt(bytes, 0, bytes.length)
}

export function encodeNumericBinary(value: PgParam): Uint8Array {
  let raw: string
  if (typeof value === 'string') {
    raw = trimAscii(value)
  } else if (typeof value === 'bigint') {
    raw = value.toString()
  } else if (typeof value === 'number') {
    if (Number.isNaN(value)) {
      raw = 'NaN'
    } else if (value === Infinity) {
      raw = 'Infinity'
    } else if (value === -Infinity) {
      raw = '-Infinity'
    } else {
      raw = String(value)
    }
  } else {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      'Expected string, number, or bigint for numeric binary parameter',
    )
  }

  const lower = asciiLower(raw)
  if (lower === 'nan') {
    const out = new Uint8Array(8)
    writeUint16BE(out, 4, NUMERIC_NAN)
    return out
  }
  if (lower === 'infinity' || lower === '+infinity') {
    const out = new Uint8Array(8)
    writeUint16BE(out, 4, NUMERIC_PINF)
    return out
  }
  if (lower === '-infinity') {
    const out = new Uint8Array(8)
    writeUint16BE(out, 4, NUMERIC_NINF)
    return out
  }

  if (raw.length === 0) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Empty numeric string')
  }

  let pos = 0
  let negative = false
  const c0 = raw.charCodeAt(0)
  if (c0 === 45) {
    negative = true
    pos = 1
  } else if (c0 === 43) {
    pos = 1
  }

  const intStart = pos
  while (pos < raw.length && raw.charCodeAt(pos) >= 48 && raw.charCodeAt(pos) <= 57) {
    pos += 1
  }
  let intStr = raw.slice(intStart, pos)

  let fracStr = ''
  if (pos < raw.length && raw.charCodeAt(pos) === 46) {
    pos += 1
    const fracStart = pos
    while (pos < raw.length && raw.charCodeAt(pos) >= 48 && raw.charCodeAt(pos) <= 57) {
      pos += 1
    }
    fracStr = raw.slice(fracStart, pos)
  }

  if (intStr.length === 0 && fracStr.length === 0) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid numeric string: "${raw}"`)
  }

  let exp = 0
  if (pos < raw.length && (raw.charCodeAt(pos) === 101 || raw.charCodeAt(pos) === 69)) {
    pos += 1
    let expNeg = false
    if (pos < raw.length && raw.charCodeAt(pos) === 45) {
      expNeg = true
      pos += 1
    } else if (pos < raw.length && raw.charCodeAt(pos) === 43) {
      pos += 1
    }
    const expStart = pos
    while (pos < raw.length && raw.charCodeAt(pos) >= 48 && raw.charCodeAt(pos) <= 57) {
      exp = exp * 10 + (raw.charCodeAt(pos) - 48)
      if (exp > 100000) {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Numeric exponent out of range: "${raw}"`)
      }
      pos += 1
    }
    if (pos === expStart) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid numeric exponent in "${raw}"`)
    }
    if (expNeg) exp = -exp
  }

  if (pos !== raw.length) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid numeric string: "${raw}"`)
  }

  // Apply decimal exponent shift
  const combined = intStr + fracStr
  const decPos = intStr.length + exp
  if (decPos <= 0) {
    intStr = ''
    fracStr = '0'.repeat(-decPos) + combined
  } else if (decPos >= combined.length) {
    intStr = combined + '0'.repeat(decPos - combined.length)
    fracStr = ''
  } else {
    intStr = combined.slice(0, decPos)
    fracStr = combined.slice(decPos)
  }

  // Strip leading zeros from intStr
  let intLead = 0
  while (intLead < intStr.length && intStr.charCodeAt(intLead) === 48) {
    intLead += 1
  }
  intStr = intStr.slice(intLead)

  const dscale = fracStr.length
  if (dscale > 0x3fff) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Numeric dscale exceeds 16383: ${dscale}`)
  }

  // Pad intStr on the left to multiple of 4, fracStr on the right to multiple of 4
  const intPad = (4 - (intStr.length % 4)) % 4
  const paddedInt = intPad > 0 ? '0'.repeat(intPad) + intStr : intStr
  const fracPad = (4 - (fracStr.length % 4)) % 4
  const paddedFrac = fracPad > 0 ? fracStr + '0'.repeat(fracPad) : fracStr

  const groups: number[] = []
  for (let i = 0; i < paddedInt.length; i += 4) {
    const g =
      (paddedInt.charCodeAt(i) - 48) * 1000 +
      (paddedInt.charCodeAt(i + 1) - 48) * 100 +
      (paddedInt.charCodeAt(i + 2) - 48) * 10 +
      (paddedInt.charCodeAt(i + 3) - 48)
    groups.push(g)
  }
  const intGroupCount = groups.length
  for (let i = 0; i < paddedFrac.length; i += 4) {
    const g =
      (paddedFrac.charCodeAt(i) - 48) * 1000 +
      (paddedFrac.charCodeAt(i + 1) - 48) * 100 +
      (paddedFrac.charCodeAt(i + 2) - 48) * 10 +
      (paddedFrac.charCodeAt(i + 3) - 48)
    groups.push(g)
  }

  let firstNonZero = 0
  while (firstNonZero < groups.length && groups[firstNonZero] === 0) {
    firstNonZero += 1
  }

  if (firstNonZero === groups.length) {
    // Zero value (PG normalizes -0 to positive zero)
    const out = new Uint8Array(8)
    writeUint16BE(out, 0, 0)
    writeInt16BE(out, 2, 0)
    writeUint16BE(out, 4, NUMERIC_POS)
    writeUint16BE(out, 6, dscale)
    return out
  }

  let lastNonZero = groups.length - 1
  while (lastNonZero > firstNonZero && groups[lastNonZero] === 0) {
    lastNonZero -= 1
  }

  const ndigits = lastNonZero - firstNonZero + 1
  const weight = intGroupCount - 1 - firstNonZero
  if (weight < INT16_MIN || weight > INT16_MAX) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Numeric weight out of int16 range: ${weight}`)
  }

  const out = new Uint8Array(8 + ndigits * 2)
  writeUint16BE(out, 0, ndigits)
  writeInt16BE(out, 2, weight)
  writeUint16BE(out, 4, negative ? NUMERIC_NEG : NUMERIC_POS)
  writeUint16BE(out, 6, dscale)
  for (let i = 0; i < ndigits; i++) {
    writeUint16BE(out, 8 + i * 2, groups[firstNonZero + i] ?? 0)
  }
  return out
}

// ---------------------------------------------------------------------------
// text / varchar / bpchar / name / char / json
// ---------------------------------------------------------------------------

export function decodeTextBinaryAt(
  bytes: Uint8Array,
  off: number,
  len: number,
  decoder: Utf8Decoder,
): string {
  return utf8Text(bytes, off, len, decoder)
}

export function decodeTextBinary(bytes: Uint8Array, decoder: Utf8Decoder): string {
  return decodeTextBinaryAt(bytes, 0, bytes.length, decoder)
}

export function validateTextBinaryParam(value: PgParam): string {
  if (typeof value === 'string') {
    validateNoNul(value, 'text parameter')
    return value
  }
  throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected string for text binary parameter')
}

export function encodeTextBinary(value: PgParam): Uint8Array {
  return Buffer.from(validateTextBinaryParam(value), 'utf8')
}

// ---------------------------------------------------------------------------
// bytea (17)
// ---------------------------------------------------------------------------

export function decodeByteaBinaryAt(bytes: Uint8Array, off: number, len: number): Uint8Array {
  return copyBytes(bytes, off, off + len)
}

export function decodeByteaBinary(bytes: Uint8Array): Uint8Array {
  return decodeByteaBinaryAt(bytes, 0, bytes.length)
}

export function encodeByteaBinary(value: PgParam): Uint8Array {
  if (value instanceof Uint8Array) {
    return copyBytes(value, 0, value.length)
  }
  throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected Uint8Array for bytea binary parameter')
}

// ---------------------------------------------------------------------------
// jsonb (3802)
// ---------------------------------------------------------------------------

export function decodeJsonbBinaryAt(
  bytes: Uint8Array,
  off: number,
  len: number,
  decoder: Utf8Decoder,
): string {
  if (len < 1 || bytes[off] !== 1) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary jsonb version byte: ${len === 0 ? 'empty' : String(bytes[off])}`,
    )
  }
  return utf8Text(bytes, off + 1, len - 1, decoder)
}

export function decodeJsonbBinary(bytes: Uint8Array, decoder: Utf8Decoder): string {
  return decodeJsonbBinaryAt(bytes, 0, bytes.length, decoder)
}

export function encodeJsonbBinary(value: PgParam): Uint8Array {
  if (typeof value !== 'string') {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected JSON string for jsonb binary parameter')
  }
  validateNoNul(value, 'jsonb parameter')
  const utf8 = Buffer.from(value, 'utf8')
  const out = new Uint8Array(1 + utf8.length)
  out[0] = 1
  out.set(utf8, 1)
  return out
}

// ---------------------------------------------------------------------------
// uuid (2950)
// ---------------------------------------------------------------------------

export function createUuidScratch(): Uint8Array {
  const buf = Buffer.allocUnsafe(36)
  buf[8] = 45
  buf[13] = 45
  buf[18] = 45
  buf[23] = 45
  return buf
}

export function decodeUuidBinaryAt(
  bytes: Uint8Array,
  off: number,
  len: number,
  scratch36: Uint8Array,
  decoder: Utf8Decoder,
): string {
  if (len !== 16) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary uuid length: ${len} (expected 16)`,
    )
  }
  let dst = 0
  for (let i = 0; i < 16; i++) {
    if (i === 4 || i === 6 || i === 8 || i === 10) {
      dst += 1
    }
    const b = bytes[off + i] ?? 0
    scratch36[dst] = hexByteCode((b >>> 4) & 0xf)
    scratch36[dst + 1] = hexByteCode(b & 0xf)
    dst += 2
  }
  return utf8Text(scratch36, 0, 36, decoder)
}

export function decodeUuidBinary(bytes: Uint8Array, decoder?: Utf8Decoder): string {
  return decodeUuidBinaryAt(
    bytes,
    0,
    bytes.length,
    createUuidScratch(),
    decoder !== undefined ? decoder : createUtf8Decoder(),
  )
}

export function encodeUuidBinary(value: PgParam): Uint8Array {
  if (typeof value !== 'string') {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected string for uuid binary parameter')
  }
  const s = trimAscii(value)
  const out = new Uint8Array(16)
  let byteIdx = 0
  let hi = -1
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (c === 45) {
      // '-'
      continue
    }
    const digit = hexDigitValue(c)
    if (digit < 0) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid UUID string: "${value}"`)
    }
    if (hi < 0) {
      hi = digit
    } else {
      if (byteIdx >= 16) {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `UUID too long: "${value}"`)
      }
      out[byteIdx] = (hi << 4) | digit
      byteIdx += 1
      hi = -1
    }
  }
  if (hi !== -1 || byteIdx !== 16) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid UUID length: "${value}"`)
  }
  return out
}

// ---------------------------------------------------------------------------
// inet (869) & cidr (650)
// ---------------------------------------------------------------------------

function formatIpv6Rfc5952(bytes: Uint8Array, offset: number): string {
  const groups: number[] = []
  for (let i = 0; i < 8; i++) {
    groups.push(readUint16BE(bytes, offset + i * 2))
  }
  let bestStart = -1
  let bestLen = 0
  let curStart = -1
  let curLen = 0
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) {
        curStart = i
        curLen = 1
      } else {
        curLen += 1
      }
      if (curLen > bestLen) {
        bestStart = curStart
        bestLen = curLen
      }
    } else {
      curStart = -1
      curLen = 0
    }
  }
  if (bestLen < 2) {
    bestStart = -1
    bestLen = 0
  }

  let out = ''
  let i = 0
  while (i < 8) {
    if (i === bestStart) {
      out += '::'
      i += bestLen
      continue
    }
    if (i > 0 && i !== bestStart + bestLen) {
      out += ':'
    }
    out += (groups[i] ?? 0).toString(16)
    i += 1
  }
  return out
}

export function decodeInetBinaryAt(bytes: Uint8Array, off: number, len: number): string {
  if (len < 4) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Truncated binary inet/cidr: ${len} bytes`)
  }
  const family = bytes[off] ?? 0
  const bits = bytes[off + 1] ?? 0
  const isCidr = bytes[off + 2] ?? 0
  const nb = bytes[off + 3] ?? 0

  if (family === PGSQL_AF_INET) {
    if (nb !== 4 || len !== 8 || bits > 32) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Malformed binary IPv4 inet/cidr value')
    }
    const ip = `${bytes[off + 4] ?? 0}.${bytes[off + 5] ?? 0}.${bytes[off + 6] ?? 0}.${bytes[off + 7] ?? 0}`
    return isCidr !== 0 || bits < 32 ? `${ip}/${bits}` : ip
  }

  if (family === PGSQL_AF_INET6) {
    if (nb !== 16 || len !== 20 || bits > 128) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Malformed binary IPv6 inet/cidr value')
    }
    const ip = formatIpv6Rfc5952(bytes, off + 4)
    return isCidr !== 0 || bits < 128 ? `${ip}/${bits}` : ip
  }

  throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Unsupported inet/cidr address family: ${family}`)
}

export function decodeInetBinary(bytes: Uint8Array): string {
  return decodeInetBinaryAt(bytes, 0, bytes.length)
}

function parseIpv4Bytes(ip: string): Uint8Array {
  const out = new Uint8Array(4)
  let octet = 0
  let pos = 0
  for (let part = 0; part < 4; part++) {
    const start = pos
    let val = 0
    while (pos < ip.length) {
      const c = ip.charCodeAt(pos)
      if (c === 46) break
      if (c < 48 || c > 57) {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid IPv4 address: "${ip}"`)
      }
      val = val * 10 + (c - 48)
      if (val > 255) {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `IPv4 octet out of range: "${ip}"`)
      }
      pos += 1
    }
    if (pos === start) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Empty IPv4 octet: "${ip}"`)
    }
    out[octet] = val
    octet += 1
    if (part < 3) {
      if (pos >= ip.length || ip.charCodeAt(pos) !== 46) {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid IPv4 address: "${ip}"`)
      }
      pos += 1
    }
  }
  if (pos !== ip.length) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid IPv4 address: "${ip}"`)
  }
  return out
}

function parseIpv6GroupHex(part: string): number {
  if (part.length === 0 || part.length > 4) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid IPv6 group: "${part}"`)
  }
  let val = 0
  for (let i = 0; i < part.length; i++) {
    const d = hexDigitValue(part.charCodeAt(i))
    if (d < 0) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid IPv6 hex group: "${part}"`)
    }
    val = (val << 4) | d
  }
  return val
}

function parseIpv6Half(half: string): number[] {
  if (half.length === 0) return []
  const groups: number[] = []
  let start = 0
  while (start <= half.length) {
    const colon = half.indexOf(':', start)
    const end = colon === -1 ? half.length : colon
    const token = half.slice(start, end)
    if (colon === -1 && token.indexOf('.') !== -1) {
      const v4 = parseIpv4Bytes(token)
      groups.push(((v4[0] ?? 0) << 8) | (v4[1] ?? 0))
      groups.push(((v4[2] ?? 0) << 8) | (v4[3] ?? 0))
    } else {
      groups.push(parseIpv6GroupHex(token))
    }
    if (colon === -1) break
    start = colon + 1
  }
  return groups
}

function parseIpv6Bytes(ip: string): Uint8Array {
  const dblIdx = ip.indexOf('::')
  let groups: number[]
  if (dblIdx !== -1) {
    if (ip.indexOf('::', dblIdx + 2) !== -1) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Multiple "::" in IPv6 address: "${ip}"`)
    }
    const left = parseIpv6Half(ip.slice(0, dblIdx))
    const right = parseIpv6Half(ip.slice(dblIdx + 2))
    const missing = 8 - left.length - right.length
    if (missing < 1) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Too many groups in IPv6 address: "${ip}"`)
    }
    groups = []
    for (let i = 0; i < left.length; i++) groups.push(left[i] ?? 0)
    for (let i = 0; i < missing; i++) groups.push(0)
    for (let i = 0; i < right.length; i++) groups.push(right[i] ?? 0)
  } else {
    groups = parseIpv6Half(ip)
    if (groups.length !== 8) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid IPv6 group count: "${ip}"`)
    }
  }
  const out = new Uint8Array(16)
  for (let i = 0; i < 8; i++) {
    writeUint16BE(out, i * 2, groups[i] ?? 0)
  }
  return out
}

export function encodeInetBinary(value: PgParam, isCidr: boolean): Uint8Array {
  if (typeof value !== 'string') {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected string for inet/cidr binary parameter')
  }
  const s = trimAscii(value)
  const slashIdx = s.indexOf('/')
  const addrPart = slashIdx === -1 ? s : s.slice(0, slashIdx)
  const maskPart = slashIdx === -1 ? undefined : s.slice(slashIdx + 1)

  const isV6 = addrPart.indexOf(':') !== -1
  const maxBits = isV6 ? 128 : 32
  let bits = maxBits
  if (maskPart !== undefined) {
    const mRes = parseUnsignedDigits(maskPart, 0, 1, 3)
    if (mRes.nextPos !== maskPart.length || mRes.value > maxBits) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid prefix length in "${value}"`)
    }
    bits = mRes.value
  }

  const addrBytes = isV6 ? parseIpv6Bytes(addrPart) : parseIpv4Bytes(addrPart)
  const out = new Uint8Array(4 + addrBytes.length)
  out[0] = isV6 ? PGSQL_AF_INET6 : PGSQL_AF_INET
  out[1] = bits
  out[2] = isCidr ? 1 : 0
  out[3] = addrBytes.length
  out.set(addrBytes, 4)
  return out
}

// ---------------------------------------------------------------------------
// date (1082)
// ---------------------------------------------------------------------------

export function decodeDateBinaryAt(bytes: Uint8Array, off: number, len: number): string {
  if (len !== 4) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary date length: ${len} (expected 4)`,
    )
  }
  const pgDays = readInt32BE(bytes, off)
  if (pgDays === INT32_MAX) return 'infinity'
  if (pgDays === INT32_MIN) return '-infinity'
  const civil = civilFromDays(pgDays + PG_EPOCH_UNIX_DAYS)
  return `${formatYear(civil.year)}-${pad2(civil.month)}-${pad2(civil.day)}`
}

export function decodeDateBinary(bytes: Uint8Array): string {
  return decodeDateBinaryAt(bytes, 0, bytes.length)
}

export function encodeDateBinary(value: PgParam): Uint8Array {
  const out = new Uint8Array(4)
  if (value instanceof Date) {
    if (!Number.isFinite(value.getTime())) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Invalid Date for date binary parameter')
    }
    const unixDays = daysFromCivil(
      value.getUTCFullYear(),
      value.getUTCMonth() + 1,
      value.getUTCDate(),
    )
    writeInt32BE(out, 0, unixDays - PG_EPOCH_UNIX_DAYS)
    return out
  }
  if (typeof value === 'string') {
    const parsed = parseIsoDateString(value)
    if (parsed.kind === 'infinity') {
      writeInt32BE(out, 0, INT32_MAX)
      return out
    }
    if (parsed.kind === '-infinity') {
      writeInt32BE(out, 0, INT32_MIN)
      return out
    }
    const unixDays = daysFromCivil(parsed.year, parsed.month, parsed.day)
    writeInt32BE(out, 0, unixDays - PG_EPOCH_UNIX_DAYS)
    return out
  }
  throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected string or Date for date binary parameter')
}

// ---------------------------------------------------------------------------
// time (1083)
// ---------------------------------------------------------------------------

export function decodeTimeBinaryAt(bytes: Uint8Array, off: number, len: number): string {
  if (len !== 8) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary time length: ${len} (expected 8)`,
    )
  }
  const us = readInt64BE(bytes, off)
  if (us < 0n || us > US_PER_DAY) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Binary time microseconds out of range: ${us.toString()}`)
  }
  return formatTimeOfDayUs(us)
}

export function decodeTimeBinary(bytes: Uint8Array): string {
  return decodeTimeBinaryAt(bytes, 0, bytes.length)
}

export function encodeTimeBinary(value: PgParam): Uint8Array {
  if (typeof value !== 'string') {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected string for time binary parameter')
  }
  const s = trimAscii(value)
  const res = parseTimeOfDayAt(s, 0)
  if (res.nextPos !== s.length) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid time string: "${value}"`)
  }
  const out = new Uint8Array(8)
  writeInt64BE(out, 0, res.microseconds)
  return out
}

// ---------------------------------------------------------------------------
// timetz (1266) — PostgreSQL stores West-positive timezone offset seconds
// ---------------------------------------------------------------------------

export function decodeTimetzBinaryAt(bytes: Uint8Array, off: number, len: number): string {
  if (len !== 12) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary timetz length: ${len} (expected 12)`,
    )
  }
  const us = readInt64BE(bytes, off)
  if (us < 0n || us > US_PER_DAY) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Binary timetz microseconds out of range: ${us.toString()}`,
    )
  }
  const westSec = readInt32BE(bytes, off + 8)
  // Invert PostgreSQL West-positive sign to ISO 8601 East-positive sign
  const eastSec = -westSec
  const sign = eastSec >= 0 ? '+' : '-'
  const abs = Math.abs(eastSec)
  const hh = Math.floor(abs / 3600)
  const mm = Math.floor((abs % 3600) / 60)
  const ss = abs % 60
  const tz = ss === 0 ? `${sign}${pad2(hh)}:${pad2(mm)}` : `${sign}${pad2(hh)}:${pad2(mm)}:${pad2(ss)}`
  return `${formatTimeOfDayUs(us)}${tz}`
}

export function decodeTimetzBinary(bytes: Uint8Array): string {
  return decodeTimetzBinaryAt(bytes, 0, bytes.length)
}

export function encodeTimetzBinary(value: PgParam): Uint8Array {
  if (typeof value !== 'string') {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected string for timetz binary parameter')
  }
  const s = trimAscii(value)
  const timeRes = parseTimeOfDayAt(s, 0)
  const tzRes = parseTzOffsetEastSecondsAt(s, timeRes.nextPos)
  if (tzRes.nextPos !== s.length) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid timetz string: "${value}"`)
  }
  const out = new Uint8Array(12)
  writeInt64BE(out, 0, timeRes.microseconds)
  // Convert ISO East-positive to PostgreSQL West-positive
  writeInt32BE(out, 8, -tzRes.eastSeconds)
  return out
}

// ---------------------------------------------------------------------------
// timestamp (1114)
// ---------------------------------------------------------------------------

function formatPgMicrosIso(pgUs: bigint, suffix: '' | 'Z'): string {
  let pgDaysBig = pgUs / US_PER_DAY
  let remUs = pgUs % US_PER_DAY
  if (remUs < 0n) {
    pgDaysBig -= 1n
    remUs += US_PER_DAY
  }
  const civil = civilFromDays(Number(pgDaysBig) + PG_EPOCH_UNIX_DAYS)
  return `${formatYear(civil.year)}-${pad2(civil.month)}-${pad2(civil.day)}T${formatTimeOfDayUs(remUs)}${suffix}`
}

export function formatPgMicrosUtcIso(pgUs: bigint): string {
  return formatPgMicrosIso(pgUs, 'Z')
}

export function decodeTimestampBinaryAt(bytes: Uint8Array, off: number, len: number): string {
  if (len !== 8) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary timestamp length: ${len} (expected 8)`,
    )
  }
  const pgUs = readInt64BE(bytes, off)
  if (pgUs === INT64_MAX) return 'infinity'
  if (pgUs === INT64_MIN) return '-infinity'
  return formatPgMicrosIso(pgUs, '')
}

export function decodeTimestampBinary(bytes: Uint8Array): string {
  return decodeTimestampBinaryAt(bytes, 0, bytes.length)
}

export function encodeTimestampBinary(value: PgParam): Uint8Array {
  const out = new Uint8Array(8)
  if (value instanceof Date) {
    if (!Number.isFinite(value.getTime())) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Invalid Date for timestamp binary parameter')
    }
    const unixUs = BigInt(value.getTime()) * 1000n
    writeInt64BE(out, 0, unixUs - PG_EPOCH_UNIX_US)
    return out
  }
  if (typeof value === 'string') {
    const parsed = parseIsoTimestampToPgMicros(value, false)
    if (parsed.kind === 'infinity') {
      writeInt64BE(out, 0, INT64_MAX)
      return out
    }
    if (parsed.kind === '-infinity') {
      writeInt64BE(out, 0, INT64_MIN)
      return out
    }
    writeInt64BE(out, 0, parsed.pgUs)
    return out
  }
  throw pgProtocolError(
    PG_ERR_MALFORMED_VALUE,
    'Expected string or Date for timestamp binary parameter',
  )
}

// ---------------------------------------------------------------------------
// timestamptz (1184)
// ---------------------------------------------------------------------------

export function pgMicrosToTimestamptzValue(
  pgUs: bigint,
  mode: TimestamptzMode,
): PgTimestampValue {
  if (pgUs === INT64_MAX) return 'infinity'
  if (pgUs === INT64_MIN) return '-infinity'
  switch (mode) {
    case 'micros':
      return pgUs + PG_EPOCH_UNIX_US
    case 'string':
      return formatPgMicrosUtcIso(pgUs)
    case 'date': {
      const unixUs = pgUs + PG_EPOCH_UNIX_US
      let ms = unixUs / 1000n
      if (unixUs < 0n && unixUs % 1000n !== 0n) {
        ms -= 1n
      }
      if (ms < JS_DATE_MIN_MS || ms > JS_DATE_MAX_MS) {
        throw pgProtocolError(
          PG_ERR_MALFORMED_VALUE,
          `timestamptz value exceeds JavaScript Date bounds (use timestamptzMode: 'micros' or 'string')`,
        )
      }
      return new Date(Number(ms))
    }
    default:
      return assertNever(mode)
  }
}

export function decodeTimestamptzBinaryAt(
  bytes: Uint8Array,
  off: number,
  len: number,
  mode: TimestamptzMode = 'date',
): PgTimestampValue {
  if (len !== 8) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary timestamptz length: ${len} (expected 8)`,
    )
  }
  const pgUs = readInt64BE(bytes, off)
  return pgMicrosToTimestamptzValue(pgUs, mode)
}

export function decodeTimestamptzBinary(
  bytes: Uint8Array,
  mode: TimestamptzMode = 'date',
): PgTimestampValue {
  return decodeTimestamptzBinaryAt(bytes, 0, bytes.length, mode)
}

export function encodeTimestamptzBinary(value: PgParam): Uint8Array {
  const out = new Uint8Array(8)
  if (value instanceof Date) {
    if (!Number.isFinite(value.getTime())) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Invalid Date for timestamptz binary parameter')
    }
    const unixUs = BigInt(value.getTime()) * 1000n
    writeInt64BE(out, 0, unixUs - PG_EPOCH_UNIX_US)
    return out
  }
  if (typeof value === 'bigint') {
    const pgUs = value - PG_EPOCH_UNIX_US
    if (pgUs < INT64_MIN || pgUs > INT64_MAX) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'timestamptz bigint out of int64 range')
    }
    writeInt64BE(out, 0, pgUs)
    return out
  }
  if (typeof value === 'string') {
    const parsed = parseIsoTimestampToPgMicros(value, false)
    if (parsed.kind === 'infinity') {
      writeInt64BE(out, 0, INT64_MAX)
      return out
    }
    if (parsed.kind === '-infinity') {
      writeInt64BE(out, 0, INT64_MIN)
      return out
    }
    writeInt64BE(out, 0, parsed.pgUs)
    return out
  }
  throw pgProtocolError(
    PG_ERR_MALFORMED_VALUE,
    'Expected Date, bigint, or string for timestamptz binary parameter',
  )
}

// ---------------------------------------------------------------------------
// interval (1186)
// ---------------------------------------------------------------------------

export function decodeIntervalBinaryAt(bytes: Uint8Array, off: number, len: number): PgInterval {
  if (len !== 16) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Invalid binary interval length: ${len} (expected 16)`,
    )
  }
  const microseconds = readInt64BE(bytes, off)
  const days = readInt32BE(bytes, off + 8)
  const months = readInt32BE(bytes, off + 12)
  return { months, days, microseconds }
}

export function decodeIntervalBinary(bytes: Uint8Array): PgInterval {
  return decodeIntervalBinaryAt(bytes, 0, bytes.length)
}

export function encodeIntervalBinary(value: PgParam): Uint8Array {
  if (!isPgInterval(value)) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected PgInterval for interval binary parameter')
  }
  if (!Number.isInteger(value.days) || value.days < INT32_MIN || value.days > INT32_MAX) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `interval days out of int32 range: ${value.days}`)
  }
  if (!Number.isInteger(value.months) || value.months < INT32_MIN || value.months > INT32_MAX) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `interval months out of int32 range: ${value.months}`,
    )
  }
  if (value.microseconds < INT64_MIN || value.microseconds > INT64_MAX) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `interval microseconds out of int64 range: ${value.microseconds.toString()}`,
    )
  }
  const out = new Uint8Array(16)
  writeInt64BE(out, 0, value.microseconds)
  writeInt32BE(out, 8, value.days)
  writeInt32BE(out, 12, value.months)
  return out
}

// ---------------------------------------------------------------------------
// Binary arrays (0D, 1D, N-D)
// ---------------------------------------------------------------------------

export function decodeArrayBinary(
  bytes: Uint8Array,
  decoder: Utf8Decoder,
  decodeElement: (elemBytes: Uint8Array, decoder: Utf8Decoder) => PgValue,
): readonly PgValue[] {
  if (bytes.length < 12) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Truncated binary array header: ${bytes.length} bytes`,
    )
  }
  const ndim = readInt32BE(bytes, 0)
  // hasNull at offset 4 (0 or 1), elemOid at offset 8
  if (ndim < 0) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Negative binary array ndim: ${ndim}`)
  }
  if (ndim === 0) {
    if (bytes.length !== 12) {
      throw pgProtocolError(
        PG_ERR_MALFORMED_VALUE,
        `Unexpected trailing bytes in empty binary array: ${bytes.length}`,
      )
    }
    return []
  }

  const headerEnd = 12 + ndim * 8
  if (bytes.length < headerEnd) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Truncated binary array dimension table: ${bytes.length} < ${headerEnd}`,
    )
  }

  const dims: number[] = []
  for (let i = 0; i < ndim; i++) {
    const dim = readInt32BE(bytes, 12 + i * 8)
    // lbound at 12 + i * 8 + 4 (any signed int32 is valid)
    if (dim < 0) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Negative binary array dimension size: ${dim}`)
    }
    dims.push(dim)
  }

  let pos = headerEnd

  function decodeDim(dimIdx: number): readonly PgValue[] {
    const count = dims[dimIdx] ?? 0
    const arr: PgValue[] = []
    if (dimIdx === ndim - 1) {
      for (let i = 0; i < count; i++) {
        if (pos + 4 > bytes.length) {
          throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Truncated binary array element length')
        }
        const len = readInt32BE(bytes, pos)
        pos += 4
        if (len === -1) {
          arr.push(null)
        } else if (len < 0 || pos + len > bytes.length) {
          throw pgProtocolError(
            PG_ERR_MALFORMED_VALUE,
            `Invalid binary array element length: ${len}`,
          )
        } else {
          arr.push(decodeElement(bytes.subarray(pos, pos + len), decoder))
          pos += len
        }
      }
    } else {
      for (let i = 0; i < count; i++) {
        arr.push(decodeDim(dimIdx + 1))
      }
    }
    return arr
  }

  const result = decodeDim(0)
  if (pos !== bytes.length) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Trailing unread bytes in binary array: ${bytes.length - pos}`,
    )
  }
  return result
}

function unwrapParam(p: PgParam): PgParam {
  let cur: PgParam = p
  while (isPgTypedParam(cur)) {
    cur = cur.value
  }
  return cur
}

export function encodeArrayBinary(
  value: PgParam,
  elemOid: number,
  encodeElement: (elem: PgParam) => Uint8Array,
): Uint8Array {
  if (!isPgParamArray(value)) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected array for binary array parameter')
  }
  if (value.length === 0) {
    const out = new Uint8Array(12)
    writeInt32BE(out, 0, 0)
    writeInt32BE(out, 4, 0)
    writeUint32BE(out, 8, elemOid)
    return out
  }

  // Infer rectangular dimensions
  const dims: number[] = []
  let probe: PgParam = value
  while (isPgParamArray(probe)) {
    dims.push(probe.length)
    if (probe.length === 0) {
      break
    }
    const first: PgParam | undefined = probe[0]
    probe = first === undefined ? null : unwrapParam(first)
  }

  const ndim = dims.length
  const encodedLeaves: (Uint8Array | null)[] = []
  let hasNull = 0
  let payloadBytes = 0

  function collect(list: readonly PgParam[], depth: number): void {
    const expectedLen = dims[depth] ?? 0
    if (list.length !== expectedLen) {
      throw pgProtocolError(
        PG_ERR_MALFORMED_VALUE,
        `Non-rectangular array: expected length ${expectedLen} at depth ${depth}, got ${list.length}`,
      )
    }
    for (let i = 0; i < list.length; i++) {
      const raw = list[i]
      const item: PgParam = raw === undefined ? null : unwrapParam(raw)
      if (depth === ndim - 1) {
        if (item === null) {
          hasNull = 1
          encodedLeaves.push(null)
          payloadBytes += 4
        } else if (isPgParamArray(item)) {
          throw pgProtocolError(
            PG_ERR_MALFORMED_VALUE,
            'Non-rectangular array: unexpected nested array at leaf depth',
          )
        } else {
          const enc = encodeElement(item)
          encodedLeaves.push(enc)
          payloadBytes += 4 + enc.length
        }
      } else {
        if (!isPgParamArray(item)) {
          throw pgProtocolError(
            PG_ERR_MALFORMED_VALUE,
            'Non-rectangular array: expected nested array',
          )
        }
        collect(item, depth + 1)
      }
    }
  }

  collect(value, 0)

  const headerLen = 12 + ndim * 8
  const out = new Uint8Array(headerLen + payloadBytes)
  writeInt32BE(out, 0, ndim)
  writeInt32BE(out, 4, hasNull)
  writeUint32BE(out, 8, elemOid)

  let pos = 12
  for (let i = 0; i < ndim; i++) {
    writeInt32BE(out, pos, dims[i] ?? 0)
    writeInt32BE(out, pos + 4, 1) // default lower bound = 1
    pos += 8
  }

  for (let i = 0; i < encodedLeaves.length; i++) {
    const leaf = encodedLeaves[i]
    if (leaf === null || leaf === undefined) {
      writeInt32BE(out, pos, -1)
      pos += 4
    } else {
      writeInt32BE(out, pos, leaf.length)
      pos += 4
      out.set(leaf, pos)
      pos += leaf.length
    }
  }

  return out
}
