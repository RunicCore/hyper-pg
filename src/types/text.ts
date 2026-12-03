// PostgreSQL text wire protocol decoders and encoders for all built-in scalar OIDs.
// Strict mode only: zero `any`, zero `as` casts, zero module-level heap state, zero regexes.

import { Buffer } from '#buffer'
import type { TimestamptzMode } from '../config.ts'
import {
  PG_ERR_INT8_OVERFLOW,
  PG_ERR_MALFORMED_VALUE,
  pgProtocolError,
} from '../errors.ts'
import { validateNoNul } from '../ident.ts'
import { formatTextArray } from './array-lexer.ts'
import {
  INT16_MAX,
  INT16_MIN,
  INT32_MAX,
  INT32_MIN,
  INT64_MAX,
  INT64_MIN,
  MAX_SAFE_INT_BIGINT,
  MIN_SAFE_INT_BIGINT,
  UINT32_MAX,
  US_PER_HOUR,
  US_PER_MINUTE,
  US_PER_SECOND,
  asciiLower,
  hexDigitValue,
  parseIsoTimestampToPgMicros,
  pgMicrosToTimestamptzValue,
  trimAscii,
} from './binary.ts'
import { isPgInterval, isPgParamArray, isPgTypedParam } from './values.ts'
import type { PgInterval, PgParam, PgTimestampValue } from './values.ts'

// ---------------------------------------------------------------------------
// bool (16)
// ---------------------------------------------------------------------------

export function decodeBoolText(text: string): boolean {
  const s = asciiLower(trimAscii(text))
  if (s === 't' || s === 'true' || s === 'y' || s === 'yes' || s === 'on' || s === '1') {
    return true
  }
  if (s === 'f' || s === 'false' || s === 'n' || s === 'no' || s === 'off' || s === '0') {
    return false
  }
  throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid text bool value: "${text}"`)
}

export function encodeBoolText(value: PgParam): string {
  if (typeof value !== 'boolean') {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected boolean for bool text parameter')
  }
  return value ? 'true' : 'false'
}

// ---------------------------------------------------------------------------
// int2 (21), int4 (23), oid (26), int8 (20)
// ---------------------------------------------------------------------------

function parseSignedIntText(text: string, min: number, max: number, label: string): number {
  const s = trimAscii(text)
  if (s.length === 0) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Empty ${label} value`)
  }
  let pos = 0
  let negative = false
  const c0 = s.charCodeAt(0)
  if (c0 === 45) {
    negative = true
    pos = 1
  } else if (c0 === 43) {
    pos = 1
  }
  if (pos >= s.length) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid ${label} value: "${text}"`)
  }
  let acc = 0
  for (let i = pos; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (c < 48 || c > 57) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid ${label} value: "${text}"`)
    }
    acc = acc * 10 + (c - 48)
    if (!Number.isSafeInteger(acc)) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `${label} value out of range: "${text}"`)
    }
  }
  const value = negative ? (acc === 0 ? 0 : -acc) : acc
  if (value < min || value > max) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `${label} value out of range: "${text}"`)
  }
  return value
}

export function decodeInt2Text(text: string): number {
  return parseSignedIntText(text, INT16_MIN, INT16_MAX, 'int2')
}

export function decodeInt4Text(text: string): number {
  return parseSignedIntText(text, INT32_MIN, INT32_MAX, 'int4')
}

export function decodeOidText(text: string): number {
  return parseSignedIntText(text, 0, UINT32_MAX, 'oid')
}

export function decodeInt8Text(text: string): bigint {
  const s = trimAscii(text)
  if (s.length === 0) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Empty int8 value')
  }
  let pos = 0
  const c0 = s.charCodeAt(0)
  if (c0 === 45 || c0 === 43) {
    pos = 1
  }
  if (pos >= s.length) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid int8 value: "${text}"`)
  }
  for (let i = pos; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (c < 48 || c > 57) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid int8 value: "${text}"`)
    }
  }
  const big = BigInt(s)
  if (big < INT64_MIN || big > INT64_MAX) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `int8 value out of range: "${text}"`)
  }
  return big
}

export function decodeInt8AsNumberText(text: string): number {
  const big = decodeInt8Text(text)
  if (big < MIN_SAFE_INT_BIGINT || big > MAX_SAFE_INT_BIGINT) {
    throw pgProtocolError(
      PG_ERR_INT8_OVERFLOW,
      `int8 value ${big.toString()} exceeds JavaScript safe integer range`,
    )
  }
  return Number(big)
}

export function encodeIntText(value: PgParam, label: string): string {
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Expected integer for ${label}: ${value}`)
    }
    return String(value)
  }
  if (typeof value === 'bigint') {
    return value.toString()
  }
  throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Expected integer for ${label} text parameter`)
}

// ---------------------------------------------------------------------------
// float4 (700), float8 (701)
// ---------------------------------------------------------------------------

export function decodeFloatText(text: string): number {
  const s = trimAscii(text)
  if (s.length === 0) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Empty float value')
  }
  const lower = asciiLower(s)
  if (lower === 'nan') return NaN
  if (lower === 'infinity' || lower === '+infinity') return Infinity
  if (lower === '-infinity') return -Infinity
  const n = Number(s)
  if (Number.isNaN(n)) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid float value: "${text}"`)
  }
  return n
}

export function encodeFloatText(value: PgParam): string {
  if (typeof value !== 'number') {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected number for float text parameter')
  }
  if (Number.isNaN(value)) return 'NaN'
  if (value === Infinity) return 'Infinity'
  if (value === -Infinity) return '-Infinity'
  return String(value)
}

// ---------------------------------------------------------------------------
// numeric (1700)
// ---------------------------------------------------------------------------

export function decodeNumericText(text: string): string {
  const s = trimAscii(text)
  if (s.length === 0) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Empty numeric value')
  }
  const lower = asciiLower(s)
  if (lower === 'nan') return 'NaN'
  if (lower === 'infinity' || lower === '+infinity') return 'Infinity'
  if (lower === '-infinity') return '-Infinity'

  let pos = 0
  const c0 = s.charCodeAt(0)
  if (c0 === 45 || c0 === 43) pos = 1
  let digits = 0
  while (pos < s.length && s.charCodeAt(pos) >= 48 && s.charCodeAt(pos) <= 57) {
    digits += 1
    pos += 1
  }
  if (pos < s.length && s.charCodeAt(pos) === 46) {
    pos += 1
    while (pos < s.length && s.charCodeAt(pos) >= 48 && s.charCodeAt(pos) <= 57) {
      digits += 1
      pos += 1
    }
  }
  if (digits === 0) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid numeric value: "${text}"`)
  }
  if (pos < s.length && (s.charCodeAt(pos) === 101 || s.charCodeAt(pos) === 69)) {
    pos += 1
    if (pos < s.length && (s.charCodeAt(pos) === 45 || s.charCodeAt(pos) === 43)) {
      pos += 1
    }
    const expStart = pos
    while (pos < s.length && s.charCodeAt(pos) >= 48 && s.charCodeAt(pos) <= 57) {
      pos += 1
    }
    if (pos === expStart) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid numeric exponent: "${text}"`)
    }
  }
  if (pos !== s.length) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid numeric value: "${text}"`)
  }
  return s
}

export function encodeNumericText(value: PgParam): string {
  if (typeof value === 'string') return decodeNumericText(value)
  if (typeof value === 'bigint') return value.toString()
  if (typeof value === 'number') return encodeFloatText(value)
  throw pgProtocolError(
    PG_ERR_MALFORMED_VALUE,
    'Expected string, number, or bigint for numeric text parameter',
  )
}

// ---------------------------------------------------------------------------
// text / varchar / bpchar / name / uuid / inet / cidr / json / jsonb
// ---------------------------------------------------------------------------

export function decodeTextPass(text: string): string {
  return text
}

export function encodeStringText(value: PgParam): string {
  if (typeof value !== 'string') {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected string for text parameter')
  }
  validateNoNul(value, 'text parameter')
  return value
}

// ---------------------------------------------------------------------------
// bytea (17) — pure character scanner for \x hex AND legacy \NNN / \\ escape
// ---------------------------------------------------------------------------

export function decodeByteaText(text: string): Uint8Array {
  if (
    text.length >= 2 &&
    text.charCodeAt(0) === 92 && // '\'
    (text.charCodeAt(1) === 120 || text.charCodeAt(1) === 88) // 'x' / 'X'
  ) {
    const hexLen = text.length - 2
    if (hexLen % 2 !== 0) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Odd-length hex bytea literal')
    }
    const out = new Uint8Array(hexLen / 2)
    for (let i = 0; i < out.length; i++) {
      const hi = hexDigitValue(text.charCodeAt(2 + i * 2))
      const lo = hexDigitValue(text.charCodeAt(2 + i * 2 + 1))
      if (hi < 0 || lo < 0) {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Invalid hex digit in bytea literal')
      }
      out[i] = (hi << 4) | lo
    }
    return out
  }

  // Legacy PostgreSQL bytea escape format
  const bytes: number[] = []
  let i = 0
  while (i < text.length) {
    const c = text.charCodeAt(i)
    if (c === 92) {
      // '\'
      if (i + 1 >= text.length) {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Truncated escape in bytea literal')
      }
      const next = text.charCodeAt(i + 1)
      if (next === 92) {
        bytes.push(92)
        i += 2
      } else if (next >= 48 && next <= 55) {
        if (i + 3 >= text.length) {
          throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Truncated octal escape in bytea literal')
        }
        const d1 = text.charCodeAt(i + 2)
        const d2 = text.charCodeAt(i + 3)
        if (d1 < 48 || d1 > 55 || d2 < 48 || d2 > 55) {
          throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Invalid octal escape in bytea literal')
        }
        const val = ((next - 48) << 6) | ((d1 - 48) << 3) | (d2 - 48)
        if (val > 255) {
          throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Octal escape out of byte range in bytea')
        }
        bytes.push(val)
        i += 4
      } else {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Invalid escape sequence in bytea literal')
      }
    } else if (c < 128) {
      bytes.push(c)
      i += 1
    } else {
      let end = i + 1
      if (c >= 0xd800 && c <= 0xdbff && end < text.length) {
        const low = text.charCodeAt(end)
        if (low >= 0xdc00 && low <= 0xdfff) {
          end += 1
        }
      }
      const utf8 = Buffer.from(text.slice(i, end), 'utf8')
      for (let j = 0; j < utf8.length; j++) {
        const b = utf8[j]
        if (b !== undefined) bytes.push(b)
      }
      i = end
    }
  }
  return new Uint8Array(bytes)
}

export function encodeByteaText(value: PgParam): string {
  if (!(value instanceof Uint8Array)) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected Uint8Array for bytea text parameter')
  }
  let out = '\\x'
  for (let i = 0; i < value.length; i++) {
    const b = value[i] ?? 0
    const hi = (b >>> 4) & 0xf
    const lo = b & 0xf
    out += String.fromCharCode(hi < 10 ? 48 + hi : 87 + hi)
    out += String.fromCharCode(lo < 10 ? 48 + lo : 87 + lo)
  }
  return out
}

// ---------------------------------------------------------------------------
// timestamptz (1184)
// ---------------------------------------------------------------------------

export function decodeTimestamptzText(
  text: string,
  mode: TimestamptzMode = 'date',
): PgTimestampValue {
  const parsed = parseIsoTimestampToPgMicros(text, false)
  if (parsed.kind === 'infinity') return 'infinity'
  if (parsed.kind === '-infinity') return '-infinity'
  return pgMicrosToTimestamptzValue(parsed.pgUs, mode)
}

// ---------------------------------------------------------------------------
// interval (1186) — pure character scanner for Postgres & ISO 8601 intervals
// ---------------------------------------------------------------------------

function parseTimeComponentUs(token: string): bigint {
  let pos = 0
  let negative = false
  const c0 = token.charCodeAt(0)
  if (c0 === 45) {
    negative = true
    pos = 1
  } else if (c0 === 43) {
    pos = 1
  }

  const hStart = pos
  let hours = 0n
  while (pos < token.length && token.charCodeAt(pos) >= 48 && token.charCodeAt(pos) <= 57) {
    hours = hours * 10n + BigInt(token.charCodeAt(pos) - 48)
    pos += 1
  }
  if (pos === hStart || pos >= token.length || token.charCodeAt(pos) !== 58) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid interval time component: "${token}"`)
  }
  pos += 1

  const mStart = pos
  let minutes = 0n
  while (pos < token.length && token.charCodeAt(pos) >= 48 && token.charCodeAt(pos) <= 57) {
    minutes = minutes * 10n + BigInt(token.charCodeAt(pos) - 48)
    pos += 1
  }
  if (pos === mStart) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid interval time component: "${token}"`)
  }

  let seconds = 0n
  let fracUs = 0n
  if (pos < token.length && token.charCodeAt(pos) === 58) {
    pos += 1
    const sStart = pos
    while (pos < token.length && token.charCodeAt(pos) >= 48 && token.charCodeAt(pos) <= 57) {
      seconds = seconds * 10n + BigInt(token.charCodeAt(pos) - 48)
      pos += 1
    }
    if (pos === sStart) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid interval seconds: "${token}"`)
    }
    if (pos < token.length && token.charCodeAt(pos) === 46) {
      pos += 1
      const fStart = pos
      let scale = 100000n
      while (pos < token.length && token.charCodeAt(pos) >= 48 && token.charCodeAt(pos) <= 57) {
        if (scale > 0n) {
          fracUs += BigInt(token.charCodeAt(pos) - 48) * scale
          scale /= 10n
        }
        pos += 1
      }
      if (pos === fStart) {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid interval fractional seconds: "${token}"`)
      }
    }
  }

  if (pos !== token.length) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid interval time component: "${token}"`)
  }

  const total = hours * US_PER_HOUR + minutes * US_PER_MINUTE + seconds * US_PER_SECOND + fracUs
  return negative ? -total : total
}

function parseIso8601Interval(raw: string): PgInterval {
  let pos = 0
  let globalSign = 1
  if (raw.charCodeAt(pos) === 45) {
    globalSign = -1
    pos += 1
  } else if (raw.charCodeAt(pos) === 43) {
    pos += 1
  }
  if (pos >= raw.length || (raw.charCodeAt(pos) !== 80 && raw.charCodeAt(pos) !== 112)) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid ISO 8601 interval: "${raw}"`)
  }
  pos += 1

  let months = 0
  let days = 0
  let microseconds = 0n
  let inTime = false

  while (pos < raw.length) {
    const c = raw.charCodeAt(pos)
    if (c === 84 || c === 116) {
      inTime = true
      pos += 1
      continue
    }
    let partSign = 1
    if (c === 45) {
      partSign = -1
      pos += 1
    } else if (c === 43) {
      pos += 1
    }
    const intStart = pos
    let intPart = 0n
    while (pos < raw.length && raw.charCodeAt(pos) >= 48 && raw.charCodeAt(pos) <= 57) {
      intPart = intPart * 10n + BigInt(raw.charCodeAt(pos) - 48)
      pos += 1
    }
    let fracUs = 0n
    if (pos < raw.length && raw.charCodeAt(pos) === 46) {
      pos += 1
      let scale = 100000n
      while (pos < raw.length && raw.charCodeAt(pos) >= 48 && raw.charCodeAt(pos) <= 57) {
        if (scale > 0n) {
          fracUs += BigInt(raw.charCodeAt(pos) - 48) * scale
          scale /= 10n
        }
        pos += 1
      }
    }
    if (pos === intStart || pos >= raw.length) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid ISO 8601 interval: "${raw}"`)
    }
    const unit = asciiLower(raw.charAt(pos))
    pos += 1
    const sign = globalSign * partSign
    if (!inTime) {
      if (unit === 'y') {
        months += sign * Number(intPart) * 12
      } else if (unit === 'm') {
        months += sign * Number(intPart)
      } else if (unit === 'w') {
        days += sign * Number(intPart) * 7
      } else if (unit === 'd') {
        days += sign * Number(intPart)
      } else {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Unknown ISO 8601 date unit "${unit}"`)
      }
    } else {
      if (unit === 'h') {
        microseconds += BigInt(sign) * intPart * US_PER_HOUR
      } else if (unit === 'm') {
        microseconds += BigInt(sign) * intPart * US_PER_MINUTE
      } else if (unit === 's') {
        microseconds += BigInt(sign) * (intPart * US_PER_SECOND + fracUs)
      } else {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Unknown ISO 8601 time unit "${unit}"`)
      }
    }
  }
  return { months, days, microseconds }
}

function splitWhitespaceTokens(input: string): string[] {
  const tokens: string[] = []
  let i = 0
  while (i < input.length) {
    while (i < input.length && input.charCodeAt(i) <= 32) {
      i += 1
    }
    if (i >= input.length) break
    const start = i
    while (i < input.length && input.charCodeAt(i) > 32) {
      i += 1
    }
    tokens.push(input.slice(start, i))
  }
  return tokens
}

export function decodeIntervalText(text: string): PgInterval {
  const s = trimAscii(text)
  if (s.length === 0) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Empty interval value')
  }
  const first = s.charCodeAt(0)
  if (
    first === 80 ||
    first === 112 ||
    ((first === 45 || first === 43) &&
      s.length >= 2 &&
      (s.charCodeAt(1) === 80 || s.charCodeAt(1) === 112))
  ) {
    return parseIso8601Interval(s)
  }

  const tokens = splitWhitespaceTokens(s)
  let months = 0
  let days = 0
  let microseconds = 0n

  let idx = 0
  while (idx < tokens.length) {
    const tok = tokens[idx] ?? ''
    const lowerTok = asciiLower(tok)
    if (lowerTok === 'ago') {
      months = -months
      days = -days
      microseconds = -microseconds
      idx += 1
      continue
    }
    if (tok.indexOf(':') !== -1) {
      microseconds += parseTimeComponentUs(tok)
      idx += 1
      continue
    }
    if (idx + 1 >= tokens.length) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Malformed interval token: "${text}"`)
    }
    const unit = asciiLower(tokens[idx + 1] ?? '')
    const numVal = Number(tok)
    if (Number.isNaN(numVal) || !Number.isFinite(numVal)) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Invalid interval quantity "${tok}"`)
    }
    if (unit === 'year' || unit === 'years' || unit === 'yr' || unit === 'yrs' || unit === 'y') {
      months += Math.trunc(numVal * 12)
    } else if (
      unit === 'mon' ||
      unit === 'mons' ||
      unit === 'month' ||
      unit === 'months'
    ) {
      months += Math.trunc(numVal)
    } else if (unit === 'week' || unit === 'weeks' || unit === 'w') {
      days += Math.trunc(numVal * 7)
    } else if (unit === 'day' || unit === 'days' || unit === 'd') {
      days += Math.trunc(numVal)
    } else if (unit === 'hour' || unit === 'hours' || unit === 'hr' || unit === 'hrs' || unit === 'h') {
      microseconds += BigInt(Math.round(numVal * 3600000000))
    } else if (
      unit === 'min' ||
      unit === 'mins' ||
      unit === 'minute' ||
      unit === 'minutes' ||
      unit === 'm'
    ) {
      microseconds += BigInt(Math.round(numVal * 60000000))
    } else if (
      unit === 'sec' ||
      unit === 'secs' ||
      unit === 'second' ||
      unit === 'seconds' ||
      unit === 's'
    ) {
      microseconds += BigInt(Math.round(numVal * 1000000))
    } else {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `Unknown interval unit "${unit}" in "${text}"`)
    }
    idx += 2
  }

  return { months, days, microseconds }
}

function pad2Int(n: number): string {
  return n < 10 ? `0${n}` : `${n}`
}

function pad6Int(n: number): string {
  const s = `${n}`
  return s.length >= 6 ? s : `${'0'.repeat(6 - s.length)}${s}`
}

export function encodeIntervalText(value: PgParam): string {
  if (typeof value === 'string') {
    validateNoNul(value, 'interval parameter')
    return value
  }
  if (!isPgInterval(value)) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      'Expected PgInterval or string for interval text parameter',
    )
  }
  const parts: string[] = []
  if (value.months !== 0) {
    parts.push(`${value.months} mons`)
  }
  if (value.days !== 0) {
    parts.push(`${value.days} days`)
  }
  if (value.microseconds !== 0n || parts.length === 0) {
    // Use local BigInt literals rather than module-level BigInt constants so this
    // function stays strict multi-realm safe (threads:module-state-realm).
    const neg = value.microseconds < 0n
    const abs = neg ? -value.microseconds : value.microseconds
    let hStr: string
    let mins: number
    let secs: number
    let frac: number
    if (abs <= 9_007_199_254_740_991n) {
      const absNum = Number(abs)
      const hours = Math.floor(absNum / 3_600_000_000)
      const remH = absNum - hours * 3_600_000_000
      mins = Math.floor(remH / 60_000_000)
      const remM = remH - mins * 60_000_000
      secs = Math.floor(remM / 1_000_000)
      frac = remM - secs * 1_000_000
      hStr = hours < 10 ? `0${hours}` : `${hours}`
    } else {
      const hours = abs / 3_600_000_000n
      const remH = abs % 3_600_000_000n
      mins = Number(remH / 60_000_000n)
      const remM = remH % 60_000_000n
      secs = Number(remM / 1_000_000n)
      frac = Number(remM % 1_000_000n)
      hStr = hours < 10n ? `0${hours.toString()}` : hours.toString()
    }
    let timeStr = `${neg ? '-' : ''}${hStr}:${pad2Int(mins)}:${pad2Int(secs)}`
    if (frac !== 0) {
      let fStr = pad6Int(frac)
      let end = fStr.length
      while (end > 0 && fStr.charCodeAt(end - 1) === 48) {
        end -= 1
      }
      fStr = fStr.slice(0, end)
      timeStr += `.${fStr}`
    }
    parts.push(timeStr)
  }
  return parts.join(' ')
}

// ---------------------------------------------------------------------------
// Generic text parameter formatter (with NUL validation)
// ---------------------------------------------------------------------------

export function formatParamText(value: PgParam): string {
  let cur: PgParam = value
  while (isPgTypedParam(cur)) {
    cur = cur.value
  }
  if (cur === null) {
    return ''
  }
  if (typeof cur === 'string') {
    validateNoNul(cur, 'text parameter')
    return cur
  }
  if (typeof cur === 'boolean') {
    return cur ? 'true' : 'false'
  }
  if (typeof cur === 'number') {
    return encodeFloatText(cur)
  }
  if (typeof cur === 'bigint') {
    return cur.toString()
  }
  if (cur instanceof Date) {
    if (!Number.isFinite(cur.getTime())) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Invalid Date parameter')
    }
    return cur.toISOString()
  }
  if (cur instanceof Uint8Array) {
    return encodeByteaText(cur)
  }
  if (isPgInterval(cur)) {
    return encodeIntervalText(cur)
  }
  if (isPgParamArray(cur)) {
    const out = formatTextArray(cur, formatParamText)
    validateNoNul(out, 'text array parameter')
    return out
  }
  throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Unsupported PostgreSQL parameter value')
}
