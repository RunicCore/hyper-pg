// Pure byte/character PostgreSQL text array parser and formatter (zero regexes, #simd accelerated).

import { Buffer } from '#buffer'
import { U8x16 } from '#simd'
import { PG_ERR_MALFORMED_VALUE, pgProtocolError } from '../errors.ts'
import { createUtf8Decoder, utf8Text, type Utf8Decoder } from './utf8.ts'
import { isPgParamArray, isPgTypedParam } from './values.ts'
import type { PgParam, PgValue } from './values.ts'

function isAsciiNull(s: string): boolean {
  if (s.length !== 4) return false
  const c0 = s.charCodeAt(0)
  const c1 = s.charCodeAt(1)
  const c2 = s.charCodeAt(2)
  const c3 = s.charCodeAt(3)
  return (
    (c0 === 78 || c0 === 110) && // N/n
    (c1 === 85 || c1 === 117) && // U/u
    (c2 === 76 || c2 === 108) && // L/l
    (c3 === 76 || c3 === 108) // L/l
  )
}

function isAsciiNullBytes(buf: Uint8Array, start: number, end: number): boolean {
  if (end - start !== 4) return false
  const c0 = buf[start] ?? 0
  const c1 = buf[start + 1] ?? 0
  const c2 = buf[start + 2] ?? 0
  const c3 = buf[start + 3] ?? 0
  return (
    (c0 === 78 || c0 === 110) && // N/n
    (c1 === 85 || c1 === 117) && // U/u
    (c2 === 76 || c2 === 108) && // L/l
    (c3 === 76 || c3 === 108) // L/l
  )
}

function utf8CharByteLength(leadByte: number): number {
  if (leadByte < 0x80) return 1
  if ((leadByte & 0xe0) === 0xc0) return 2
  if ((leadByte & 0xf0) === 0xe0) return 3
  if ((leadByte & 0xf8) === 0xf0) return 4
  return 1
}

function scanSignedIntBytes(buf: Uint8Array, pos: number, end: number): number {
  let i = pos
  if (i < end && (buf[i] === 45 || buf[i] === 43)) {
    i += 1
  }
  const digitStart = i
  while (i < end) {
    const c = buf[i] ?? 0
    if (c < 48 || c > 57) break
    i += 1
  }
  if (i === digitStart) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Malformed PostgreSQL array dimension bound')
  }
  return i
}

function skipDimensionPrefixBytes(buf: Uint8Array, start: number, end: number): number {
  let pos = start
  if (pos >= end || buf[pos] !== 91) {
    return start
  }
  while (pos < end && buf[pos] === 91) {
    // '['
    pos += 1
    pos = scanSignedIntBytes(buf, pos, end)
    if (pos >= end || buf[pos] !== 58) {
      // ':'
      throw pgProtocolError(
        PG_ERR_MALFORMED_VALUE,
        'Expected ":" in PostgreSQL array dimension bound',
      )
    }
    pos += 1
    pos = scanSignedIntBytes(buf, pos, end)
    if (pos >= end || buf[pos] !== 93) {
      // ']'
      throw pgProtocolError(
        PG_ERR_MALFORMED_VALUE,
        'Expected "]" in PostgreSQL array dimension bound',
      )
    }
    pos += 1
  }
  if (pos >= end || buf[pos] !== 61) {
    // '='
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      'Expected "=" after PostgreSQL array dimension bounds',
    )
  }
  return pos + 1
}

function findByteBounded(buf: Uint8Array, byte: number, pos: number, end: number): number {
  if (pos >= end) return -1
  const idx = U8x16.findByte(buf, pos, byte)
  return idx !== -1 && idx < end ? idx : -1
}

export function parseTextArrayBytes(
  bytes: Uint8Array,
  start: number,
  end: number,
  decoder: Utf8Decoder,
  parseElement: (raw: string) => PgValue,
  delimiter = ',',
): readonly PgValue[] {
  if (delimiter.length !== 1 || delimiter.charCodeAt(0) > 127) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Array delimiter must be a single ASCII character')
  }
  const delimByte = delimiter.charCodeAt(0)
  let pos = skipDimensionPrefixBytes(bytes, start, end)

  if (pos >= end || bytes[pos] !== 123) {
    // '{'
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'PostgreSQL array literal must start with "{"')
  }

  function parseGroup(): readonly PgValue[] {
    if (pos >= end || bytes[pos] !== 123) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected "{" in PostgreSQL array literal')
    }
    pos += 1 // consume '{'
    if (pos >= end) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Unterminated PostgreSQL array literal')
    }
    if (bytes[pos] === 125) {
      // '}'
      pos += 1
      return []
    }

    const result: PgValue[] = []
    while (true) {
      if (pos >= end) {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Unterminated PostgreSQL array literal')
      }
      const ch = bytes[pos]
      if (ch === 123) {
        // Nested '{'
        result.push(parseGroup())
      } else if (ch === 34) {
        // Quoted element '"'
        pos += 1
        let segStart = pos
        let nextQuote = findByteBounded(bytes, 34, pos, end)
        let nextEscape = findByteBounded(bytes, 92, pos, end)

        if (nextEscape === -1 || (nextQuote !== -1 && nextQuote < nextEscape)) {
          // Fast path: zero escapes in quoted string
          if (nextQuote === -1) {
            throw pgProtocolError(
              PG_ERR_MALFORMED_VALUE,
              'Unterminated double-quoted PostgreSQL array element',
            )
          }
          const raw = utf8Text(bytes, segStart, nextQuote - segStart, decoder)
          pos = nextQuote + 1
          result.push(parseElement(raw))
        } else {
          let buf = ''
          let closed = false
          while (pos < end) {
            if (nextEscape !== -1 && (nextQuote === -1 || nextEscape < nextQuote)) {
              if (nextEscape > segStart) {
                buf += utf8Text(bytes, segStart, nextEscape - segStart, decoder)
              }
              const escTarget = nextEscape + 1
              if (escTarget >= end) {
                throw pgProtocolError(
                  PG_ERR_MALFORMED_VALUE,
                  'Unterminated escape in quoted PostgreSQL array element',
                )
              }
              const charLen = utf8CharByteLength(bytes[escTarget] ?? 0)
              const escEnd = escTarget + charLen <= end ? escTarget + charLen : end
              buf += utf8Text(bytes, escTarget, escEnd - escTarget, decoder)
              pos = escEnd
              segStart = pos
              if (nextQuote !== -1 && nextQuote < pos) {
                nextQuote = findByteBounded(bytes, 34, pos, end)
              }
              nextEscape = findByteBounded(bytes, 92, pos, end)
            } else if (nextQuote !== -1) {
              if (nextQuote > segStart) {
                buf += utf8Text(bytes, segStart, nextQuote - segStart, decoder)
              }
              pos = nextQuote + 1
              closed = true
              break
            } else {
              break
            }
          }
          if (!closed) {
            throw pgProtocolError(
              PG_ERR_MALFORMED_VALUE,
              'Unterminated double-quoted PostgreSQL array element',
            )
          }
          result.push(parseElement(buf))
        }
      } else {
        // Unquoted element: scan for delimiter or '}' via #simd U8x16.findByte
        const elemStart = pos
        const delimPos = findByteBounded(bytes, delimByte, pos, end)
        const closePos = findByteBounded(bytes, 125, pos, end)
        let stop = end
        if (delimPos !== -1 && delimPos < stop) stop = delimPos
        if (closePos !== -1 && closePos < stop) stop = closePos

        const badBrace = findByteBounded(bytes, 123, pos, stop)
        const badQuote = findByteBounded(bytes, 34, pos, stop)
        if (badBrace !== -1 || badQuote !== -1) {
          throw pgProtocolError(
            PG_ERR_MALFORMED_VALUE,
            'Unexpected brace or quote inside unquoted PostgreSQL array element',
          )
        }
        if (stop === elemStart) {
          throw pgProtocolError(
            PG_ERR_MALFORMED_VALUE,
            'Unexpected empty unquoted element in PostgreSQL array literal',
          )
        }
        pos = stop
        if (isAsciiNullBytes(bytes, elemStart, stop)) {
          result.push(null)
        } else {
          result.push(parseElement(utf8Text(bytes, elemStart, stop - elemStart, decoder)))
        }
      }

      if (pos >= end) {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Unterminated PostgreSQL array literal')
      }
      const sep = bytes[pos]
      if (sep === delimByte) {
        pos += 1
        continue
      }
      if (sep === 125) {
        // '}'
        pos += 1
        break
      }
      throw pgProtocolError(
        PG_ERR_MALFORMED_VALUE,
        `Unexpected character "${String.fromCharCode(sep ?? 0)}" in PostgreSQL array literal`,
      )
    }

    return result
  }

  const parsed = parseGroup()
  if (pos !== end) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      'Unexpected trailing characters after PostgreSQL array literal',
    )
  }
  return parsed
}

export function parseTextArray(
  text: string,
  parseElement: (raw: string) => PgValue,
  delimiter = ',',
): readonly PgValue[] {
  const bytes = Buffer.from(text, 'utf8')
  return parseTextArrayBytes(bytes, 0, bytes.length, createUtf8Decoder(), parseElement, delimiter)
}

function needsArrayQuoting(raw: string, delimCode: number): boolean {
  if (raw.length === 0 || isAsciiNull(raw)) {
    return true
  }
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i)
    if (
      c === delimCode ||
      c === 123 || // '{'
      c === 125 || // '}'
      c === 34 || // '"'
      c === 92 || // '\'
      c <= 32 // ASCII whitespace & control chars
    ) {
      return true
    }
  }
  return false
}

function quoteArrayElement(raw: string): string {
  let out = '"'
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i)
    if (c === 34 || c === 92) {
      out += '\\'
    }
    out += raw.charAt(i)
  }
  out += '"'
  return out
}

export function formatTextArray(
  items: readonly PgParam[],
  formatElement: (item: PgParam) => string,
  delimiter = ',',
): string {
  if (delimiter.length !== 1) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Array delimiter must be a single character')
  }
  const delimCode = delimiter.charCodeAt(0)

  function formatList(list: readonly PgParam[]): string {
    let out = '{'
    for (let i = 0; i < list.length; i++) {
      if (i > 0) {
        out += delimiter
      }
      const rawItem = list[i]
      if (rawItem === undefined || rawItem === null) {
        out += 'NULL'
        continue
      }
      const item: PgParam = isPgTypedParam(rawItem) ? rawItem.value : rawItem
      if (item === null) {
        out += 'NULL'
      } else if (isPgParamArray(item)) {
        out += formatList(item)
      } else {
        const formatted = formatElement(item)
        out += needsArrayQuoting(formatted, delimCode) ? quoteArrayElement(formatted) : formatted
      }
    }
    out += '}'
    return out
  }

  return formatList(items)
}
