// Pure character-by-character PostgreSQL text array parser and formatter (zero regexes).

import { PG_ERR_MALFORMED_VALUE, pgProtocolError } from '../errors.ts'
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

function scanSignedInt(text: string, pos: number): number {
  let i = pos
  if (i < text.length && (text.charCodeAt(i) === 45 || text.charCodeAt(i) === 43)) {
    i += 1
  }
  const digitStart = i
  while (i < text.length) {
    const c = text.charCodeAt(i)
    if (c < 48 || c > 57) break
    i += 1
  }
  if (i === digitStart) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Malformed PostgreSQL array dimension bound')
  }
  return i
}

function skipDimensionPrefix(text: string): number {
  let pos = 0
  if (pos >= text.length || text.charCodeAt(pos) !== 91) {
    return 0
  }
  while (pos < text.length && text.charCodeAt(pos) === 91) {
    // '['
    pos += 1
    pos = scanSignedInt(text, pos)
    if (pos >= text.length || text.charCodeAt(pos) !== 58) {
      // ':'
      throw pgProtocolError(
        PG_ERR_MALFORMED_VALUE,
        'Expected ":" in PostgreSQL array dimension bound',
      )
    }
    pos += 1
    pos = scanSignedInt(text, pos)
    if (pos >= text.length || text.charCodeAt(pos) !== 93) {
      // ']'
      throw pgProtocolError(
        PG_ERR_MALFORMED_VALUE,
        'Expected "]" in PostgreSQL array dimension bound',
      )
    }
    pos += 1
  }
  if (pos >= text.length || text.charCodeAt(pos) !== 61) {
    // '='
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      'Expected "=" after PostgreSQL array dimension bounds',
    )
  }
  return pos + 1
}

export function parseTextArray(
  text: string,
  parseElement: (raw: string) => PgValue,
  delimiter = ',',
): readonly PgValue[] {
  if (delimiter.length !== 1) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Array delimiter must be a single character')
  }
  const delimCode = delimiter.charCodeAt(0)
  const len = text.length
  let pos = skipDimensionPrefix(text)

  if (pos >= len || text.charCodeAt(pos) !== 123) {
    // '{'
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'PostgreSQL array literal must start with "{"')
  }

  function parseGroup(): readonly PgValue[] {
    if (pos >= len || text.charCodeAt(pos) !== 123) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected "{" in PostgreSQL array literal')
    }
    pos += 1 // consume '{'
    if (pos >= len) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Unterminated PostgreSQL array literal')
    }
    if (text.charCodeAt(pos) === 125) {
      // '}'
      pos += 1
      return []
    }

    const result: PgValue[] = []
    while (true) {
      if (pos >= len) {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Unterminated PostgreSQL array literal')
      }
      const ch = text.charCodeAt(pos)
      if (ch === 123) {
        // Nested '{'
        result.push(parseGroup())
      } else if (ch === 34) {
        // Quoted element '"'
        pos += 1
        let buf = ''
        let closed = false
        while (pos < len) {
          const c = text.charCodeAt(pos)
          if (c === 92) {
            // '\'
            pos += 1
            if (pos >= len) {
              throw pgProtocolError(
                PG_ERR_MALFORMED_VALUE,
                'Unterminated escape in quoted PostgreSQL array element',
              )
            }
            buf += text.charAt(pos)
            pos += 1
          } else if (c === 34) {
            // closing '"'
            pos += 1
            closed = true
            break
          } else {
            buf += text.charAt(pos)
            pos += 1
          }
        }
        if (!closed) {
          throw pgProtocolError(
            PG_ERR_MALFORMED_VALUE,
            'Unterminated double-quoted PostgreSQL array element',
          )
        }
        result.push(parseElement(buf))
      } else {
        // Unquoted element
        const start = pos
        while (pos < len) {
          const c = text.charCodeAt(pos)
          if (c === delimCode || c === 125) {
            break
          }
          if (c === 123 || c === 34) {
            throw pgProtocolError(
              PG_ERR_MALFORMED_VALUE,
              'Unexpected brace or quote inside unquoted PostgreSQL array element',
            )
          }
          pos += 1
        }
        if (pos === start) {
          throw pgProtocolError(
            PG_ERR_MALFORMED_VALUE,
            'Unexpected empty unquoted element in PostgreSQL array literal',
          )
        }
        const raw = text.slice(start, pos)
        if (isAsciiNull(raw)) {
          result.push(null)
        } else {
          result.push(parseElement(raw))
        }
      }

      if (pos >= len) {
        throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Unterminated PostgreSQL array literal')
      }
      const sep = text.charCodeAt(pos)
      if (sep === delimCode) {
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
        `Unexpected character "${text.charAt(pos)}" in PostgreSQL array literal`,
      )
    }

    return result
  }

  const parsed = parseGroup()
  if (pos !== len) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      'Unexpected trailing characters after PostgreSQL array literal',
    )
  }
  return parsed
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
