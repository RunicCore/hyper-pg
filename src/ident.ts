import { Buffer } from '#buffer'
import { PG_ERR_MALFORMED_VALUE, pgProtocolError } from './errors.ts'

export const PG_MAX_IDENTIFIER_BYTES = 63

export function validateNoNul(value: string, label: string): void {
  if (value.indexOf('\0') !== -1) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, `${label} must not contain NUL bytes`)
  }
}

export function quoteIdentifier(name: string): string {
  if (name.length === 0) {
    throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Identifier must not be empty')
  }
  validateNoNul(name, 'Identifier')
  const byteLen = Buffer.byteLength(name, 'utf8')
  if (byteLen > PG_MAX_IDENTIFIER_BYTES) {
    throw pgProtocolError(
      PG_ERR_MALFORMED_VALUE,
      `Identifier exceeds PostgreSQL ${PG_MAX_IDENTIFIER_BYTES}-byte UTF-8 limit (${byteLen} bytes)`,
    )
  }

  let out = '"'
  for (let i = 0; i < name.length; i++) {
    if (name.charCodeAt(i) === 34) {
      out += '""'
    } else {
      out += name.charAt(i)
    }
  }
  out += '"'
  return out
}
