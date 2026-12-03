// Structured PostgreSQL errors, error codes, and shared ErrorResponse/NoticeResponse diagnostic parser.

import { U8x16 } from '#simd'
import { utf8Text, type Utf8Decoder } from './types/utf8.ts'

// Connection errors (1001-1007)
export const PG_ERR_CONNECT_FAILED = 1001
export const PG_ERR_CONNECTION_DROPPED = 1002
export const PG_ERR_TLS_FAILED = 1003
export const PG_ERR_AUTH_FAILED = 1004
export const PG_ERR_CLOSED = 1005
export const PG_ERR_INVALID_CONFIG = 1006
export const PG_ERR_NO_MATCHING_HOST = 1007

// Protocol errors (2001-2005)
export const PG_ERR_INVALID_MESSAGE = 2001
export const PG_ERR_MALFORMED_VALUE = 2002
export const PG_ERR_MAX_MESSAGE_SIZE = 2003
export const PG_ERR_INT8_OVERFLOW = 2004
export const PG_ERR_UNEXPECTED_STATE = 2005

// Timeout & cancel errors (3001-3004)
export const PG_ERR_CONNECT_TIMEOUT = 3001
export const PG_ERR_QUERY_TIMEOUT = 3002
export const PG_ERR_ACQUIRE_TIMEOUT = 3003
export const PG_ERR_QUERY_CANCELED = 3004

// Database errors (4000-4006)
export const PG_ERR_DATABASE = 4000
export const PG_ERR_INTEGRITY_CONSTRAINT = 4001
export const PG_ERR_SERIALIZATION_OR_DEADLOCK = 4002
export const PG_ERR_DB_CANCELED = 4003
export const PG_ERR_SYNTAX_OR_ACCESS = 4004
export const PG_ERR_FATAL = 4005
export const PG_ERR_CACHED_PLAN_INVALIDATED = 4006

// Schema errors (6001-6003)
export const PG_ERR_SCHEMA_ENCODE = 6001
export const PG_ERR_SCHEMA_DECODE = 6002
export const PG_ERR_SCHEMA_ROW_COUNT = 6003

export interface PgDiagnosticFields {
  readonly severity: string
  readonly severityLocalized: string | undefined
  readonly sqlState: string
  readonly message: string
  readonly detail: string | undefined
  readonly hint: string | undefined
  readonly position: number | undefined
  readonly internalPosition: number | undefined
  readonly internalQuery: string | undefined
  readonly where: string | undefined
  readonly schema: string | undefined
  readonly table: string | undefined
  readonly column: string | undefined
  readonly dataType: string | undefined
  readonly constraint: string | undefined
  readonly file: string | undefined
  readonly line: string | undefined
  readonly routine: string | undefined
}

export class PgError extends Error {
  readonly code: number

  constructor(code: number, message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = 'PgError'
    this.code = code
  }
}

export class PgConnectionError extends PgError {
  readonly endpoint: string | undefined

  constructor(code: number, message: string, endpoint?: string, options?: ErrorOptions) {
    super(code, message, options)
    this.name = 'PgConnectionError'
    this.endpoint = endpoint
  }
}

export class PgProtocolError extends PgError {
  constructor(code: number, message: string, options?: ErrorOptions) {
    super(code, message, options)
    this.name = 'PgProtocolError'
  }
}

export class PgTimeoutError extends PgError {
  readonly timeoutMs: number

  constructor(code: number, message: string, timeoutMs: number, options?: ErrorOptions) {
    super(code, message, options)
    this.name = 'PgTimeoutError'
    this.timeoutMs = timeoutMs
  }
}

export class PgDatabaseError extends PgError {
  readonly sqlState: string
  readonly severity: string
  readonly severityLocalized: string | undefined
  readonly detail: string | undefined
  readonly hint: string | undefined
  readonly position: number | undefined
  readonly internalPosition: number | undefined
  readonly internalQuery: string | undefined
  readonly where: string | undefined
  readonly schema: string | undefined
  readonly table: string | undefined
  readonly column: string | undefined
  readonly dataType: string | undefined
  readonly constraint: string | undefined
  readonly file: string | undefined
  readonly line: string | undefined
  readonly routine: string | undefined

  constructor(code: number, diag: PgDiagnosticFields, options?: ErrorOptions) {
    super(code, diag.message, options)
    this.name = 'PgDatabaseError'
    this.sqlState = diag.sqlState
    this.severity = diag.severity
    this.severityLocalized = diag.severityLocalized
    this.detail = diag.detail
    this.hint = diag.hint
    this.position = diag.position
    this.internalPosition = diag.internalPosition
    this.internalQuery = diag.internalQuery
    this.where = diag.where
    this.schema = diag.schema
    this.table = diag.table
    this.column = diag.column
    this.dataType = diag.dataType
    this.constraint = diag.constraint
    this.file = diag.file
    this.line = diag.line
    this.routine = diag.routine
  }
}

export class PgSchemaError extends PgError {
  readonly issues: readonly unknown[]

  constructor(code: number, message: string, issues: readonly unknown[], options?: ErrorOptions) {
    super(code, message, options)
    this.name = 'PgSchemaError'
    this.issues = issues
  }
}

export function unknownToError(err: unknown): Error {
  if (err instanceof Error) return err
  if (typeof err === 'string') return new Error(err)
  if (typeof err === 'number' || typeof err === 'boolean' || typeof err === 'bigint') {
    return new Error(`${err}`)
  }
  return new Error('Unknown error')
}

export function pgConnectionError(
  code: number,
  message: string,
  endpoint?: string,
  options?: ErrorOptions,
): PgConnectionError {
  return new PgConnectionError(code, message, endpoint, options)
}

export function pgProtocolError(
  code: number,
  message: string,
  options?: ErrorOptions,
): PgProtocolError {
  return new PgProtocolError(code, message, options)
}

export function pgTimeoutError(
  code: number,
  message: string,
  timeoutMs: number,
  options?: ErrorOptions,
): PgTimeoutError {
  return new PgTimeoutError(code, message, timeoutMs, options)
}

export function pgDatabaseError(
  diag: PgDiagnosticFields,
  code?: number,
  options?: ErrorOptions,
): PgDatabaseError {
  return new PgDatabaseError(code === undefined ? classifyDatabaseErrorCode(diag) : code, diag, options)
}

export function pgSchemaError(
  code: number,
  message: string,
  issues: readonly unknown[],
  options?: ErrorOptions,
): PgSchemaError {
  return new PgSchemaError(code, message, issues, options)
}

export function assertNever(_value: never): never {
  throw pgProtocolError(PG_ERR_UNEXPECTED_STATE, 'Unexpected exhaustive branch value')
}

function parsePositiveDecimalInt(raw: string): number | undefined {
  if (raw.length === 0) return undefined
  let value = 0
  for (let i = 0; i < raw.length; i++) {
    const ch = raw.charCodeAt(i)
    if (ch < 48 || ch > 57) return undefined
    value = value * 10 + (ch - 48)
    if (!Number.isSafeInteger(value)) return undefined
  }
  return value > 0 ? value : undefined
}

export type { Utf8Decoder } from './types/utf8.ts'

export function parseDiagnosticFields(
  bytes: Uint8Array,
  start: number,
  end: number,
  decoder: Utf8Decoder,
): PgDiagnosticFields {
  let severityNonLocalized: string | undefined = undefined
  let severityLocalized: string | undefined = undefined
  let sqlState = ''
  let message = ''
  let detail: string | undefined = undefined
  let hint: string | undefined = undefined
  let position: number | undefined = undefined
  let internalPosition: number | undefined = undefined
  let internalQuery: string | undefined = undefined
  let where: string | undefined = undefined
  let schema: string | undefined = undefined
  let table: string | undefined = undefined
  let column: string | undefined = undefined
  let dataType: string | undefined = undefined
  let constraint: string | undefined = undefined
  let file: string | undefined = undefined
  let line: string | undefined = undefined
  let routine: string | undefined = undefined

  let pos = start
  while (pos < end) {
    const fieldType = bytes[pos]
    if (fieldType === undefined || fieldType === 0) {
      break
    }
    pos += 1
    const nulPos = pos >= bytes.length ? -1 : U8x16.findByte(bytes, pos, 0)
    if (nulPos === -1 || nulPos >= end) {
      throw pgProtocolError(PG_ERR_INVALID_MESSAGE, 'Unterminated diagnostic field string')
    }
    const value = utf8Text(bytes, pos, nulPos - pos, decoder)
    pos = nulPos + 1

    switch (fieldType) {
      case 86: // 'V'
        severityNonLocalized = value
        break
      case 83: // 'S'
        severityLocalized = value
        break
      case 67: // 'C'
        sqlState = value
        break
      case 77: // 'M'
        message = value
        break
      case 68: // 'D'
        detail = value
        break
      case 72: // 'H'
        hint = value
        break
      case 80: // 'P'
        position = parsePositiveDecimalInt(value)
        break
      case 112: // 'p'
        internalPosition = parsePositiveDecimalInt(value)
        break
      case 113: // 'q'
        internalQuery = value
        break
      case 87: // 'W'
        where = value
        break
      case 115: // 's'
        schema = value
        break
      case 116: // 't'
        table = value
        break
      case 99: // 'c'
        column = value
        break
      case 100: // 'd'
        dataType = value
        break
      case 110: // 'n'
        constraint = value
        break
      case 70: // 'F'
        file = value
        break
      case 76: // 'L'
        line = value
        break
      case 82: // 'R'
        routine = value
        break
      default:
        break
    }
  }

  const severity =
    severityNonLocalized !== undefined
      ? severityNonLocalized
      : severityLocalized !== undefined
        ? severityLocalized
        : ''

  return {
    severity,
    severityLocalized,
    sqlState,
    message,
    detail,
    hint,
    position,
    internalPosition,
    internalQuery,
    where,
    schema,
    table,
    column,
    dataType,
    constraint,
    file,
    line,
    routine,
  }
}

export function classifyDatabaseErrorCode(diag: PgDiagnosticFields): number {
  if (diag.severity === 'FATAL' || diag.severity === 'PANIC') {
    return PG_ERR_FATAL
  }
  if (diag.sqlState === '40001' || diag.sqlState === '40P01') {
    return PG_ERR_SERIALIZATION_OR_DEADLOCK
  }
  if (diag.sqlState === '57014') {
    return PG_ERR_DB_CANCELED
  }
  if (
    diag.sqlState === '0A000' &&
    (diag.routine === 'RevalidateCachedQuery' ||
      diag.message === 'cached plan must not change result type')
  ) {
    return PG_ERR_CACHED_PLAN_INVALIDATED
  }
  if (diag.sqlState.startsWith('23')) {
    return PG_ERR_INTEGRITY_CONSTRAINT
  }
  if (diag.sqlState.startsWith('42')) {
    return PG_ERR_SYNTAX_OR_ACCESS
  }
  return PG_ERR_DATABASE
}
