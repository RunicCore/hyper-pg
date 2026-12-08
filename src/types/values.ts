// Strict PostgreSQL value types, parameter union, type guards, and typed parameter builders.

import {
  OID_BOOL,
  OID_BYTEA,
  OID_DATE,
  OID_FLOAT4,
  OID_FLOAT8,
  OID_INT2,
  OID_INT4,
  OID_INT8,
  OID_INTERVAL,
  OID_JSON,
  OID_JSONB,
  OID_NUMERIC,
  OID_TEXT,
  OID_TIMESTAMP,
  OID_TIMESTAMPTZ,
  OID_UUID,
} from './oids.ts'

export interface PgInterval {
  readonly months: number
  readonly days: number
  readonly microseconds: bigint
}

export type PgTimestampValue = Date | 'infinity' | '-infinity' | bigint | string

export type PgScalarValue =
  | null
  | boolean
  | number
  | bigint
  | string
  | Uint8Array
  | Date
  | PgInterval

export type PgValue = PgScalarValue | readonly PgValue[]

export interface PgTypedParam {
  readonly kind: 'typed'
  readonly oid: number
  readonly value: PgParam | null
}

export type PgParam =
  | null
  | boolean
  | number
  | bigint
  | string
  | Uint8Array
  | Date
  | PgInterval
  | PgTypedParam
  | readonly PgParam[]

export function isPgParamArray(value: PgParam): value is readonly PgParam[] {
  return Array.isArray(value)
}

export function isPgValueArray(value: PgValue): value is readonly PgValue[] {
  return Array.isArray(value)
}

export function isPgTypedParam(value: PgParam): value is PgTypedParam {
  return (
    typeof value === 'object' &&
    value !== null &&
    !(value instanceof Uint8Array) &&
    !(value instanceof Date) &&
    !Array.isArray(value) &&
    'kind' in value &&
    value.kind === 'typed'
  )
}

export function isPgInterval(value: PgParam): value is PgInterval {
  return (
    typeof value === 'object' &&
    value !== null &&
    !(value instanceof Uint8Array) &&
    !(value instanceof Date) &&
    !Array.isArray(value) &&
    'months' in value &&
    'days' in value &&
    'microseconds' in value
  )
}

export function pgInt2(value: number | null): PgTypedParam {
  return { kind: 'typed', oid: OID_INT2, value }
}

export function pgInt4(value: number | null): PgTypedParam {
  return { kind: 'typed', oid: OID_INT4, value }
}

export function pgInt8(value: bigint | number | null): PgTypedParam {
  return { kind: 'typed', oid: OID_INT8, value }
}

export function pgFloat4(value: number | null): PgTypedParam {
  return { kind: 'typed', oid: OID_FLOAT4, value }
}

export function pgFloat8(value: number | null): PgTypedParam {
  return { kind: 'typed', oid: OID_FLOAT8, value }
}

export function pgBool(value: boolean | null): PgTypedParam {
  return { kind: 'typed', oid: OID_BOOL, value }
}

export function pgText(value: string | null): PgTypedParam {
  return { kind: 'typed', oid: OID_TEXT, value }
}

export function pgNumeric(value: string | number | bigint | null): PgTypedParam {
  return { kind: 'typed', oid: OID_NUMERIC, value }
}

export function pgJson(value: string | null): PgTypedParam {
  return { kind: 'typed', oid: OID_JSON, value }
}

export function pgJsonb(value: string | null): PgTypedParam {
  return { kind: 'typed', oid: OID_JSONB, value }
}

export function pgUuid(value: string | null): PgTypedParam {
  return { kind: 'typed', oid: OID_UUID, value }
}

export function pgBytea(value: Uint8Array | null): PgTypedParam {
  return { kind: 'typed', oid: OID_BYTEA, value }
}

export function pgDate(value: string | Date | null): PgTypedParam {
  return { kind: 'typed', oid: OID_DATE, value }
}

export function pgTimestamp(value: string | Date | null): PgTypedParam {
  return { kind: 'typed', oid: OID_TIMESTAMP, value }
}

export function pgTimestamptz(value: string | Date | bigint | null): PgTypedParam {
  return { kind: 'typed', oid: OID_TIMESTAMPTZ, value }
}

export function pgInterval(value: PgInterval | string | null): PgTypedParam {
  return { kind: 'typed', oid: OID_INTERVAL, value }
}

export function pgArray(arrayOid: number, items: readonly PgParam[] | null): PgTypedParam {
  return { kind: 'typed', oid: arrayOid, value: items }
}

export function pgCustom(oid: number, value: PgParam | null): PgTypedParam {
  return { kind: 'typed', oid, value }
}

export interface PgHelpers {
  readonly int2: (value: number | null) => PgTypedParam
  readonly int4: (value: number | null) => PgTypedParam
  readonly int8: (value: bigint | number | null) => PgTypedParam
  readonly float4: (value: number | null) => PgTypedParam
  readonly float8: (value: number | null) => PgTypedParam
  readonly bool: (value: boolean | null) => PgTypedParam
  readonly text: (value: string | null) => PgTypedParam
  readonly numeric: (value: string | number | bigint | null) => PgTypedParam
  readonly json: (value: string | null) => PgTypedParam
  readonly jsonb: (value: string | null) => PgTypedParam
  readonly uuid: (value: string | null) => PgTypedParam
  readonly bytea: (value: Uint8Array | null) => PgTypedParam
  readonly date: (value: string | Date | null) => PgTypedParam
  readonly timestamp: (value: string | Date | null) => PgTypedParam
  readonly timestamptz: (value: string | Date | bigint | null) => PgTypedParam
  readonly interval: (value: PgInterval | string | null) => PgTypedParam
  readonly array: (arrayOid: number, items: readonly PgParam[] | null) => PgTypedParam
  readonly custom: (oid: number, value: PgParam | null) => PgTypedParam
}

export function createPgHelpers(): PgHelpers {
  return {
    int2: pgInt2,
    int4: pgInt4,
    int8: pgInt8,
    float4: pgFloat4,
    float8: pgFloat8,
    bool: pgBool,
    text: pgText,
    numeric: pgNumeric,
    json: pgJson,
    jsonb: pgJsonb,
    uuid: pgUuid,
    bytea: pgBytea,
    date: pgDate,
    timestamp: pgTimestamp,
    timestamptz: pgTimestamptz,
    interval: pgInterval,
    array: pgArray,
    custom: pgCustom,
  }
}
