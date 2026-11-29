// Optional HyperTS schema integration (subpath: hyper-pg/schema).
// Imports @hyperts/schema only; converts decoded PgValue rows into plain wire objects.

import { Buffer } from '#buffer'
import {
  PLAN_VERSION,
  defineSerde,
  fail,
  prepare,
  runDecode,
  type Codec,
  type Fail,
  type PlanOf,
  type Program,
  type TSerde,
} from '@hyperts/schema'
import type { QueryOptions, QueryResult } from './client/types.ts'
import {
  PG_ERR_SCHEMA_DECODE,
  PG_ERR_SCHEMA_ROW_COUNT,
  pgSchemaError,
} from './errors.ts'
import type { PgParam, PgValue } from './types/values.ts'
import type { PgFieldDescription } from './wire/messages.ts'

function isBase64DataChar(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 43 ||
    code === 47
  )
}

function isValidBase64(wire: string): boolean {
  if (wire.length === 0) {
    return true
  }
  if (wire.length % 4 !== 0) {
    return false
  }
  let padCount = 0
  for (let i = 0; i < wire.length; i++) {
    const ch = wire.charCodeAt(i)
    if (ch === 61) {
      if (i < wire.length - 2) {
        return false
      }
      padCount += 1
    } else {
      if (padCount > 0) {
        return false
      }
      if (!isBase64DataChar(ch)) {
        return false
      }
    }
  }
  return padCount <= 2
}

function encodePgBytes(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64')
}

function decodePgBytes(wire: string): Uint8Array | Fail<{ readonly reason: string }> {
  if (!isValidBase64(wire)) {
    return fail({ reason: 'invalid base64' })
  }
  if (wire.length === 0) {
    return new Uint8Array(0)
  }
  const buf = Buffer.from(wire, 'base64')
  const out = new Uint8Array(buf.length)
  out.set(buf)
  return out
}

export const PgBytesSerde: Codec<
  'pg-bytes',
  Uint8Array,
  string,
  { readonly reason: string }
> = defineSerde<'pg-bytes', Uint8Array, string, { readonly reason: string }>(
  'pg-bytes',
  (bytes) => encodePgBytes(bytes),
  (wire) => decodePgBytes(wire),
  { v: PLAN_VERSION, root: { k: 'string' }, defs: {} },
)

export type PgBytes = Uint8Array & TSerde<typeof PgBytesSerde>

export function pgValueToWire(value: PgValue): unknown {
  if (
    value === null ||
    typeof value === 'boolean' ||
    typeof value === 'number' ||
    typeof value === 'string'
  ) {
    return value
  }
  if (typeof value === 'bigint') {
    return value.toString()
  }
  if (value instanceof Date) {
    return value.toISOString()
  }
  if (value instanceof Uint8Array) {
    return Buffer.from(value).toString('base64')
  }
  if ('months' in value) {
    return {
      months: value.months,
      days: value.days,
      microseconds: value.microseconds.toString(),
    }
  }
  const out: unknown[] = []
  for (let i = 0; i < value.length; i++) {
    const elem = value[i]
    out.push(elem === undefined ? null : pgValueToWire(elem))
  }
  return out
}

export function pgRowToWireObject(
  fields: readonly PgFieldDescription[],
  rawRow: readonly PgValue[],
): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (let i = 0; i < fields.length; i++) {
    const field = fields[i]
    if (field === undefined) continue
    const name = field.name
    if (name === '__proto__' || name === 'constructor' || name === 'prototype') {
      continue
    }
    const val = i < rawRow.length ? rawRow[i] : null
    out[name] = pgValueToWire(val === undefined ? null : val)
  }
  return out
}

export interface PgQueryable {
  query(sql: string, params?: readonly PgParam[], opts?: QueryOptions): Promise<QueryResult>
}

export function decodeResultRows<TRow>(result: QueryResult, program: Program): TRow[] {
  const rows: TRow[] = []
  for (let i = 0; i < result.rawRows.length; i++) {
    const rawRow = result.rawRows[i]
    if (rawRow === undefined) continue
    const wire = pgRowToWireObject(result.fields, rawRow)
    const outcome = runDecode<TRow>(program, wire)
    if ('issues' in outcome) {
      throw pgSchemaError(
        PG_ERR_SCHEMA_DECODE,
        `Row ${i} failed schema decoding with ${outcome.issues.length} issue(s)`,
        outcome.issues,
      )
    }
    rows.push(outcome.value)
  }
  return rows
}

export async function typedQuery<TRow>(
  target: PgQueryable,
  sql: string,
  params?: readonly PgParam[],
  opts?: QueryOptions,
  plan?: PlanOf<TRow>,
): Promise<TRow[]> {
  if (plan === undefined) {
    throw pgSchemaError(
      PG_ERR_SCHEMA_DECODE,
      'typedQuery requires a schema plan (filled by HyperTS compiler or passed explicitly)',
      [],
    )
  }
  const program = prepare<TRow>(plan)
  const queryOpts: QueryOptions =
    opts === undefined ? { rowMode: 'array' } : { ...opts, rowMode: 'array' }
  const res = await target.query(sql, params, queryOpts)
  return decodeResultRows<TRow>(res, program)
}

export async function typedOne<TRow>(
  target: PgQueryable,
  sql: string,
  params?: readonly PgParam[],
  opts?: QueryOptions,
  plan?: PlanOf<TRow>,
): Promise<TRow> {
  const rows = await typedQuery<TRow>(target, sql, params, opts, plan)
  if (rows.length !== 1) {
    throw pgSchemaError(
      PG_ERR_SCHEMA_ROW_COUNT,
      `typedOne expected exactly 1 row, got ${rows.length}`,
      [],
    )
  }
  const first = rows[0]
  if (first === undefined) {
    throw pgSchemaError(PG_ERR_SCHEMA_ROW_COUNT, 'typedOne expected exactly 1 row, got 0', [])
  }
  return first
}

export async function typedMaybeOne<TRow>(
  target: PgQueryable,
  sql: string,
  params?: readonly PgParam[],
  opts?: QueryOptions,
  plan?: PlanOf<TRow>,
): Promise<TRow | undefined> {
  const rows = await typedQuery<TRow>(target, sql, params, opts, plan)
  if (rows.length > 1) {
    throw pgSchemaError(
      PG_ERR_SCHEMA_ROW_COUNT,
      `typedMaybeOne expected at most 1 row, got ${rows.length}`,
      [],
    )
  }
  return rows[0]
}
