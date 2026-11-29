// Shared zero-copy DataRow decoding helpers used by PgClient and PgCursor.
// Zero module-level heap state; strict HyperTS & Node 24+ compatible.

import type { TypeCodec, TypeRegistry } from '../types/registry.ts'
import type { PgValue } from '../types/values.ts'
import { scanDataRowInPlace } from '../wire/decoder.ts'
import type { PgFieldDescription, PgFormatCode } from '../wire/messages.ts'
import type { PgRow, PgRowMode } from './types.ts'

export interface DecodeErrorBox {
  error: unknown
}

export function decodeDataRowBufferInPlace(
  buf: Uint8Array,
  start: number,
  end: number,
  registry: TypeRegistry,
  fields: readonly PgFieldDescription[],
  formats: readonly PgFormatCode[],
  columnCodecs: readonly (TypeCodec | undefined)[],
  rowMode: PgRowMode,
  rows: PgRow[],
  rawRows: (readonly PgValue[])[],
  errorBox: DecodeErrorBox,
): void {
  const colCount = fields.length
  const wantArray = rowMode === 'array' || rowMode === 'both'
  const wantMap = rowMode === 'map' || rowMode === 'both'
  const decoded: PgValue[] | undefined =
    wantArray && errorBox.error === undefined ? [] : undefined
  const rowMap: Map<string, PgValue> | undefined =
    wantMap && errorBox.error === undefined ? new Map<string, PgValue>() : undefined

  const scannedCount = scanDataRowInPlace(buf, start, end, (colIndex, cellBuf, offset, length) => {
    if (errorBox.error !== undefined || colIndex >= colCount) {
      return
    }
    const field = fields[colIndex]
    if (field === undefined) {
      return
    }
    let val: PgValue
    if (length === -1) {
      val = null
    } else {
      const fmt: PgFormatCode =
        colIndex < formats.length ? (formats[colIndex] ?? 0) : field.format
      const codec = colIndex < columnCodecs.length ? columnCodecs[colIndex] : undefined
      try {
        val = registry.decodeCellInPlace(field.typeOid, fmt, codec, cellBuf, offset, length)
      } catch (err) {
        errorBox.error = err
        return
      }
    }
    if (decoded !== undefined) {
      decoded.push(val)
    }
    if (rowMap !== undefined) {
      rowMap.set(field.name, val)
    }
  })

  if (errorBox.error !== undefined) {
    return
  }

  for (let i = scannedCount; i < colCount; i++) {
    const field = fields[i]
    if (field === undefined) continue
    if (decoded !== undefined) {
      decoded.push(null)
    }
    if (rowMap !== undefined) {
      rowMap.set(field.name, null)
    }
  }

  if (decoded !== undefined) {
    rawRows.push(decoded)
  }
  if (rowMap !== undefined) {
    rows.push(rowMap)
  }
}

export function decodeDataRowColumns(
  columns: readonly (Uint8Array | null)[],
  registry: TypeRegistry,
  fields: readonly PgFieldDescription[],
  formats: readonly PgFormatCode[],
  columnCodecs: readonly (TypeCodec | undefined)[],
  rowMode: PgRowMode,
  rows: PgRow[],
  rawRows: (readonly PgValue[])[],
): void {
  const colCount = fields.length
  const wantArray = rowMode === 'array' || rowMode === 'both'
  const decoded: PgValue[] | undefined = wantArray ? [] : undefined
  const rowMap: Map<string, PgValue> | undefined =
    rowMode === 'map' || rowMode === 'both' ? new Map<string, PgValue>() : undefined

  for (let i = 0; i < colCount; i++) {
    const field = fields[i]
    if (field === undefined) continue
    const colBytes = i < columns.length ? (columns[i] ?? null) : null
    let val: PgValue
    if (colBytes === null) {
      val = null
    } else {
      const fmt: PgFormatCode = i < formats.length ? (formats[i] ?? 0) : field.format
      const codec = i < columnCodecs.length ? columnCodecs[i] : undefined
      val = registry.decodeCellInPlace(field.typeOid, fmt, codec, colBytes, 0, colBytes.length)
    }
    if (decoded !== undefined) {
      decoded.push(val)
    }
    if (rowMap !== undefined) {
      rowMap.set(field.name, val)
    }
  }

  if (decoded !== undefined) {
    rawRows.push(decoded)
  }
  if (rowMap !== undefined) {
    rows.push(rowMap)
  }
}
