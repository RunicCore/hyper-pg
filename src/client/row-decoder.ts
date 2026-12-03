// Shared zero-copy DataRow decoding helpers used by PgClient and PgCursor.
// Zero module-level heap state; strict HyperTS & Node 24+ compatible.

import { assertNever } from '../errors.ts'
import type { TypeCodec, TypeRegistry } from '../types/registry.ts'
import type { PgValue } from '../types/values.ts'
import { scanDataRowInPlace } from '../wire/decoder.ts'
import type { PgFieldDescription, PgFormatCode } from '../wire/messages.ts'
import type { PgRow, PgRowMode } from './types.ts'

export interface DecodeErrorBox {
  error: unknown
}

export type DecodeRowSink =
  | {
      readonly kind: 'collect'
      readonly rowMode: PgRowMode
      readonly rows: PgRow[]
      readonly rawRows: (readonly PgValue[])[]
    }
  | {
      readonly kind: 'each'
      readonly onRow: (row: readonly PgValue[]) => void
      readonly scratch: PgValue[]
    }

function scanRowIntoTargets(
  buf: Uint8Array,
  start: number,
  end: number,
  registry: TypeRegistry,
  fields: readonly PgFieldDescription[],
  formats: readonly PgFormatCode[],
  columnCodecs: readonly (TypeCodec | undefined)[],
  targetArr: PgValue[] | undefined,
  rowMap: Map<string, PgValue> | undefined,
  errorBox: DecodeErrorBox,
): boolean {
  const colCount = fields.length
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
    if (targetArr !== undefined) {
      targetArr[colIndex] = val
    }
    if (rowMap !== undefined) {
      rowMap.set(field.name, val)
    }
  })

  if (errorBox.error !== undefined) {
    return false
  }

  for (let i = scannedCount; i < colCount; i++) {
    const field = fields[i]
    if (field === undefined) continue
    if (targetArr !== undefined) {
      targetArr[i] = null
    }
    if (rowMap !== undefined) {
      rowMap.set(field.name, null)
    }
  }
  return true
}

function decodeColumnsIntoTargets(
  columns: readonly (Uint8Array | null)[],
  registry: TypeRegistry,
  fields: readonly PgFieldDescription[],
  formats: readonly PgFormatCode[],
  columnCodecs: readonly (TypeCodec | undefined)[],
  targetArr: PgValue[] | undefined,
  rowMap: Map<string, PgValue> | undefined,
  errorBox: DecodeErrorBox,
): boolean {
  const colCount = fields.length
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
      try {
        val = registry.decodeCellInPlace(field.typeOid, fmt, codec, colBytes, 0, colBytes.length)
      } catch (err) {
        errorBox.error = err
        return false
      }
    }
    if (targetArr !== undefined) {
      targetArr[i] = val
    }
    if (rowMap !== undefined) {
      rowMap.set(field.name, val)
    }
  }
  return true
}

function ignoreDataRowCell(
  _colIndex: number,
  _buf: Uint8Array,
  _offset: number,
  _length: number,
): void {}

export function decodeDataRowBufferInPlace(
  buf: Uint8Array,
  start: number,
  end: number,
  registry: TypeRegistry,
  fields: readonly PgFieldDescription[],
  formats: readonly PgFormatCode[],
  columnCodecs: readonly (TypeCodec | undefined)[],
  sink: DecodeRowSink,
  errorBox: DecodeErrorBox,
): void {
  if (errorBox.error !== undefined) {
    scanDataRowInPlace(buf, start, end, ignoreDataRowCell)
    return
  }
  switch (sink.kind) {
    case 'collect': {
      const wantArray = sink.rowMode === 'array' || sink.rowMode === 'both'
      const wantMap = sink.rowMode === 'map' || sink.rowMode === 'both'
      const decoded: PgValue[] | undefined = wantArray ? [] : undefined
      const rowMap: Map<string, PgValue> | undefined = wantMap
        ? new Map<string, PgValue>()
        : undefined
      if (
        !scanRowIntoTargets(
          buf,
          start,
          end,
          registry,
          fields,
          formats,
          columnCodecs,
          decoded,
          rowMap,
          errorBox,
        )
      ) {
        return
      }
      if (decoded !== undefined) {
        sink.rawRows.push(decoded)
      }
      if (rowMap !== undefined) {
        sink.rows.push(rowMap)
      }
      return
    }
    case 'each': {
      sink.scratch.length = fields.length
      if (
        !scanRowIntoTargets(
          buf,
          start,
          end,
          registry,
          fields,
          formats,
          columnCodecs,
          sink.scratch,
          undefined,
          errorBox,
        )
      ) {
        return
      }
      try {
        sink.onRow(sink.scratch)
      } catch (err) {
        errorBox.error = err
      }
      return
    }
    default:
      assertNever(sink)
  }
}

export function decodeDataRowColumns(
  columns: readonly (Uint8Array | null)[],
  registry: TypeRegistry,
  fields: readonly PgFieldDescription[],
  formats: readonly PgFormatCode[],
  columnCodecs: readonly (TypeCodec | undefined)[],
  sink: DecodeRowSink,
  errorBox: DecodeErrorBox,
): void {
  if (errorBox.error !== undefined) {
    return
  }
  switch (sink.kind) {
    case 'collect': {
      const wantArray = sink.rowMode === 'array' || sink.rowMode === 'both'
      const wantMap = sink.rowMode === 'map' || sink.rowMode === 'both'
      const decoded: PgValue[] | undefined = wantArray ? [] : undefined
      const rowMap: Map<string, PgValue> | undefined = wantMap
        ? new Map<string, PgValue>()
        : undefined
      if (
        !decodeColumnsIntoTargets(
          columns,
          registry,
          fields,
          formats,
          columnCodecs,
          decoded,
          rowMap,
          errorBox,
        )
      ) {
        return
      }
      if (decoded !== undefined) {
        sink.rawRows.push(decoded)
      }
      if (rowMap !== undefined) {
        sink.rows.push(rowMap)
      }
      return
    }
    case 'each': {
      sink.scratch.length = fields.length
      if (
        !decodeColumnsIntoTargets(
          columns,
          registry,
          fields,
          formats,
          columnCodecs,
          sink.scratch,
          undefined,
          errorBox,
        )
      ) {
        return
      }
      try {
        sink.onRow(sink.scratch)
      } catch (err) {
        errorBox.error = err
      }
      return
    }
    default:
      assertNever(sink)
  }
}
