// Instance-owned PostgreSQL TypeRegistry mapping OIDs to binary and text codecs.
// Zero module-level heap state: all Maps and TextDecoder instances live on each TypeRegistry.

import { Buffer } from '#buffer'
import type { TimestamptzMode } from '../config.ts'
import { PG_ERR_MALFORMED_VALUE, assertNever, pgProtocolError } from '../errors.ts'
import { validateNoNul } from '../ident.ts'
import { copyBytes, createUtf8Decoder, utf8Text, type Utf8Decoder } from './utf8.ts'
import { formatTextArray, parseTextArray } from './array-lexer.ts'
import type { WireWriteCursor } from '../wire/encoder.ts'
import type { PgFieldDescription } from '../wire/messages.ts'
import {
  createUuidScratch,
  decodeArrayBinary,
  decodeBoolBinary,
  decodeBoolBinaryAt,
  decodeByteaBinary,
  decodeByteaBinaryAt,
  decodeDateBinary,
  decodeDateBinaryAt,
  decodeFloat4Binary,
  decodeFloat4BinaryAt,
  decodeFloat8Binary,
  decodeFloat8BinaryAt,
  decodeInetBinary,
  decodeInetBinaryAt,
  decodeInt2Binary,
  decodeInt2BinaryAt,
  decodeInt4Binary,
  decodeInt4BinaryAt,
  decodeInt8AsNumberBinary,
  decodeInt8Binary,
  decodeInt8BinaryAt,
  decodeIntervalBinary,
  decodeIntervalBinaryAt,
  decodeJsonbBinary,
  decodeJsonbBinaryAt,
  decodeNumericBinary,
  decodeNumericBinaryAt,
  decodeOidBinary,
  decodeOidBinaryAt,
  decodeTextBinary,
  decodeTextBinaryAt,
  decodeTimeBinary,
  decodeTimeBinaryAt,
  decodeTimestampBinary,
  decodeTimestampBinaryAt,
  decodeTimestamptzBinary,
  decodeTimestamptzBinaryAt,
  decodeTimetzBinary,
  decodeTimetzBinaryAt,
  decodeUuidBinaryAt,
  encodeArrayBinary,
  encodeBoolBinary,
  encodeByteaBinary,
  encodeDateBinary,
  encodeFloat4Binary,
  encodeFloat8Binary,
  encodeInetBinary,
  encodeInt2Binary,
  encodeInt4Binary,
  encodeInt8Binary,
  encodeIntervalBinary,
  encodeJsonbBinary,
  encodeNumericBinary,
  encodeOidBinary,
  encodeTextBinary,
  encodeTimeBinary,
  encodeTimestampBinary,
  encodeTimestamptzBinary,
  encodeTimetzBinary,
  encodeUuidBinary,
  validateBoolBinaryParam,
  validateFloat4BinaryParam,
  validateFloat8BinaryParam,
  validateInt2BinaryParam,
  validateInt4BinaryParam,
  validateInt8BinaryParam,
  validateTextBinaryParam,
} from './binary.ts'
import {
  OID_BOOL,
  OID_BOOL_ARRAY,
  OID_BPCHAR,
  OID_BPCHAR_ARRAY,
  OID_BYTEA,
  OID_BYTEA_ARRAY,
  OID_CHAR,
  OID_CIDR,
  OID_CIDR_ARRAY,
  OID_DATE,
  OID_DATE_ARRAY,
  OID_FLOAT4,
  OID_FLOAT4_ARRAY,
  OID_FLOAT8,
  OID_FLOAT8_ARRAY,
  OID_INET,
  OID_INET_ARRAY,
  OID_INT2,
  OID_INT2_ARRAY,
  OID_INT4,
  OID_INT4_ARRAY,
  OID_INT8,
  OID_INT8_ARRAY,
  OID_INTERVAL,
  OID_INTERVAL_ARRAY,
  OID_JSON,
  OID_JSONB,
  OID_JSONB_ARRAY,
  OID_JSON_ARRAY,
  OID_NAME,
  OID_NUMERIC,
  OID_NUMERIC_ARRAY,
  OID_OID,
  OID_OID_ARRAY,
  OID_TEXT,
  OID_TEXT_ARRAY,
  OID_TIME,
  OID_TIMESTAMP,
  OID_TIMESTAMPTZ,
  OID_TIMESTAMPTZ_ARRAY,
  OID_TIMESTAMP_ARRAY,
  OID_TIMETZ,
  OID_TIMETZ_ARRAY,
  OID_TIME_ARRAY,
  OID_UUID,
  OID_UUID_ARRAY,
  OID_VARCHAR,
  OID_VARCHAR_ARRAY,
  elementOidOfArray,
} from './oids.ts'
import {
  decodeBoolText,
  decodeByteaText,
  decodeFloatText,
  decodeInt2Text,
  decodeInt4Text,
  decodeInt8AsNumberText,
  decodeInt8Text,
  decodeIntervalText,
  decodeNumericText,
  decodeOidText,
  decodeTextPass,
  decodeTimestamptzText,
  encodeBoolText,
  encodeByteaText,
  encodeFloatText,
  encodeIntText,
  encodeIntervalText,
  encodeNumericText,
  encodeStringText,
  formatParamText,
} from './text.ts'
import { isPgInterval, isPgParamArray, isPgTypedParam } from './values.ts'
import type { PgParam, PgTypedParam, PgValue } from './values.ts'

export interface TypeCodec {
  readonly oid: number
  readonly decodeText: (text: string) => PgValue
  readonly decodeBinary?: ((bytes: Uint8Array, decoder: Utf8Decoder) => PgValue) | undefined
  readonly encodeText?: ((value: PgParam) => string) | undefined
  readonly encodeBinary?: ((value: PgParam) => Uint8Array) | undefined
}

export interface TypeRegistryOptions {
  readonly int8AsNumber?: boolean | undefined
  readonly timestamptzMode?: TimestamptzMode | undefined
}

export interface EncodedParam {
  readonly format: 0 | 1
  readonly bytes: Uint8Array | null
}

/** Top-level unwrapped non-null parameter value (array elements may still contain nested `PgTypedParam`). */
export type PgScalar = Exclude<PgParam, null | PgTypedParam>

export type ResolvedParam =
  | { readonly kind: 'null' }
  | { readonly kind: 'codec-binary'; readonly oid: number; readonly codec: TypeCodec; readonly value: PgScalar }
  | { readonly kind: 'bytes-binary'; readonly value: Uint8Array }
  | { readonly kind: 'codec-text'; readonly oid: number; readonly codec: TypeCodec; readonly value: PgScalar }
  | { readonly kind: 'plain-text'; readonly value: PgScalar }

function isBinaryCompatibleArrayElements(elemOid: number, arr: readonly PgParam[]): boolean {
  for (let i = 0; i < arr.length; i++) {
    const raw = arr[i]
    if (raw === undefined || raw === null) continue
    let cur: PgParam = raw
    while (isPgTypedParam(cur)) {
      cur = cur.value
    }
    if (cur === null) continue
    if (isPgParamArray(cur)) {
      if (!isBinaryCompatibleArrayElements(elemOid, cur)) {
        return false
      }
    } else if (elemOid === OID_INTERVAL) {
      if (!isPgInterval(cur) && typeof cur !== 'string') {
        return false
      }
    } else if (!isBinaryCompatibleBuiltinValue(elemOid, cur)) {
      return false
    }
  }
  return true
}

function isBinaryCompatibleBuiltinValue(oid: number, value: PgScalar): boolean {
  switch (oid) {
    case OID_BOOL:
      return typeof value === 'boolean'
    case OID_INT2:
    case OID_INT4:
    case OID_OID:
    case OID_INT8:
      return typeof value === 'number' || typeof value === 'bigint'
    case OID_FLOAT4:
    case OID_FLOAT8:
      return typeof value === 'number'
    case OID_NUMERIC:
      return typeof value === 'string' || typeof value === 'number' || typeof value === 'bigint'
    case OID_CHAR:
    case OID_NAME:
    case OID_TEXT:
    case OID_BPCHAR:
    case OID_VARCHAR:
    case OID_JSON:
    case OID_JSONB:
    case OID_UUID:
    case OID_INET:
    case OID_CIDR:
    case OID_TIME:
    case OID_TIMETZ:
      return typeof value === 'string'
    case OID_BYTEA:
      return value instanceof Uint8Array
    case OID_DATE:
    case OID_TIMESTAMP:
      return typeof value === 'string' || value instanceof Date
    case OID_TIMESTAMPTZ:
      return typeof value === 'string' || value instanceof Date || typeof value === 'bigint'
    case OID_INTERVAL:
      return isPgInterval(value)
    default: {
      const elemOid = elementOidOfArray(oid)
      if (elemOid === undefined) {
        return true
      }
      if (!isPgParamArray(value)) {
        return false
      }
      return isBinaryCompatibleArrayElements(elemOid, value)
    }
  }
}

function encodeDateText(value: PgParam): string {
  if (value instanceof Date) {
    if (!Number.isFinite(value.getTime())) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Invalid Date for date text parameter')
    }
    return value.toISOString().slice(0, 10)
  }
  if (typeof value === 'string') {
    validateNoNul(value, 'date parameter')
    return value
  }
  throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Expected string or Date for date text parameter')
}

function encodeTimestampText(value: PgParam): string {
  if (value instanceof Date) {
    if (!Number.isFinite(value.getTime())) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Invalid Date for timestamp text parameter')
    }
    return value.toISOString()
  }
  if (typeof value === 'string') {
    validateNoNul(value, 'timestamp parameter')
    return value
  }
  throw pgProtocolError(
    PG_ERR_MALFORMED_VALUE,
    'Expected string or Date for timestamp text parameter',
  )
}

function encodeTimestamptzText(value: PgParam): string {
  if (value instanceof Date) {
    if (!Number.isFinite(value.getTime())) {
      throw pgProtocolError(PG_ERR_MALFORMED_VALUE, 'Invalid Date for timestamptz text parameter')
    }
    return value.toISOString()
  }
  if (typeof value === 'bigint') {
    const buf = encodeTimestamptzBinary(value)
    // Decode as ISO timestamp and append Z
    const isoNoTz = decodeTimestampBinary(buf)
    if (isoNoTz === 'infinity' || isoNoTz === '-infinity') {
      return isoNoTz
    }
    return `${isoNoTz}Z`
  }
  if (typeof value === 'string') {
    validateNoNul(value, 'timestamptz parameter')
    return value
  }
  throw pgProtocolError(
    PG_ERR_MALFORMED_VALUE,
    'Expected Date, bigint, or string for timestamptz text parameter',
  )
}

export class TypeRegistry {
  private readonly codecs = new Map<number, TypeCodec>()
  private readonly customOids = new Set<number>()
  private readonly nameToOid = new Map<string, number>()
  private readonly textDecoder: Utf8Decoder = createUtf8Decoder()
  private readonly uuidScratch: Uint8Array = createUuidScratch()
  private readonly floatScratch: Uint8Array = new Uint8Array(8)
  private readonly floatView: DataView = new DataView(this.floatScratch.buffer)
  private readonly int8AsNumber: boolean
  private readonly timestamptzMode: TimestamptzMode
  private _version = 0

  constructor(options?: TypeRegistryOptions) {
    this.int8AsNumber = options?.int8AsNumber ?? false
    this.timestamptzMode = options?.timestamptzMode ?? 'date'
    this.registerBuiltins()
  }

  get version(): number {
    return this._version
  }

  register(codec: TypeCodec): void {
    this.codecs.set(codec.oid, codec)
    this.customOids.add(codec.oid)
    this._version += 1
  }

  registerNamedOid(name: string, oid: number): void {
    this.nameToOid.set(name, oid)
  }

  resolveOidByName(name: string): number | undefined {
    return this.nameToOid.get(name)
  }

  getCodec(oid: number): TypeCodec | undefined {
    return this.codecs.get(oid)
  }

  hasCustomCodec(oid: number): boolean {
    return this.customOids.has(oid)
  }

  hasBinaryDecoder(oid: number): boolean {
    const codec = this.codecs.get(oid)
    return codec !== undefined && codec.decodeBinary !== undefined
  }

  hasBinaryEncoder(oid: number): boolean {
    const codec = this.codecs.get(oid)
    return codec !== undefined && codec.encodeBinary !== undefined
  }

  resolveColumnCodecs(fields: readonly PgFieldDescription[]): readonly (TypeCodec | undefined)[] {
    const resolved: (TypeCodec | undefined)[] = []
    for (let i = 0; i < fields.length; i++) {
      const field = fields[i]
      resolved.push(field !== undefined ? this.codecs.get(field.typeOid) : undefined)
    }
    return resolved
  }

  decodeCellInPlace(
    oid: number,
    format: 0 | 1,
    fallbackCodec: TypeCodec | undefined,
    buf: Uint8Array,
    off: number,
    len: number,
  ): PgValue {
    if (format === 1) {
      const isCustom = this.customOids.has(oid)
      if (!isCustom) {
        switch (oid) {
          case OID_BOOL:
            return decodeBoolBinaryAt(buf, off, len)
          case OID_INT2:
            return decodeInt2BinaryAt(buf, off, len)
          case OID_INT4:
            return decodeInt4BinaryAt(buf, off, len)
          case OID_OID:
            return decodeOidBinaryAt(buf, off, len)
          case OID_INT8:
            return decodeInt8BinaryAt(buf, off, len, this.int8AsNumber)
          case OID_FLOAT4:
            return decodeFloat4BinaryAt(buf, off, len, this.floatScratch, this.floatView)
          case OID_FLOAT8:
            return decodeFloat8BinaryAt(buf, off, len, this.floatScratch, this.floatView)
          case OID_NUMERIC:
            return decodeNumericBinaryAt(buf, off, len)
          case OID_CHAR:
          case OID_NAME:
          case OID_TEXT:
          case OID_BPCHAR:
          case OID_VARCHAR:
          case OID_JSON:
            return decodeTextBinaryAt(buf, off, len, this.textDecoder)
          case OID_JSONB:
            return decodeJsonbBinaryAt(buf, off, len, this.textDecoder)
          case OID_UUID:
            return decodeUuidBinaryAt(buf, off, len, this.uuidScratch, this.textDecoder)
          case OID_BYTEA:
            return decodeByteaBinaryAt(buf, off, len)
          case OID_DATE:
            return decodeDateBinaryAt(buf, off, len)
          case OID_TIME:
            return decodeTimeBinaryAt(buf, off, len)
          case OID_TIMETZ:
            return decodeTimetzBinaryAt(buf, off, len)
          case OID_TIMESTAMP:
            return decodeTimestampBinaryAt(buf, off, len)
          case OID_TIMESTAMPTZ:
            return decodeTimestamptzBinaryAt(buf, off, len, this.timestamptzMode)
          case OID_INTERVAL:
            return decodeIntervalBinaryAt(buf, off, len)
          case OID_INET:
          case OID_CIDR:
            return decodeInetBinaryAt(buf, off, len)
          default:
            break
        }
      }
      if (fallbackCodec === undefined || fallbackCodec.decodeBinary === undefined) {
        throw pgProtocolError(
          PG_ERR_MALFORMED_VALUE,
          `No binary decoder registered for PostgreSQL OID ${oid}`,
        )
      }
      const slice = isCustom
        ? copyBytes(buf, off, off + len)
        : off === 0 && len === buf.length
          ? buf
          : buf.subarray(off, off + len)
      return fallbackCodec.decodeBinary(slice, this.textDecoder)
    }
    const text = utf8Text(buf, off, len, this.textDecoder)
    return fallbackCodec !== undefined ? fallbackCodec.decodeText(text) : text
  }

  decodeColumn(oid: number, format: 0 | 1, bytes: Uint8Array | null): PgValue {
    if (bytes === null) {
      return null
    }
    return this.decodeCellInPlace(oid, format, this.codecs.get(oid), bytes, 0, bytes.length)
  }

  inferParamOid(param: PgParam): number {
    if (param === null) {
      return 0
    }
    if (isPgTypedParam(param)) {
      return param.oid
    }
    if (param instanceof Uint8Array) {
      return OID_BYTEA
    }
    // Untyped JS primitives defer to server-side type inference on cache miss
    return 0
  }

  resolveParam(param: PgParam, targetOid: number, preferBinary: boolean): ResolvedParam {
    let oid = targetOid
    let cur: PgParam = param
    while (isPgTypedParam(cur)) {
      if (oid === 0 && cur.oid !== 0) {
        oid = cur.oid
      }
      cur = cur.value
    }

    if (cur === null) {
      return { kind: 'null' }
    }

    if (oid === 0 && cur instanceof Uint8Array) {
      oid = OID_BYTEA
    }

    const codec = oid !== 0 ? this.codecs.get(oid) : undefined
    const isCustom = oid !== 0 && this.customOids.has(oid)
    const compatibleBuiltin = isCustom || oid === 0 || isBinaryCompatibleBuiltinValue(oid, cur)

    if (preferBinary) {
      if (codec !== undefined && codec.encodeBinary !== undefined && compatibleBuiltin) {
        return { kind: 'codec-binary', oid, codec, value: cur }
      }
      if (cur instanceof Uint8Array && (oid === 0 || oid === OID_BYTEA)) {
        return { kind: 'bytes-binary', value: cur }
      }
    }

    if (
      codec !== undefined &&
      codec.encodeText !== undefined &&
      (compatibleBuiltin || (oid === OID_INTERVAL && typeof cur === 'string'))
    ) {
      return { kind: 'codec-text', oid, codec, value: cur }
    }
    return { kind: 'plain-text', value: cur }
  }

  encodeParam(param: PgParam, targetOid: number, preferBinary: boolean): EncodedParam {
    const resolved = this.resolveParam(param, targetOid, preferBinary)
    switch (resolved.kind) {
      case 'null':
        return { format: 0, bytes: null }
      case 'codec-binary': {
        if (resolved.codec.encodeBinary === undefined) {
          throw pgProtocolError(
            PG_ERR_MALFORMED_VALUE,
            `No binary encoder registered for PostgreSQL OID ${resolved.oid}`,
          )
        }
        return { format: 1, bytes: resolved.codec.encodeBinary(resolved.value) }
      }
      case 'bytes-binary':
        return { format: 1, bytes: copyBytes(resolved.value, 0, resolved.value.length) }
      case 'codec-text': {
        if (resolved.codec.encodeText === undefined) {
          throw pgProtocolError(
            PG_ERR_MALFORMED_VALUE,
            `No text encoder registered for PostgreSQL OID ${resolved.oid}`,
          )
        }
        const text = resolved.codec.encodeText(resolved.value)
        validateNoNul(text, 'text parameter')
        return { format: 0, bytes: Buffer.from(text, 'utf8') }
      }
      case 'plain-text': {
        const text = formatParamText(resolved.value)
        validateNoNul(text, 'text parameter')
        return { format: 0, bytes: Buffer.from(text, 'utf8') }
      }
      default:
        assertNever(resolved)
    }
  }

  /** @internal */
  writeResolvedParamInto(cursor: WireWriteCursor, resolved: ResolvedParam): void {
    switch (resolved.kind) {
      case 'null':
        cursor.writeInt32BE(-1)
        return
      case 'bytes-binary':
        cursor.writeLengthPrefixedBytes(resolved.value)
        return
      case 'codec-binary': {
        if (!this.customOids.has(resolved.oid)) {
          switch (resolved.oid) {
            case OID_BOOL: {
              const b = validateBoolBinaryParam(resolved.value)
              cursor.writeInt32BE(1)
              cursor.writeByte(b ? 1 : 0)
              return
            }
            case OID_INT2: {
              const n = validateInt2BinaryParam(resolved.value)
              cursor.writeInt32BE(2)
              cursor.writeInt16BE(n)
              return
            }
            case OID_INT4: {
              const n = validateInt4BinaryParam(resolved.value)
              cursor.writeInt32BE(4)
              cursor.writeInt32BE(n)
              return
            }
            case OID_INT8: {
              const big = validateInt8BinaryParam(resolved.value)
              cursor.writeInt32BE(8)
              cursor.writeInt64BE(big)
              return
            }
            case OID_FLOAT4: {
              const f = validateFloat4BinaryParam(resolved.value)
              cursor.writeInt32BE(4)
              cursor.writeFloat32BE(f)
              return
            }
            case OID_FLOAT8: {
              const f = validateFloat8BinaryParam(resolved.value)
              cursor.writeInt32BE(8)
              cursor.writeFloat64BE(f)
              return
            }
            case OID_CHAR:
            case OID_NAME:
            case OID_TEXT:
            case OID_BPCHAR:
            case OID_VARCHAR:
            case OID_JSON: {
              const s = validateTextBinaryParam(resolved.value)
              cursor.writeUtf8LengthPrefixed(s)
              return
            }
            case OID_BYTEA: {
              if (!(resolved.value instanceof Uint8Array)) {
                throw pgProtocolError(
                  PG_ERR_MALFORMED_VALUE,
                  'Expected Uint8Array for bytea binary parameter',
                )
              }
              cursor.writeLengthPrefixedBytes(resolved.value)
              return
            }
            default:
              break
          }
        }
        if (resolved.codec.encodeBinary === undefined) {
          throw pgProtocolError(
            PG_ERR_MALFORMED_VALUE,
            `No binary encoder registered for PostgreSQL OID ${resolved.oid}`,
          )
        }
        cursor.writeLengthPrefixedBytes(resolved.codec.encodeBinary(resolved.value))
        return
      }
      case 'codec-text': {
        if (resolved.codec.encodeText === undefined) {
          throw pgProtocolError(
            PG_ERR_MALFORMED_VALUE,
            `No text encoder registered for PostgreSQL OID ${resolved.oid}`,
          )
        }
        const text = resolved.codec.encodeText(resolved.value)
        validateNoNul(text, 'text parameter')
        cursor.writeUtf8LengthPrefixed(text)
        return
      }
      case 'plain-text': {
        const text = formatParamText(resolved.value)
        validateNoNul(text, 'text parameter')
        cursor.writeUtf8LengthPrefixed(text)
        return
      }
      default:
        assertNever(resolved)
    }
  }

  private registerArrayCodec(arrayOid: number, elemOid: number): void {
    const elemCodec = this.codecs.get(elemOid)
    if (elemCodec === undefined) {
      return
    }
    const elemDecodeText = elemCodec.decodeText
    const elemDecodeBinary = elemCodec.decodeBinary
    const elemEncodeText = elemCodec.encodeText ?? formatParamText
    const elemEncodeBinary = elemCodec.encodeBinary

    this.codecs.set(arrayOid, {
      oid: arrayOid,
      decodeText: (text: string): PgValue => parseTextArray(text, elemDecodeText),
      decodeBinary:
        elemDecodeBinary !== undefined
          ? (bytes: Uint8Array, decoder: Utf8Decoder): PgValue =>
              decodeArrayBinary(bytes, decoder, elemDecodeBinary)
          : undefined,
      encodeText: (value: PgParam): string => {
        if (!isPgParamArray(value)) {
          throw pgProtocolError(
            PG_ERR_MALFORMED_VALUE,
            `Expected array for PostgreSQL array OID ${arrayOid}`,
          )
        }
        return formatTextArray(value, elemEncodeText)
      },
      encodeBinary:
        elemEncodeBinary !== undefined
          ? (value: PgParam): Uint8Array => encodeArrayBinary(value, elemOid, elemEncodeBinary)
          : undefined,
    })
  }

  private registerBuiltin(codec: TypeCodec): void {
    this.codecs.set(codec.oid, codec)
  }

  private registerBuiltins(): void {
    const tzMode = this.timestamptzMode
    const int8AsNum = this.int8AsNumber

    // bool
    this.registerBuiltin({
      oid: OID_BOOL,
      decodeText: decodeBoolText,
      decodeBinary: decodeBoolBinary,
      encodeText: encodeBoolText,
      encodeBinary: encodeBoolBinary,
    })
    this.registerNamedOid('bool', OID_BOOL)

    // bytea
    this.registerBuiltin({
      oid: OID_BYTEA,
      decodeText: decodeByteaText,
      decodeBinary: decodeByteaBinary,
      encodeText: encodeByteaText,
      encodeBinary: encodeByteaBinary,
    })
    this.registerNamedOid('bytea', OID_BYTEA)

    // char, name, text, bpchar, varchar
    const textLikeOids = [OID_CHAR, OID_NAME, OID_TEXT, OID_BPCHAR, OID_VARCHAR]
    for (let i = 0; i < textLikeOids.length; i++) {
      const oid = textLikeOids[i]
      if (oid === undefined) continue
      this.registerBuiltin({
        oid,
        decodeText: decodeTextPass,
        decodeBinary: decodeTextBinary,
        encodeText: encodeStringText,
        encodeBinary: encodeTextBinary,
      })
    }
    this.registerNamedOid('char', OID_CHAR)
    this.registerNamedOid('name', OID_NAME)
    this.registerNamedOid('text', OID_TEXT)
    this.registerNamedOid('bpchar', OID_BPCHAR)
    this.registerNamedOid('varchar', OID_VARCHAR)

    // int2, int4, oid, int8
    this.registerBuiltin({
      oid: OID_INT2,
      decodeText: decodeInt2Text,
      decodeBinary: decodeInt2Binary,
      encodeText: (v: PgParam) => encodeIntText(v, 'int2'),
      encodeBinary: encodeInt2Binary,
    })
    this.registerNamedOid('int2', OID_INT2)

    this.registerBuiltin({
      oid: OID_INT4,
      decodeText: decodeInt4Text,
      decodeBinary: decodeInt4Binary,
      encodeText: (v: PgParam) => encodeIntText(v, 'int4'),
      encodeBinary: encodeInt4Binary,
    })
    this.registerNamedOid('int4', OID_INT4)

    this.registerBuiltin({
      oid: OID_OID,
      decodeText: decodeOidText,
      decodeBinary: decodeOidBinary,
      encodeText: (v: PgParam) => encodeIntText(v, 'oid'),
      encodeBinary: encodeOidBinary,
    })
    this.registerNamedOid('oid', OID_OID)

    this.registerBuiltin({
      oid: OID_INT8,
      decodeText: int8AsNum ? decodeInt8AsNumberText : decodeInt8Text,
      decodeBinary: int8AsNum ? decodeInt8AsNumberBinary : decodeInt8Binary,
      encodeText: (v: PgParam) => encodeIntText(v, 'int8'),
      encodeBinary: encodeInt8Binary,
    })
    this.registerNamedOid('int8', OID_INT8)

    // float4, float8
    this.registerBuiltin({
      oid: OID_FLOAT4,
      decodeText: decodeFloatText,
      decodeBinary: decodeFloat4Binary,
      encodeText: encodeFloatText,
      encodeBinary: encodeFloat4Binary,
    })
    this.registerNamedOid('float4', OID_FLOAT4)

    this.registerBuiltin({
      oid: OID_FLOAT8,
      decodeText: decodeFloatText,
      decodeBinary: decodeFloat8Binary,
      encodeText: encodeFloatText,
      encodeBinary: encodeFloat8Binary,
    })
    this.registerNamedOid('float8', OID_FLOAT8)

    // numeric
    this.registerBuiltin({
      oid: OID_NUMERIC,
      decodeText: decodeNumericText,
      decodeBinary: decodeNumericBinary,
      encodeText: encodeNumericText,
      encodeBinary: encodeNumericBinary,
    })
    this.registerNamedOid('numeric', OID_NUMERIC)

    // uuid
    this.registerBuiltin({
      oid: OID_UUID,
      decodeText: decodeTextPass,
      decodeBinary: (bytes: Uint8Array, decoder: Utf8Decoder) =>
        decodeUuidBinaryAt(bytes, 0, bytes.length, this.uuidScratch, decoder),
      encodeText: encodeStringText,
      encodeBinary: encodeUuidBinary,
    })
    this.registerNamedOid('uuid', OID_UUID)

    // inet, cidr
    this.registerBuiltin({
      oid: OID_INET,
      decodeText: decodeTextPass,
      decodeBinary: decodeInetBinary,
      encodeText: encodeStringText,
      encodeBinary: (v: PgParam) => encodeInetBinary(v, false),
    })
    this.registerNamedOid('inet', OID_INET)

    this.registerBuiltin({
      oid: OID_CIDR,
      decodeText: decodeTextPass,
      decodeBinary: decodeInetBinary,
      encodeText: encodeStringText,
      encodeBinary: (v: PgParam) => encodeInetBinary(v, true),
    })
    this.registerNamedOid('cidr', OID_CIDR)

    // json, jsonb
    this.registerBuiltin({
      oid: OID_JSON,
      decodeText: decodeTextPass,
      decodeBinary: decodeTextBinary,
      encodeText: encodeStringText,
      encodeBinary: encodeTextBinary,
    })
    this.registerNamedOid('json', OID_JSON)

    this.registerBuiltin({
      oid: OID_JSONB,
      decodeText: decodeTextPass,
      decodeBinary: decodeJsonbBinary,
      encodeText: encodeStringText,
      encodeBinary: encodeJsonbBinary,
    })
    this.registerNamedOid('jsonb', OID_JSONB)

    // date, time, timetz, timestamp, timestamptz, interval
    this.registerBuiltin({
      oid: OID_DATE,
      decodeText: decodeTextPass,
      decodeBinary: decodeDateBinary,
      encodeText: encodeDateText,
      encodeBinary: encodeDateBinary,
    })
    this.registerNamedOid('date', OID_DATE)

    this.registerBuiltin({
      oid: OID_TIME,
      decodeText: decodeTextPass,
      decodeBinary: decodeTimeBinary,
      encodeText: encodeStringText,
      encodeBinary: encodeTimeBinary,
    })
    this.registerNamedOid('time', OID_TIME)

    this.registerBuiltin({
      oid: OID_TIMETZ,
      decodeText: decodeTextPass,
      decodeBinary: decodeTimetzBinary,
      encodeText: encodeStringText,
      encodeBinary: encodeTimetzBinary,
    })
    this.registerNamedOid('timetz', OID_TIMETZ)

    this.registerBuiltin({
      oid: OID_TIMESTAMP,
      decodeText: decodeTextPass,
      decodeBinary: decodeTimestampBinary,
      encodeText: encodeTimestampText,
      encodeBinary: encodeTimestampBinary,
    })
    this.registerNamedOid('timestamp', OID_TIMESTAMP)

    this.registerBuiltin({
      oid: OID_TIMESTAMPTZ,
      decodeText: (text: string) => decodeTimestamptzText(text, tzMode),
      decodeBinary: (bytes: Uint8Array) => decodeTimestamptzBinary(bytes, tzMode),
      encodeText: encodeTimestamptzText,
      encodeBinary: encodeTimestamptzBinary,
    })
    this.registerNamedOid('timestamptz', OID_TIMESTAMPTZ)

    this.registerBuiltin({
      oid: OID_INTERVAL,
      decodeText: decodeIntervalText,
      decodeBinary: decodeIntervalBinary,
      encodeText: encodeIntervalText,
      encodeBinary: (v: PgParam) =>
        encodeIntervalBinary(typeof v === 'string' ? decodeIntervalText(v) : v),
    })
    this.registerNamedOid('interval', OID_INTERVAL)

    // Built-in array OIDs
    this.registerArrayCodec(OID_BOOL_ARRAY, OID_BOOL)
    this.registerArrayCodec(OID_BYTEA_ARRAY, OID_BYTEA)
    this.registerArrayCodec(OID_INT2_ARRAY, OID_INT2)
    this.registerArrayCodec(OID_INT4_ARRAY, OID_INT4)
    this.registerArrayCodec(OID_TEXT_ARRAY, OID_TEXT)
    this.registerArrayCodec(OID_BPCHAR_ARRAY, OID_BPCHAR)
    this.registerArrayCodec(OID_VARCHAR_ARRAY, OID_VARCHAR)
    this.registerArrayCodec(OID_INT8_ARRAY, OID_INT8)
    this.registerArrayCodec(OID_FLOAT4_ARRAY, OID_FLOAT4)
    this.registerArrayCodec(OID_FLOAT8_ARRAY, OID_FLOAT8)
    this.registerArrayCodec(OID_OID_ARRAY, OID_OID)
    this.registerArrayCodec(OID_JSON_ARRAY, OID_JSON)
    this.registerArrayCodec(OID_NUMERIC_ARRAY, OID_NUMERIC)
    this.registerArrayCodec(OID_UUID_ARRAY, OID_UUID)
    this.registerArrayCodec(OID_DATE_ARRAY, OID_DATE)
    this.registerArrayCodec(OID_TIME_ARRAY, OID_TIME)
    this.registerArrayCodec(OID_TIMESTAMP_ARRAY, OID_TIMESTAMP)
    this.registerArrayCodec(OID_TIMESTAMPTZ_ARRAY, OID_TIMESTAMPTZ)
    this.registerArrayCodec(OID_INTERVAL_ARRAY, OID_INTERVAL)
    this.registerArrayCodec(OID_TIMETZ_ARRAY, OID_TIMETZ)
    this.registerArrayCodec(OID_INET_ARRAY, OID_INET)
    this.registerArrayCodec(OID_CIDR_ARRAY, OID_CIDR)
    this.registerArrayCodec(OID_JSONB_ARRAY, OID_JSONB)

    this.registerNamedOid('_bool', OID_BOOL_ARRAY)
    this.registerNamedOid('_bytea', OID_BYTEA_ARRAY)
    this.registerNamedOid('_int2', OID_INT2_ARRAY)
    this.registerNamedOid('_int4', OID_INT4_ARRAY)
    this.registerNamedOid('_text', OID_TEXT_ARRAY)
    this.registerNamedOid('_bpchar', OID_BPCHAR_ARRAY)
    this.registerNamedOid('_varchar', OID_VARCHAR_ARRAY)
    this.registerNamedOid('_int8', OID_INT8_ARRAY)
    this.registerNamedOid('_float4', OID_FLOAT4_ARRAY)
    this.registerNamedOid('_float8', OID_FLOAT8_ARRAY)
    this.registerNamedOid('_oid', OID_OID_ARRAY)
    this.registerNamedOid('_json', OID_JSON_ARRAY)
    this.registerNamedOid('_numeric', OID_NUMERIC_ARRAY)
    this.registerNamedOid('_uuid', OID_UUID_ARRAY)
    this.registerNamedOid('_date', OID_DATE_ARRAY)
    this.registerNamedOid('_time', OID_TIME_ARRAY)
    this.registerNamedOid('_timestamp', OID_TIMESTAMP_ARRAY)
    this.registerNamedOid('_timestamptz', OID_TIMESTAMPTZ_ARRAY)
    this.registerNamedOid('_interval', OID_INTERVAL_ARRAY)
    this.registerNamedOid('_timetz', OID_TIMETZ_ARRAY)
    this.registerNamedOid('_inet', OID_INET_ARRAY)
    this.registerNamedOid('_cidr', OID_CIDR_ARRAY)
    this.registerNamedOid('_jsonb', OID_JSONB_ARRAY)
  }
}
