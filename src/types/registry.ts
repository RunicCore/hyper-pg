// Instance-owned PostgreSQL TypeRegistry mapping OIDs to binary and text codecs.
// Zero module-level heap state: all Maps and TextDecoder instances live on each TypeRegistry.

import { Buffer } from '#buffer'
import type { TimestamptzMode } from '../config.ts'
import { PG_ERR_MALFORMED_VALUE, pgProtocolError } from '../errors.ts'
import type { Utf8Decoder } from '../errors.ts'
import { validateNoNul } from '../ident.ts'
import { formatTextArray, parseTextArray } from './array-lexer.ts'
import {
  decodeArrayBinary,
  decodeBoolBinary,
  decodeByteaBinary,
  decodeDateBinary,
  decodeFloat4Binary,
  decodeFloat8Binary,
  decodeInetBinary,
  decodeInt2Binary,
  decodeInt4Binary,
  decodeInt8AsNumberBinary,
  decodeInt8Binary,
  decodeIntervalBinary,
  decodeJsonbBinary,
  decodeNumericBinary,
  decodeOidBinary,
  decodeTextBinary,
  decodeTimeBinary,
  decodeTimestampBinary,
  decodeTimestamptzBinary,
  decodeTimetzBinary,
  decodeUuidBinary,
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
import { isPgParamArray, isPgTypedParam } from './values.ts'
import type { PgParam, PgValue } from './values.ts'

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
  private readonly nameToOid = new Map<string, number>()
  private readonly textDecoder: Utf8Decoder = new TextDecoder()
  private readonly int8AsNumber: boolean
  private readonly timestamptzMode: TimestamptzMode

  constructor(options?: TypeRegistryOptions) {
    this.int8AsNumber = options?.int8AsNumber ?? false
    this.timestamptzMode = options?.timestamptzMode ?? 'date'
    this.registerBuiltins()
  }

  register(codec: TypeCodec): void {
    this.codecs.set(codec.oid, codec)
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

  hasBinaryDecoder(oid: number): boolean {
    const codec = this.codecs.get(oid)
    return codec !== undefined && codec.decodeBinary !== undefined
  }

  hasBinaryEncoder(oid: number): boolean {
    const codec = this.codecs.get(oid)
    return codec !== undefined && codec.encodeBinary !== undefined
  }

  decodeColumn(oid: number, format: 0 | 1, bytes: Uint8Array | null): PgValue {
    if (bytes === null) {
      return null
    }
    const codec = this.codecs.get(oid)
    if (format === 1) {
      if (codec === undefined || codec.decodeBinary === undefined) {
        throw pgProtocolError(
          PG_ERR_MALFORMED_VALUE,
          `No binary decoder registered for PostgreSQL OID ${oid}`,
        )
      }
      return codec.decodeBinary(bytes, this.textDecoder)
    }
    const text = this.textDecoder.decode(bytes)
    if (codec === undefined) {
      // Unknown extension/enum/domain OIDs fall back cleanly to raw UTF-8 text
      return text
    }
    return codec.decodeText(text)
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

  encodeParam(param: PgParam, targetOid: number, preferBinary: boolean): EncodedParam {
    let oid = targetOid
    let cur: PgParam = param
    while (isPgTypedParam(cur)) {
      if (oid === 0 && cur.oid !== 0) {
        oid = cur.oid
      }
      cur = cur.value
    }

    if (cur === null) {
      return { format: 0, bytes: null }
    }

    if (oid === 0 && cur instanceof Uint8Array) {
      oid = OID_BYTEA
    }

    const codec = oid !== 0 ? this.codecs.get(oid) : undefined

    if (preferBinary && !(oid === OID_INTERVAL && typeof cur === 'string')) {
      if (codec !== undefined && codec.encodeBinary !== undefined) {
        return { format: 1, bytes: codec.encodeBinary(cur) }
      }
      if (cur instanceof Uint8Array) {
        return { format: 1, bytes: cur.slice() }
      }
    }

    const text =
      codec !== undefined && codec.encodeText !== undefined
        ? codec.encodeText(cur)
        : formatParamText(cur)
    validateNoNul(text, 'text parameter')
    return { format: 0, bytes: Buffer.from(text, 'utf8') }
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

  private registerBuiltins(): void {
    const tzMode = this.timestamptzMode
    const int8AsNum = this.int8AsNumber

    // bool
    this.register({
      oid: OID_BOOL,
      decodeText: decodeBoolText,
      decodeBinary: decodeBoolBinary,
      encodeText: encodeBoolText,
      encodeBinary: encodeBoolBinary,
    })
    this.registerNamedOid('bool', OID_BOOL)

    // bytea
    this.register({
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
      this.register({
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
    this.register({
      oid: OID_INT2,
      decodeText: decodeInt2Text,
      decodeBinary: decodeInt2Binary,
      encodeText: (v: PgParam) => encodeIntText(v, 'int2'),
      encodeBinary: encodeInt2Binary,
    })
    this.registerNamedOid('int2', OID_INT2)

    this.register({
      oid: OID_INT4,
      decodeText: decodeInt4Text,
      decodeBinary: decodeInt4Binary,
      encodeText: (v: PgParam) => encodeIntText(v, 'int4'),
      encodeBinary: encodeInt4Binary,
    })
    this.registerNamedOid('int4', OID_INT4)

    this.register({
      oid: OID_OID,
      decodeText: decodeOidText,
      decodeBinary: decodeOidBinary,
      encodeText: (v: PgParam) => encodeIntText(v, 'oid'),
      encodeBinary: encodeOidBinary,
    })
    this.registerNamedOid('oid', OID_OID)

    this.register({
      oid: OID_INT8,
      decodeText: int8AsNum ? decodeInt8AsNumberText : decodeInt8Text,
      decodeBinary: int8AsNum ? decodeInt8AsNumberBinary : decodeInt8Binary,
      encodeText: (v: PgParam) => encodeIntText(v, 'int8'),
      encodeBinary: encodeInt8Binary,
    })
    this.registerNamedOid('int8', OID_INT8)

    // float4, float8
    this.register({
      oid: OID_FLOAT4,
      decodeText: decodeFloatText,
      decodeBinary: decodeFloat4Binary,
      encodeText: encodeFloatText,
      encodeBinary: encodeFloat4Binary,
    })
    this.registerNamedOid('float4', OID_FLOAT4)

    this.register({
      oid: OID_FLOAT8,
      decodeText: decodeFloatText,
      decodeBinary: decodeFloat8Binary,
      encodeText: encodeFloatText,
      encodeBinary: encodeFloat8Binary,
    })
    this.registerNamedOid('float8', OID_FLOAT8)

    // numeric
    this.register({
      oid: OID_NUMERIC,
      decodeText: decodeNumericText,
      decodeBinary: decodeNumericBinary,
      encodeText: encodeNumericText,
      encodeBinary: encodeNumericBinary,
    })
    this.registerNamedOid('numeric', OID_NUMERIC)

    // uuid
    this.register({
      oid: OID_UUID,
      decodeText: decodeTextPass,
      decodeBinary: decodeUuidBinary,
      encodeText: encodeStringText,
      encodeBinary: encodeUuidBinary,
    })
    this.registerNamedOid('uuid', OID_UUID)

    // inet, cidr
    this.register({
      oid: OID_INET,
      decodeText: decodeTextPass,
      decodeBinary: decodeInetBinary,
      encodeText: encodeStringText,
      encodeBinary: (v: PgParam) => encodeInetBinary(v, false),
    })
    this.registerNamedOid('inet', OID_INET)

    this.register({
      oid: OID_CIDR,
      decodeText: decodeTextPass,
      decodeBinary: decodeInetBinary,
      encodeText: encodeStringText,
      encodeBinary: (v: PgParam) => encodeInetBinary(v, true),
    })
    this.registerNamedOid('cidr', OID_CIDR)

    // json, jsonb
    this.register({
      oid: OID_JSON,
      decodeText: decodeTextPass,
      decodeBinary: decodeTextBinary,
      encodeText: encodeStringText,
      encodeBinary: encodeTextBinary,
    })
    this.registerNamedOid('json', OID_JSON)

    this.register({
      oid: OID_JSONB,
      decodeText: decodeTextPass,
      decodeBinary: decodeJsonbBinary,
      encodeText: encodeStringText,
      encodeBinary: encodeJsonbBinary,
    })
    this.registerNamedOid('jsonb', OID_JSONB)

    // date, time, timetz, timestamp, timestamptz, interval
    this.register({
      oid: OID_DATE,
      decodeText: decodeTextPass,
      decodeBinary: decodeDateBinary,
      encodeText: encodeDateText,
      encodeBinary: encodeDateBinary,
    })
    this.registerNamedOid('date', OID_DATE)

    this.register({
      oid: OID_TIME,
      decodeText: decodeTextPass,
      decodeBinary: decodeTimeBinary,
      encodeText: encodeStringText,
      encodeBinary: encodeTimeBinary,
    })
    this.registerNamedOid('time', OID_TIME)

    this.register({
      oid: OID_TIMETZ,
      decodeText: decodeTextPass,
      decodeBinary: decodeTimetzBinary,
      encodeText: encodeStringText,
      encodeBinary: encodeTimetzBinary,
    })
    this.registerNamedOid('timetz', OID_TIMETZ)

    this.register({
      oid: OID_TIMESTAMP,
      decodeText: decodeTextPass,
      decodeBinary: decodeTimestampBinary,
      encodeText: encodeTimestampText,
      encodeBinary: encodeTimestampBinary,
    })
    this.registerNamedOid('timestamp', OID_TIMESTAMP)

    this.register({
      oid: OID_TIMESTAMPTZ,
      decodeText: (text: string) => decodeTimestamptzText(text, tzMode),
      decodeBinary: (bytes: Uint8Array) => decodeTimestamptzBinary(bytes, tzMode),
      encodeText: encodeTimestamptzText,
      encodeBinary: encodeTimestamptzBinary,
    })
    this.registerNamedOid('timestamptz', OID_TIMESTAMPTZ)

    this.register({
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
