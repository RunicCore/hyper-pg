import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { resolveClientConfig } from '../../src/config.ts'
import {
  PG_ERR_INT8_OVERFLOW,
  PG_ERR_INVALID_CONFIG,
  PG_ERR_MALFORMED_VALUE,
  PgConnectionError,
  PgProtocolError,
} from '../../src/errors.ts'
import { formatTextArray, parseTextArray } from '../../src/types/array-lexer.ts'
import {
  INT64_MAX,
  INT64_MIN,
  PG_EPOCH_UNIX_US,
  decodeArrayBinary,
  decodeDateBinary,
  decodeInetBinary,
  decodeIntervalBinary,
  decodeNumericBinary,
  decodeTimeBinary,
  decodeTimestampBinary,
  decodeTimestamptzBinary,
  decodeTimetzBinary,
  encodeArrayBinary,
  encodeDateBinary,
  encodeInetBinary,
  encodeInt4Binary,
  encodeIntervalBinary,
  encodeNumericBinary,
  encodeTimeBinary,
  encodeTimestampBinary,
  encodeTimestamptzBinary,
  encodeTimetzBinary,
} from '../../src/types/binary.ts'
import {
  OID_BOOL,
  OID_BOOL_ARRAY,
  OID_BPCHAR,
  OID_BYTEA,
  OID_BYTEA_ARRAY,
  OID_CHAR,
  OID_CIDR,
  OID_DATE,
  OID_FLOAT4,
  OID_FLOAT8,
  OID_INET,
  OID_INT2,
  OID_INT4,
  OID_INT4_ARRAY,
  OID_INT8,
  OID_INT8_ARRAY,
  OID_INTERVAL,
  OID_INTERVAL_ARRAY,
  OID_JSON,
  OID_JSONB,
  OID_JSONB_ARRAY,
  OID_NAME,
  OID_NUMERIC,
  OID_NUMERIC_ARRAY,
  OID_OID,
  OID_TEXT,
  OID_TEXT_ARRAY,
  OID_TIME,
  OID_TIMESTAMP,
  OID_TIMESTAMPTZ,
  OID_TIMESTAMPTZ_ARRAY,
  OID_TIMETZ,
  OID_UUID,
  OID_UUID_ARRAY,
  OID_VARCHAR,
  arrayOidOfElement,
  elementOidOfArray,
} from '../../src/types/oids.ts'
import { TypeRegistry } from '../../src/types/registry.ts'
import {
  decodeByteaText,
  decodeIntervalText,
  decodeTimestamptzText,
  encodeByteaText,
  encodeIntervalText,
} from '../../src/types/text.ts'
import {
  createPgHelpers,
  pgArray,
  pgBool,
  pgBytea,
  pgCustom,
  pgInt4,
  pgInt8,
  pgInterval,
  pgJsonb,
  pgNumeric,
  pgText,
  pgUuid,
} from '../../src/types/values.ts'
import type { PgInterval, PgParam } from '../../src/types/values.ts'
import type { PgFieldDescription } from '../../src/wire/messages.ts'

function writeI32(buf: Uint8Array, offset: number, val: number): void {
  buf[offset] = (val >>> 24) & 0xff
  buf[offset + 1] = (val >>> 16) & 0xff
  buf[offset + 2] = (val >>> 8) & 0xff
  buf[offset + 3] = val & 0xff
}

function writeI64(buf: Uint8Array, offset: number, val: bigint): void {
  const v = val < 0n ? val + (1n << 64n) : val
  buf[offset] = Number((v >> 56n) & 0xffn)
  buf[offset + 1] = Number((v >> 48n) & 0xffn)
  buf[offset + 2] = Number((v >> 40n) & 0xffn)
  buf[offset + 3] = Number((v >> 32n) & 0xffn)
  buf[offset + 4] = Number((v >> 24n) & 0xffn)
  buf[offset + 5] = Number((v >> 16n) & 0xffn)
  buf[offset + 6] = Number((v >> 8n) & 0xffn)
  buf[offset + 7] = Number(v & 0xffn)
}

function makeNumericBytes(
  weight: number,
  sign: number,
  dscale: number,
  digits: readonly number[],
): Uint8Array {
  const out = new Uint8Array(8 + digits.length * 2)
  out[0] = (digits.length >>> 8) & 0xff
  out[1] = digits.length & 0xff
  out[2] = (weight >>> 8) & 0xff
  out[3] = weight & 0xff
  out[4] = (sign >>> 8) & 0xff
  out[5] = sign & 0xff
  out[6] = (dscale >>> 8) & 0xff
  out[7] = dscale & 0xff
  for (let i = 0; i < digits.length; i++) {
    const d = digits[i] ?? 0
    out[8 + i * 2] = (d >>> 8) & 0xff
    out[8 + i * 2 + 1] = d & 0xff
  }
  return out
}

describe('OID mappings and pg typed param helpers', () => {
  it('maps built-in scalar and array OIDs symmetrically', () => {
    const pairs: readonly (readonly [number, number])[] = [
      [OID_BOOL, OID_BOOL_ARRAY],
      [OID_BYTEA, OID_BYTEA_ARRAY],
      [OID_INT4, OID_INT4_ARRAY],
      [OID_INT8, OID_INT8_ARRAY],
      [OID_TEXT, OID_TEXT_ARRAY],
      [OID_NUMERIC, OID_NUMERIC_ARRAY],
      [OID_UUID, OID_UUID_ARRAY],
      [OID_JSONB, OID_JSONB_ARRAY],
    ]
    for (let i = 0; i < pairs.length; i++) {
      const pair = pairs[i]
      if (pair === undefined) continue
      assert.equal(arrayOidOfElement(pair[0]), pair[1])
      assert.equal(elementOidOfArray(pair[1]), pair[0])
    }
    assert.equal(elementOidOfArray(999999), undefined)
    assert.equal(arrayOidOfElement(999999), undefined)
  })

  it('builds typed parameters via named helpers and createPgHelpers()', () => {
    const pg = createPgHelpers()
    assert.deepEqual(pgInt4(42), { kind: 'typed', oid: OID_INT4, value: 42 })
    assert.deepEqual(pg.int4(42), pgInt4(42))
    assert.deepEqual(pgInt8(9007199254740993n), {
      kind: 'typed',
      oid: OID_INT8,
      value: 9007199254740993n,
    })
    assert.deepEqual(pg.bool(true), pgBool(true))
    assert.deepEqual(pg.text('hi'), pgText('hi'))
    assert.deepEqual(pg.numeric('12.34'), pgNumeric('12.34'))
    assert.deepEqual(pg.jsonb('{"a":1}'), pgJsonb('{"a":1}'))
    assert.deepEqual(pg.uuid('550e8400-e29b-41d4-a716-446655440000'), pgUuid('550e8400-e29b-41d4-a716-446655440000'))
    assert.deepEqual(pg.array(OID_INT4_ARRAY, [1, null, 3]), pgArray(OID_INT4_ARRAY, [1, null, 3]))
    assert.deepEqual(pg.custom(50001, 'enum_val'), pgCustom(50001, 'enum_val'))
    assert.deepEqual(pgBytea(null), { kind: 'typed', oid: OID_BYTEA, value: null })
  })
})

describe('TypeRegistry scalar binary & text round-trips', () => {
  it('round-trips bool, int2, int4, oid, float4, float8, text-like, json, jsonb, uuid', () => {
    const reg = new TypeRegistry()

    const cases: readonly (readonly [number, PgParam, unknown])[] = [
      [OID_BOOL, true, true],
      [OID_BOOL, false, false],
      [OID_INT2, -32768, -32768],
      [OID_INT2, 32767, 32767],
      [OID_INT4, -2147483648, -2147483648],
      [OID_INT4, 2147483647, 2147483647],
      [OID_OID, 4294967295, 4294967295],
      [OID_FLOAT4, 1.5, 1.5],
      [OID_FLOAT8, Math.PI, Math.PI],
      [OID_FLOAT8, Number.POSITIVE_INFINITY, Number.POSITIVE_INFINITY],
      [OID_FLOAT8, Number.NEGATIVE_INFINITY, Number.NEGATIVE_INFINITY],
      [OID_TEXT, 'hello world 🌍', 'hello world 🌍'],
      [OID_VARCHAR, 'varchar', 'varchar'],
      [OID_BPCHAR, 'abc  ', 'abc  '],
      [OID_NAME, 'pg_catalog', 'pg_catalog'],
      [OID_CHAR, 'x', 'x'],
      [OID_JSON, '{"k":[1,2,3]}', '{"k":[1,2,3]}'],
      [OID_JSONB, '{"k":"v"}', '{"k":"v"}'],
      [OID_UUID, '550e8400-e29b-41d4-a716-446655440000', '550e8400-e29b-41d4-a716-446655440000'],
    ]

    for (let i = 0; i < cases.length; i++) {
      const c = cases[i]
      if (c === undefined) continue
      const [oid, input, expected] = c

      const binEnc = reg.encodeParam(input, oid, true)
      assert.equal(binEnc.format, 1)
      assert.ok(binEnc.bytes !== null)
      assert.deepEqual(reg.decodeColumn(oid, 1, binEnc.bytes), expected)

      const txtEnc = reg.encodeParam(input, oid, false)
      assert.equal(txtEnc.format, 0)
      assert.ok(txtEnc.bytes !== null)
      assert.deepEqual(reg.decodeColumn(oid, 0, txtEnc.bytes), expected)
    }

    // NaN round-trip for float4/float8
    const nanBin = reg.encodeParam(Number.NaN, OID_FLOAT8, true)
    assert.ok(Number.isNaN(reg.decodeColumn(OID_FLOAT8, 1, nanBin.bytes)))
    const nanTxt = reg.encodeParam(Number.NaN, OID_FLOAT4, false)
    assert.ok(Number.isNaN(reg.decodeColumn(OID_FLOAT4, 0, nanTxt.bytes)))

    // jsonb binary version byte check
    const jsonbEnc = reg.encodeParam('{"a":1}', OID_JSONB, true)
    assert.ok(jsonbEnc.bytes !== null)
    assert.equal(jsonbEnc.bytes[0], 1)
    assert.throws(
      () => reg.decodeColumn(OID_JSONB, 1, new Uint8Array([2, 123, 125])),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
    )
  })

  it('handles int8 full 64-bit bigint and int8AsNumber overflow (2004)', () => {
    const bigReg = new TypeRegistry()
    const extremes: readonly bigint[] = [INT64_MIN, -1n, 0n, 42n, INT64_MAX]
    for (let i = 0; i < extremes.length; i++) {
      const v = extremes[i]
      if (v === undefined) continue
      const bin = bigReg.encodeParam(v, OID_INT8, true)
      assert.equal(bigReg.decodeColumn(OID_INT8, 1, bin.bytes), v)
      const txt = bigReg.encodeParam(v, OID_INT8, false)
      assert.equal(bigReg.decodeColumn(OID_INT8, 0, txt.bytes), v)
    }

    const numReg = new TypeRegistry({ int8AsNumber: true })
    const safeBin = numReg.encodeParam(Number.MAX_SAFE_INTEGER, OID_INT8, true)
    assert.equal(numReg.decodeColumn(OID_INT8, 1, safeBin.bytes), Number.MAX_SAFE_INTEGER)

    const overflowBin = numReg.encodeParam(9007199254740992n, OID_INT8, true)
    assert.throws(
      () => numReg.decodeColumn(OID_INT8, 1, overflowBin.bytes),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_INT8_OVERFLOW,
    )

    const overflowTxt = numReg.encodeParam(-9007199254740992n, OID_INT8, false)
    assert.throws(
      () => numReg.decodeColumn(OID_INT8, 0, overflowTxt.bytes),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_INT8_OVERFLOW,
    )
  })

  it('decodes and encodes PostgreSQL base-10000 numeric including zero, negatives, 50-digit precision, NaN, and ±Infinity', () => {
    // Raw PG binary wire vectors
    assert.equal(decodeNumericBinary(makeNumericBytes(0, 0x0000, 2, [])), '0.00')
    assert.equal(decodeNumericBinary(makeNumericBytes(-1, 0x4000, 4, [5])), '-0.0005')
    assert.equal(decodeNumericBinary(makeNumericBytes(-2, 0x4000, 5, [5000])), '-0.00005')
    assert.equal(decodeNumericBinary(makeNumericBytes(1, 0x0000, 2, [12, 3456, 7800])), '123456.78')
    assert.equal(decodeNumericBinary(makeNumericBytes(0, 0xc000, 0, [])), 'NaN')
    assert.equal(decodeNumericBinary(makeNumericBytes(0, 0xd000, 0, [])), 'Infinity')
    assert.equal(decodeNumericBinary(makeNumericBytes(0, 0xf000, 0, [])), '-Infinity')

    // Round-trip via encoder -> decoder
    const huge = '12345678901234567890123456789012345678901234567890.09876543210987654321'
    const values = [
      '0',
      '0.00',
      '1',
      '-1',
      '-0.0005',
      '-0.00005',
      '100000000',
      '999999999999.000100',
      huge,
      `-${huge}`,
      'NaN',
      'Infinity',
      '-Infinity',
    ]
    for (let i = 0; i < values.length; i++) {
      const s = values[i]
      if (s === undefined) continue
      const encoded = encodeNumericBinary(s)
      assert.equal(decodeNumericBinary(encoded), s)
    }

    // Scientific notation encoding
    assert.equal(decodeNumericBinary(encodeNumericBinary('1.23e-4')), '0.000123')
    assert.equal(decodeNumericBinary(encodeNumericBinary('1e8')), '100000000')
  })

  it('handles timestamptz in date and micros modes, infinity, and pre/post-2000 dates', () => {
    const post2000 = new Date('2024-05-01T12:34:56.789Z')
    const pre2000 = new Date('1995-03-15T08:09:10.123Z')
    const pre1970 = new Date('1965-11-20T23:59:59.500Z')

    for (const d of [post2000, pre2000, pre1970]) {
      const bin = encodeTimestamptzBinary(d)
      const decoded = decodeTimestamptzBinary(bin, 'date')
      assert.ok(decoded instanceof Date)
      assert.equal(decoded.getTime(), d.getTime())

      const decodedMicros = decodeTimestamptzBinary(bin, 'micros')
      assert.equal(decodedMicros, BigInt(d.getTime()) * 1000n)
    }

    // Explicit microsecond precision beyond JS Date ms
    const exactUnixUs = PG_EPOCH_UNIX_US + 123456n
    const binExact = encodeTimestamptzBinary(exactUnixUs)
    assert.equal(decodeTimestamptzBinary(binExact, 'micros'), exactUnixUs)

    // ±infinity in binary and text
    const infBuf = new Uint8Array(8)
    writeI64(infBuf, 0, INT64_MAX)
    assert.equal(decodeTimestamptzBinary(infBuf, 'date'), 'infinity')
    assert.equal(decodeTimestamptzBinary(infBuf, 'micros'), 'infinity')
    assert.equal(decodeTimestamptzText('infinity', 'date'), 'infinity')

    const ninfBuf = new Uint8Array(8)
    writeI64(ninfBuf, 0, INT64_MIN)
    assert.equal(decodeTimestamptzBinary(ninfBuf, 'date'), '-infinity')
    assert.equal(decodeTimestamptzBinary(ninfBuf, 'micros'), '-infinity')
    assert.equal(decodeTimestamptzText('-infinity', 'micros'), '-infinity')

    // Text parser with PG timezone formats (+00, +05:30, -04)
    const tz0 = decodeTimestamptzText('2024-05-01 12:34:56.789123+00', 'micros')
    const tz530 = decodeTimestamptzText('2024-05-01 18:04:56.789123+05:30', 'micros')
    const tzMinus4 = decodeTimestamptzText('2024-05-01 08:34:56.789123-04', 'micros')
    assert.equal(tz0, tz530)
    assert.equal(tz0, tzMinus4)

    // timestamptzMode: 'string' parity across text & binary (microseconds, UTC Z, infinity, arrays)
    const strReg = new TypeRegistry({ timestamptzMode: 'string' })
    const utf8Enc = new TextEncoder()
    const strCases: readonly (readonly [string, string])[] = [
      ['2024-05-01 12:34:56.789123+00', '2024-05-01T12:34:56.789123Z'],
      ['2024-05-01 18:04:56.789123+05:30', '2024-05-01T12:34:56.789123Z'],
      ['2024-05-01 08:34:56.789123-04', '2024-05-01T12:34:56.789123Z'],
      ['2024-05-01 12:34:56+00', '2024-05-01T12:34:56Z'],
      ['1995-03-15 08:09:10.500000+00', '1995-03-15T08:09:10.5Z'],
      ['1965-11-20 23:59:59.000001+00', '1965-11-20T23:59:59.000001Z'],
      ['infinity', 'infinity'],
      ['-infinity', '-infinity'],
    ]
    for (let i = 0; i < strCases.length; i++) {
      const pair = strCases[i]
      if (pair === undefined) continue
      const [pgText, expected] = pair
      assert.equal(decodeTimestamptzText(pgText, 'string'), expected)
      const bin = encodeTimestamptzBinary(pgText)
      assert.equal(decodeTimestamptzBinary(bin, 'string'), expected)
      assert.equal(strReg.decodeColumn(OID_TIMESTAMPTZ, 0, utf8Enc.encode(pgText)), expected)
      assert.equal(strReg.decodeColumn(OID_TIMESTAMPTZ, 1, bin), expected)
    }
    assert.equal(decodeTimestamptzBinary(binExact, 'string'), '2000-01-01T00:00:00.123456Z')

    // timestamptz[] in string mode across text & binary
    const arrInputs = ['2024-05-01 18:04:56.789123+05:30', null, 'infinity', '-infinity']
    const arrExpected = ['2024-05-01T12:34:56.789123Z', null, 'infinity', '-infinity']
    const arrBin = strReg.encodeParam(arrInputs, OID_TIMESTAMPTZ_ARRAY, true)
    assert.deepEqual(strReg.decodeColumn(OID_TIMESTAMPTZ_ARRAY, 1, arrBin.bytes), arrExpected)
    const arrTxt = utf8Enc.encode('{"2024-05-01 18:04:56.789123+05:30",NULL,infinity,-infinity}')
    assert.deepEqual(strReg.decodeColumn(OID_TIMESTAMPTZ_ARRAY, 0, arrTxt), arrExpected)

    // resolveClientConfig validates timestamptzMode
    assert.equal(resolveClientConfig({ timestamptzMode: 'string' }).timestamptzMode, 'string')
    assert.throws(
      () => resolveClientConfig(JSON.parse('{"timestamptzMode":"invalid"}')),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
  })

  it('inverts PostgreSQL West-positive timezone sign in binary timetz', () => {
    const bufMinus5 = new Uint8Array(12)
    writeI64(bufMinus5, 0, 14n * 3600000000n + 30n * 60000000n) // 14:30:00
    writeI32(bufMinus5, 8, 18000) // +18000s West = UTC-05:00
    assert.equal(decodeTimetzBinary(bufMinus5), '14:30:00-05:00')

    const bufPlus530 = new Uint8Array(12)
    writeI64(bufPlus530, 0, 9n * 3600000000n + 15n * 60000000n + 500000n) // 09:15:00.5
    writeI32(bufPlus530, 8, -19800) // -19800s West = UTC+05:30
    assert.equal(decodeTimetzBinary(bufPlus530), '09:15:00.5+05:30')

    // Round-trip through encoder
    assert.equal(decodeTimetzBinary(encodeTimetzBinary('14:30:00-05:00')), '14:30:00-05:00')
    assert.equal(decodeTimetzBinary(encodeTimetzBinary('09:15:00.5+05:30')), '09:15:00.5+05:30')
    assert.equal(decodeTimetzBinary(encodeTimetzBinary('23:59:59+01:02:03')), '23:59:59+01:02:03')
  })

  it('round-trips date, time, timestamp, and interval (binary & text)', () => {
    for (const d of ['2000-01-01', '1970-01-01', '2024-02-29', '1999-12-31', '-0044-03-15', 'infinity', '-infinity']) {
      assert.equal(decodeDateBinary(encodeDateBinary(d)), d)
    }

    for (const t of ['00:00:00', '12:34:56', '23:59:59.123456', '04:05:06.5', '24:00:00']) {
      assert.equal(decodeTimeBinary(encodeTimeBinary(t)), t)
    }

    for (const ts of [
      '2000-01-01T00:00:00',
      '1999-12-31T23:59:59.999999',
      '2026-11-29T07:13:17.5',
      'infinity',
      '-infinity',
    ]) {
      assert.equal(decodeTimestampBinary(encodeTimestampBinary(ts)), ts)
    }

    const iv1: PgInterval = { months: 14, days: 3, microseconds: 14706123456n }
    assert.deepEqual(decodeIntervalBinary(encodeIntervalBinary(iv1)), iv1)
    assert.deepEqual(decodeIntervalText('1 year 2 mons 3 days 04:05:06.123456'), iv1)
    assert.deepEqual(decodeIntervalText(encodeIntervalText(iv1)), iv1)

    const ivNeg: PgInterval = { months: -2, days: -5, microseconds: -1500000n }
    assert.deepEqual(decodeIntervalBinary(encodeIntervalBinary(ivNeg)), ivNeg)
    assert.deepEqual(decodeIntervalText(encodeIntervalText(ivNeg)), ivNeg)
    assert.deepEqual(decodeIntervalText('-00:00:01.5'), {
      months: 0,
      days: 0,
      microseconds: -1500000n,
    })
    assert.deepEqual(decodeIntervalText('P1Y2M3DT4H5M6.5S'), {
      months: 14,
      days: 3,
      microseconds: 14706500000n,
    })

    // Round-trip temporal OIDs through TypeRegistry
    const reg = new TypeRegistry()
    const dBin = reg.encodeParam('2024-02-29', OID_DATE, true)
    assert.equal(reg.decodeColumn(OID_DATE, 1, dBin.bytes), '2024-02-29')
    const tBin = reg.encodeParam('12:34:56.5', OID_TIME, true)
    assert.equal(reg.decodeColumn(OID_TIME, 1, tBin.bytes), '12:34:56.5')
    const tzBin = reg.encodeParam('14:30:00-05:00', OID_TIMETZ, true)
    assert.equal(reg.decodeColumn(OID_TIMETZ, 1, tzBin.bytes), '14:30:00-05:00')
    const tsBin = reg.encodeParam('2026-11-29T07:13:17.5', OID_TIMESTAMP, true)
    assert.equal(reg.decodeColumn(OID_TIMESTAMP, 1, tsBin.bytes), '2026-11-29T07:13:17.5')
    const tstzDate = new Date('2026-11-29T07:13:17.500Z')
    const tstzBin = reg.encodeParam(tstzDate, OID_TIMESTAMPTZ, true)
    const tstzDecoded = reg.decodeColumn(OID_TIMESTAMPTZ, 1, tstzBin.bytes)
    assert.ok(tstzDecoded instanceof Date)
    assert.equal(tstzDecoded.getTime(), tstzDate.getTime())
    const ivBin = reg.encodeParam(iv1, OID_INTERVAL, true)
    assert.deepEqual(reg.decodeColumn(OID_INTERVAL, 1, ivBin.bytes), iv1)

    // String interval scalar uses text format 0 even when preferBinary=true, and binary array accepts string elements
    const ivStrScalar = reg.encodeParam(pgInterval('1 day 2 hours'), OID_INTERVAL, true)
    assert.equal(ivStrScalar.format, 0)
    assert.ok(ivStrScalar.bytes !== null)
    assert.equal(new TextDecoder().decode(ivStrScalar.bytes), '1 day 2 hours')

    const ivStrArray = reg.encodeParam(
      pgArray(OID_INTERVAL_ARRAY, ['1 day 2 hours']),
      OID_INTERVAL_ARRAY,
      true,
    )
    assert.equal(ivStrArray.format, 1)
    assert.ok(ivStrArray.bytes !== null)
    assert.deepEqual(reg.decodeColumn(OID_INTERVAL_ARRAY, 1, ivStrArray.bytes), [
      { months: 0, days: 1, microseconds: 7200000000n },
    ])
  })

  it('handles bytea ownership, hex text, and legacy octal escape text', () => {
    const reg = new TypeRegistry()
    const raw = new Uint8Array([0, 92, 97, 98, 99, 255])
    const decodedBin = reg.decodeColumn(OID_BYTEA, 1, raw)
    assert.ok(decodedBin instanceof Uint8Array)
    assert.deepEqual(decodedBin, raw)
    // Mutating original buffer must not mutate decoded owned copy
    raw[0] = 42
    assert.equal(decodedBin[0], 0)

    // Hex text format
    assert.deepEqual(decodeByteaText('\\x005c616263ff'), new Uint8Array([0, 92, 97, 98, 99, 255]))
    assert.equal(encodeByteaText(new Uint8Array([0, 92, 255])), '\\x005cff')

    // Legacy octal escape format
    assert.deepEqual(
      decodeByteaText('\\000\\\\abc\\377'),
      new Uint8Array([0, 92, 97, 98, 99, 255]),
    )
  })

  it('handles inet and cidr for IPv4 and RFC 5952 compressed IPv6', () => {
    assert.equal(decodeInetBinary(encodeInetBinary('192.168.1.1', false)), '192.168.1.1')
    assert.equal(decodeInetBinary(encodeInetBinary('192.168.1.0/24', true)), '192.168.1.0/24')
    assert.equal(decodeInetBinary(encodeInetBinary('10.0.0.1/32', true)), '10.0.0.1/32')
    assert.equal(decodeInetBinary(encodeInetBinary('2001:0db8:0000:0000:0000:0000:0000:0001', false)), '2001:db8::1')
    assert.equal(decodeInetBinary(encodeInetBinary('::1', false)), '::1')
    assert.equal(decodeInetBinary(encodeInetBinary('2001:db8::/32', true)), '2001:db8::/32')
    assert.equal(decodeInetBinary(encodeInetBinary('::/0', true)), '::/0')

    const reg = new TypeRegistry()
    const cidrEnc = reg.encodeParam('10.0.0.0/8', OID_CIDR, true)
    assert.equal(reg.decodeColumn(OID_CIDR, 1, cidrEnc.bytes), '10.0.0.0/8')
    const inetEnc = reg.encodeParam('::1', OID_INET, true)
    assert.equal(reg.decodeColumn(OID_INET, 1, inetEnc.bytes), '::1')
  })
})

describe('Binary arrays and character-scanner text array lexer', () => {
  it('decodes and encodes 0D, 1D, and 2D binary arrays with NULLs and non-1 lbound', () => {
    const decoder = new TextDecoder()

    // 0D empty array
    const emptyBin = encodeArrayBinary([], OID_INT4, encodeInt4Binary)
    assert.deepEqual(
      decodeArrayBinary(emptyBin, decoder, (b) => {
        const reg = new TypeRegistry()
        return reg.decodeColumn(OID_INT4, 1, b)
      }),
      [],
    )

    // 1D with NULL
    const reg = new TypeRegistry()
    const enc1d = reg.encodeParam([10, null, -20], OID_INT4_ARRAY, true)
    assert.deepEqual(reg.decodeColumn(OID_INT4_ARRAY, 1, enc1d.bytes), [10, null, -20])

    // 2D with NULL
    const enc2d = reg.encodeParam(
      [
        [1, null],
        [3, 4],
      ],
      OID_INT4_ARRAY,
      true,
    )
    assert.deepEqual(reg.decodeColumn(OID_INT4_ARRAY, 1, enc2d.bytes), [
      [1, null],
      [3, 4],
    ])

    // Hand-crafted binary array with non-1 lbound (-5) and hasNull=1
    const manual = new Uint8Array(12 + 8 + 4 + 4 + 4)
    writeI32(manual, 0, 1) // ndim = 1
    writeI32(manual, 4, 1) // hasNull = 1
    writeI32(manual, 8, OID_INT4)
    writeI32(manual, 12, 2) // dim = 2
    writeI32(manual, 16, -5) // lbound = -5
    writeI32(manual, 20, -1) // elem 0 = NULL
    writeI32(manual, 24, 4) // elem 1 len = 4
    writeI32(manual, 28, 77) // elem 1 val = 77
    assert.deepEqual(reg.decodeColumn(OID_INT4_ARRAY, 1, manual), [null, 77])
  })

  it('parses text arrays with dimension bounds, NULL vs "NULL", escapes, and empty strings', () => {
    const id = (s: string) => s
    assert.deepEqual(parseTextArray('{}', id), [])
    assert.deepEqual(parseTextArray('[1:2]={a,b}', id), ['a', 'b'])
    assert.deepEqual(parseTextArray('[-1:0][1:2]={{1,2},{3,4}}', (s) => Number(s)), [
      [1, 2],
      [3, 4],
    ])
    assert.deepEqual(parseTextArray('{NULL,"NULL",null,"", "a,b","c\\"d","e\\\\f"}'.replace(', "a,b"', ',"a,b"'), id), [
      null,
      'NULL',
      null,
      '',
      'a,b',
      'c"d',
      'e\\f',
    ])

    // Round-trip formatTextArray -> parseTextArray
    const tricky: readonly PgParam[] = [null, 'NULL', '', 'plain', 'has space', 'a,b', 'q"u\\o{t}e']
    const formatted = formatTextArray(tricky, (x) => String(x))
    assert.deepEqual(parseTextArray(formatted, id), tricky)

    // Rejects malformed arrays
    for (const bad of ['', '{1,2', '{1,2}junk', '{"unterminated}', '{1,,2}', '[1:2]{a,b}']) {
      assert.throws(
        () => parseTextArray(bad, id),
        (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
      )
    }
  })
})

describe('TypeRegistry custom OIDs, parameter inference, and fallbacks', () => {
  it('supports custom OID registration, named OIDs, unknown OID text fallback, and binary errors', () => {
    const reg = new TypeRegistry()
    const customOid = 90001
    reg.registerNamedOid('my_status', customOid)
    assert.equal(reg.resolveOidByName('my_status'), customOid)

    // Unknown OID in text mode falls back to raw UTF-8 string
    const rawUtf8 = new TextEncoder().encode('active')
    assert.equal(reg.decodeColumn(customOid, 0, rawUtf8), 'active')
    assert.equal(reg.hasBinaryDecoder(customOid), false)
    assert.throws(
      () => reg.decodeColumn(customOid, 1, rawUtf8),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
    )

    // Register custom codec
    reg.register({
      oid: customOid,
      decodeText: (s) => `status:${s}`,
      encodeText: (v) => String(v),
    })
    assert.equal(reg.decodeColumn(customOid, 0, rawUtf8), 'status:active')

    // Parameter OID inference
    assert.equal(reg.inferParamOid(null), 0)
    assert.equal(reg.inferParamOid(42), 0)
    assert.equal(reg.inferParamOid('hello'), 0)
    assert.equal(reg.inferParamOid(new Uint8Array([1, 2])), OID_BYTEA)
    assert.equal(reg.inferParamOid(pgInt4(7)), OID_INT4)
    assert.equal(reg.inferParamOid(pgCustom(customOid, 'ok')), customOid)

    // Null and NUL-byte handling
    assert.deepEqual(reg.encodeParam(null, OID_TEXT, true), { format: 0, bytes: null })
    assert.deepEqual(reg.encodeParam(pgInt4(null), 0, true), { format: 0, bytes: null })
    assert.throws(
      () => reg.encodeParam('bad\0text', OID_TEXT, false),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
    )
  })

  it('tracks registry version, respects customOids override on built-ins, and returns owned bytea copies in-place', () => {
    const reg = new TypeRegistry()
    assert.equal(reg.version, 0)

    const buf = new Uint8Array([0xaa, 0xbb, 0, 0, 0, 42, 0x11, 0x22, 0x33, 0xcc])
    const int4Codec = reg.getCodec(OID_INT4)
    assert.equal(reg.decodeCellInPlace(OID_INT4, 1, int4Codec, buf, 2, 4), 42)

    // Built-in bytea in-place returns an owned copy isolated from backing buffer mutations
    const byteaCodec = reg.getCodec(OID_BYTEA)
    const owned = reg.decodeCellInPlace(OID_BYTEA, 1, byteaCodec, buf, 6, 3)
    assert.ok(owned instanceof Uint8Array)
    assert.deepEqual(owned, new Uint8Array([0x11, 0x22, 0x33]))
    buf[6] = 0xff
    assert.equal(owned[0], 0x11)

    // Registering a custom override for a built-in OID bumps version and bypasses fast-path switch
    let capturedBytes: Uint8Array | undefined = undefined
    reg.register({
      oid: OID_INT4,
      decodeText: (s) => `custom-text:${s}`,
      decodeBinary: (b) => {
        capturedBytes = b
        return `custom-bin:${b.length}`
      },
    })
    assert.equal(reg.version, 1)

    const fields: readonly PgFieldDescription[] = [
      {
        name: 'n',
        tableOid: 0,
        columnAttr: 1,
        typeOid: OID_INT4,
        typeSize: 4,
        typeModifier: -1,
        format: 1,
      },
    ]
    const resolved = reg.resolveColumnCodecs(fields)
    const out = reg.decodeCellInPlace(OID_INT4, 1, resolved[0], buf, 2, 4)
    assert.equal(out, 'custom-bin:4')
    assert.ok(capturedBytes !== undefined)
    // Custom binary codec received an owned copy
    buf[5] = 99
    assert.equal(capturedBytes[3], 42)
  })
})
