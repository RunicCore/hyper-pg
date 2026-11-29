import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  OID_INT4_ARRAY,
  OID_TEXT_ARRAY,
  OID_UUID_ARRAY,
  PG_ERR_CLOSED,
  PG_ERR_QUERY_CANCELED,
  PG_ERR_QUERY_TIMEOUT,
  PG_ERR_TLS_FAILED,
  PgClient,
  PgConnectionError,
  PgDatabaseError,
  PgListener,
  PgPool,
  PgTimeoutError,
  copyIn,
  copyOut,
  parseConnectionUrl,
  pgArray,
  pgBool,
  pgBytea,
  pgDate,
  pgFloat4,
  pgFloat8,
  pgInt2,
  pgInt4,
  pgInt8,
  pgInterval,
  pgJson,
  pgJsonb,
  pgNumeric,
  pgText,
  pgTimestamp,
  pgTimestamptz,
  pgUuid,
  runTransaction,
} from '../../src/index.ts'
import type { PgInterval, PgParam, PgTransaction, PgValue, PipelineItem } from '../../src/index.ts'

const PG_URL = process.env['PG_URL']
const PG_TLS_URL = process.env['PG_TLS_URL']
const PG_TLS_CA = process.env['PG_TLS_CA']
const PG_TLS_CERT = process.env['PG_TLS_CERT']
const PG_TLS_KEY = process.env['PG_TLS_KEY']
const PG_UNIX_DIR = process.env['PG_UNIX_DIR']
const PG_MD5_URL = process.env['PG_MD5_URL']
const PGBOUNCER_URL = process.env['PGBOUNCER_URL']

function getTcpHostPort(url: string): { readonly host: string; readonly port: number } {
  const parsed = parseConnectionUrl(url)
  const first = parsed.hosts[0]
  if (first !== undefined && first.kind === 'tcp') {
    return { host: first.host, port: first.port }
  }
  return { host: '127.0.0.1', port: 15432 }
}

function isPgIntervalValue(v: PgValue | undefined): v is PgInterval {
  return (
    typeof v === 'object' &&
    v !== null &&
    !(v instanceof Uint8Array) &&
    !(v instanceof Date) &&
    !Array.isArray(v) &&
    'months' in v &&
    'days' in v &&
    'microseconds' in v
  )
}

// ---------------------------------------------------------------------------
// 1. Plain TCP, Unix Socket, MD5, TLS/mTLS, SCRAM-SHA-256-PLUS, PG 17 ALPN
// ---------------------------------------------------------------------------

describe('PostgreSQL 17 transport, TLS/mTLS, ALPN & authentication', () => {
  it('connects over plain TCP with SCRAM-SHA-256 (sslmode=disable)', async (t) => {
    if (PG_URL === undefined) {
      t.skip('PG_URL not set')
      return
    }
    const client = await PgClient.connect({ url: PG_URL })
    try {
      const res = await client.query('SELECT current_user AS u, current_database() AS d, 1 + 1 AS n')
      assert.equal(res.rows[0]?.get('u'), 'postgres')
      assert.equal(res.rows[0]?.get('d'), 'hyperpg_test')
      assert.equal(res.rows[0]?.get('n'), 2)
      assert.equal(client.getParameterStatus('client_encoding'), 'UTF8')
    } finally {
      await client.close()
    }
  })

  it('connects over Unix domain socket and rejects sslmode=require (1003)', async (t) => {
    if (PG_UNIX_DIR === undefined) {
      t.skip('PG_UNIX_DIR not set')
      return
    }
    const socketPath = join(PG_UNIX_DIR, '.s.PGSQL.5432')

    assert.throws(
      () =>
        new PgClient({
          host: socketPath,
          user: 'postgres',
          database: 'hyperpg_test',
          ssl: { mode: 'require' },
        }),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_TLS_FAILED,
    )

    const client = await PgClient.connect({
      host: socketPath,
      user: 'postgres',
      database: 'hyperpg_test',
      ssl: { mode: 'disable' },
    })
    try {
      const res = await client.query('SELECT 42 AS answer')
      assert.equal(res.rows[0]?.get('answer'), 42)
    } finally {
      await client.close()
    }
  })

  it('authenticates via MD5 password (pgmd5 user)', async (t) => {
    if (PG_MD5_URL === undefined) {
      t.skip('PG_MD5_URL not set')
      return
    }
    const client = await PgClient.connect({ url: PG_MD5_URL })
    try {
      const res = await client.query('SELECT current_user AS u')
      assert.equal(res.rows[0]?.get('u'), 'pgmd5')
    } finally {
      await client.close()
    }
  })

  it('supports STARTTLS (require, verify-ca, verify-full), SCRAM-SHA-256-PLUS, and PG 17 direct ALPN', async (t) => {
    if (PG_TLS_URL === undefined || PG_TLS_CA === undefined) {
      t.skip('PG_TLS_URL or PG_TLS_CA not set')
      return
    }
    const ca = readFileSync(PG_TLS_CA, 'utf8')
    const { host, port } = getTcpHostPort(PG_TLS_URL)

    // STARTTLS sslmode=require + SCRAM-SHA-256-PLUS channelBinding=require
    const cRequire = await PgClient.connect({
      url: PG_TLS_URL,
      channelBinding: 'require',
    })
    try {
      const r = await cRequire.query('SELECT 1 AS ok')
      assert.equal(r.rows[0]?.get('ok'), 1)
    } finally {
      await cRequire.close()
    }

    // STARTTLS verify-ca
    const cVerifyCa = await PgClient.connect({
      host,
      port,
      user: 'postgres',
      password: 'hyperpg_secret',
      database: 'hyperpg_test',
      ssl: { mode: 'verify-ca', ca },
      channelBinding: 'require',
    })
    try {
      const r = await cVerifyCa.query('SELECT 2 AS ok')
      assert.equal(r.rows[0]?.get('ok'), 2)
    } finally {
      await cVerifyCa.close()
    }

    // STARTTLS verify-full with servername='localhost'
    const cVerifyFull = await PgClient.connect({
      host,
      port,
      user: 'postgres',
      password: 'hyperpg_secret',
      database: 'hyperpg_test',
      ssl: { mode: 'verify-full', ca, servername: 'localhost' },
      channelBinding: 'require',
    })
    try {
      const r = await cVerifyFull.query('SELECT 3 AS ok')
      assert.equal(r.rows[0]?.get('ok'), 3)
    } finally {
      await cVerifyFull.close()
    }

    // PG 17 Direct TLS with ALPN ('postgresql')
    const cDirectAlpn = await PgClient.connect({
      host,
      port,
      user: 'postgres',
      password: 'hyperpg_secret',
      database: 'hyperpg_test',
      ssl: { mode: 'verify-full', negotiation: 'direct', ca, servername: 'localhost' },
      channelBinding: 'require',
    })
    try {
      const r = await cDirectAlpn.query('SELECT 4 AS ok')
      assert.equal(r.rows[0]?.get('ok'), 4)
    } finally {
      await cDirectAlpn.close()
    }
  })

  it('authenticates via mTLS client certificate (pgmtls user)', async (t) => {
    if (
      PG_TLS_URL === undefined ||
      PG_TLS_CA === undefined ||
      PG_TLS_CERT === undefined ||
      PG_TLS_KEY === undefined
    ) {
      t.skip('PG_TLS_URL/CA/CERT/KEY not set')
      return
    }
    const ca = readFileSync(PG_TLS_CA, 'utf8')
    const cert = readFileSync(PG_TLS_CERT, 'utf8')
    const key = readFileSync(PG_TLS_KEY, 'utf8')
    const { host, port } = getTcpHostPort(PG_TLS_URL)

    const client = await PgClient.connect({
      host,
      port,
      user: 'pgmtls',
      database: 'hyperpg_test',
      ssl: { mode: 'verify-full', ca, cert, key, servername: 'localhost' },
    })
    try {
      const r = await client.query('SELECT current_user AS u')
      assert.equal(r.rows[0]?.get('u'), 'pgmtls')
    } finally {
      await client.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 2. Full Binary + Text OID Type Round-Trips & Custom Enum Registration
// ---------------------------------------------------------------------------

describe('PostgreSQL 17 binary + text OID codecs (cache miss text -> cache hit binary)', () => {
  it('round-trips all built-in scalar, temporal, network, and array types in text and binary modes', async (t) => {
    if (PG_URL === undefined) {
      t.skip('PG_URL not set')
      return
    }
    const client = await PgClient.connect({ url: PG_URL })
    try {
      const sql = `
        SELECT
          $1::bool AS b_val,
          $2::int2 AS i2_val,
          $3::int4 AS i4_val,
          $4::oid AS oid_val,
          $5::int8 AS i8_pos,
          $6::int8 AS i8_neg,
          $7::float4 AS f4_val,
          $8::float8 AS f8_val,
          'NaN'::float8 AS f8_nan,
          'Infinity'::float8 AS f8_inf,
          '-Infinity'::float8 AS f8_ninf,
          $9::numeric AS num_huge,
          $10::numeric AS num_neg,
          'NaN'::numeric AS num_nan,
          'Infinity'::numeric AS num_inf,
          '-Infinity'::numeric AS num_ninf,
          $11::text AS txt_val,
          $12::varchar AS vchar_val,
          $13::uuid AS uuid_val,
          $14::bytea AS bytea_val,
          $15::json AS json_val,
          $16::jsonb AS jsonb_val,
          $17::date AS date_val,
          'infinity'::date AS date_inf,
          '-infinity'::date AS date_ninf,
          '14:30:00'::time AS time_val,
          '14:30:00-05:30'::timetz AS timetz_west,
          '09:15:00+05:30'::timetz AS timetz_east,
          $18::timestamp AS ts_val,
          $19::timestamptz AS tstz_val,
          'infinity'::timestamptz AS tstz_inf,
          '-infinity'::timestamptz AS tstz_ninf,
          $20::interval AS iv_val,
          '192.168.1.42'::inet AS inet_v4,
          '2001:db8::/32'::cidr AS cidr_v6,
          $21::int4[] AS arr_i4,
          $22::text[] AS arr_txt,
          ARRAY[[1, 2], [3, 4]]::int4[][] AS arr_2d,
          $23::uuid[] AS arr_uuid
      `

      const hugeNum = '123456789012345678901234567890.0987654321'
      const uuid1 = '550e8400-e29b-41d4-a716-446655440000'
      const uuid2 = '6ba7b810-9dad-11d1-80b4-00c04fd430c8'
      const rawBytes = new Uint8Array([0, 1, 92, 127, 255])
      const tsDate = new Date('2026-11-29T07:13:17.500Z')
      const iv: PgInterval = { months: 14, days: 3, microseconds: 14706500000n }
      const params: readonly PgParam[] = [
        pgBool(true),
        pgInt2(-32000),
        pgInt4(2147483647),
        4294967295,
        pgInt8(9007199254740993n),
        pgInt8(-9007199254740993n),
        pgFloat4(1.5),
        pgFloat8(3.141592653589793),
        pgNumeric(hugeNum),
        pgNumeric('-0.0005'),
        pgText('hello hyper-pg'),
        'varchar-val',
        pgUuid(uuid1),
        pgBytea(rawBytes),
        pgJson('{"a":1}'),
        pgJsonb('{"b":2}'),
        pgDate('2024-02-29'),
        pgTimestamp('2026-11-29T07:13:17.5'),
        pgTimestamptz(tsDate),
        pgInterval(iv),
        pgArray(OID_INT4_ARRAY, [1, null, -3]),
        pgArray(OID_TEXT_ARRAY, [null, 'NULL', 'a,b', 'q"u\\o']),
        pgArray(OID_UUID_ARRAY, [uuid1, null, uuid2]),
      ]

      // Run 1 = cache miss (text format), Run 2 = cache hit (binary format)
      for (let run = 0; run < 2; run++) {
        const res = await client.query(sql, params)
        const row = res.rows[0]
        assert.ok(row !== undefined)

        assert.equal(row.get('b_val'), true)
        assert.equal(row.get('i2_val'), -32000)
        assert.equal(row.get('i4_val'), 2147483647)
        assert.equal(row.get('oid_val'), 4294967295)
        assert.equal(row.get('i8_pos'), 9007199254740993n)
        assert.equal(row.get('i8_neg'), -9007199254740993n)
        assert.equal(row.get('f4_val'), 1.5)
        assert.equal(row.get('f8_val'), 3.141592653589793)
        assert.ok(Number.isNaN(row.get('f8_nan')))
        assert.equal(row.get('f8_inf'), Number.POSITIVE_INFINITY)
        assert.equal(row.get('f8_ninf'), Number.NEGATIVE_INFINITY)
        assert.equal(row.get('num_huge'), hugeNum)
        assert.equal(row.get('num_neg'), '-0.0005')
        assert.equal(row.get('num_nan'), 'NaN')
        assert.equal(row.get('num_inf'), 'Infinity')
        assert.equal(row.get('num_ninf'), '-Infinity')
        assert.equal(row.get('txt_val'), 'hello hyper-pg')
        assert.equal(row.get('vchar_val'), 'varchar-val')
        assert.equal(row.get('uuid_val'), uuid1)
        assert.deepEqual(row.get('bytea_val'), rawBytes)
        assert.equal(row.get('json_val'), '{"a":1}')
        assert.equal(row.get('jsonb_val'), '{"b": 2}')
        assert.equal(row.get('date_val'), '2024-02-29')
        assert.equal(row.get('date_inf'), 'infinity')
        assert.equal(row.get('date_ninf'), '-infinity')
        assert.equal(row.get('time_val'), '14:30:00')
        assert.equal(row.get('timetz_west'), '14:30:00-05:30')
        assert.equal(row.get('timetz_east'), '09:15:00+05:30')
        const tsVal = row.get('ts_val')
        assert.ok(typeof tsVal === 'string')
        assert.ok(tsVal.startsWith('2026-11-29') && tsVal.includes('07:13:17.5'))
        const tstzVal = row.get('tstz_val')
        assert.ok(tstzVal instanceof Date)
        assert.equal(tstzVal.getTime(), tsDate.getTime())
        assert.equal(row.get('tstz_inf'), 'infinity')
        assert.equal(row.get('tstz_ninf'), '-infinity')
        const ivVal = row.get('iv_val')
        assert.ok(isPgIntervalValue(ivVal))
        assert.deepEqual(ivVal, iv)
        assert.equal(row.get('inet_v4'), '192.168.1.42')
        assert.equal(row.get('cidr_v6'), '2001:db8::/32')
        assert.deepEqual(row.get('arr_i4'), [1, null, -3])
        assert.deepEqual(row.get('arr_txt'), [null, 'NULL', 'a,b', 'q"u\\o'])
        assert.deepEqual(row.get('arr_2d'), [
          [1, 2],
          [3, 4],
        ])
        assert.deepEqual(row.get('arr_uuid'), [uuid1, null, uuid2])
      }

      // Custom enum 'mood' via registerTypes
      await client.registerTypes(['mood'])
      const moodOid = client.registry.resolveOidByName('mood')
      assert.ok(moodOid !== undefined && moodOid > 0)
      const moodRes1 = await client.query("SELECT 'happy'::mood AS m")
      const moodRes2 = await client.query("SELECT 'happy'::mood AS m")
      assert.equal(moodRes1.rows[0]?.get('m'), 'happy')
      assert.equal(moodRes2.rows[0]?.get('m'), 'happy')
    } finally {
      await client.close()
    }
  })

  it('supports timestamptzMode: "micros" with microsecond precision in text and binary modes', async (t) => {
    if (PG_URL === undefined) {
      t.skip('PG_URL not set')
      return
    }
    const client = await PgClient.connect({ url: PG_URL, timestamptzMode: 'micros' })
    try {
      const expectedUs = BigInt(Date.parse('2026-11-29T07:13:17.000Z')) * 1000n + 123456n
      const q = "SELECT '2026-11-29T07:13:17.123456Z'::timestamptz AS ts, 'infinity'::timestamptz AS inf"
      const r1 = await client.query(q)
      const r2 = await client.query(q)
      assert.equal(r1.rows[0]?.get('ts'), expectedUs)
      assert.equal(r2.rows[0]?.get('ts'), expectedUs)
      assert.equal(r1.rows[0]?.get('inf'), 'infinity')
      assert.equal(r2.rows[0]?.get('inf'), 'infinity')
    } finally {
      await client.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 3. Extended Query, Cached-Plan Invalidation (0A000), Pipeline, prepare(), simple()
// ---------------------------------------------------------------------------

describe('PostgreSQL 17 cached-plan retry, pipelining, prepare(), and simple()', () => {
  it('auto-retries on real PG 0A000 RevalidateCachedQuery after ALTER TABLE column type change', async (t) => {
    if (PG_URL === undefined) {
      t.skip('PG_URL not set')
      return
    }
    const client = await PgClient.connect({ url: PG_URL })
    const tableName = `t8_plan_inval_${Date.now()}`
    try {
      await client.simple(
        `CREATE TABLE ${tableName} (id int PRIMARY KEY, val int4); INSERT INTO ${tableName} VALUES (1, 100);`,
      )
      const selectSql = `SELECT * FROM ${tableName} WHERE id = $1`
      // Miss + Hit to warm cached plan
      const r1 = await client.query(selectSql, [1])
      const r2 = await client.query(selectSql, [1])
      assert.equal(r1.rows[0]?.get('val'), 100)
      assert.equal(r2.rows[0]?.get('val'), 100)

      // Alter column type -> triggers real 0A000 RevalidateCachedQuery on next cached execute
      await client.simple(`ALTER TABLE ${tableName} ALTER COLUMN val TYPE text USING val::text`)

      const r3 = await client.query(selectSql, [1])
      assert.equal(r3.rows[0]?.get('val'), '100')
    } finally {
      try {
        await client.simple(`DROP TABLE IF EXISTS ${tableName}`)
      } catch {
        // Ignore cleanup errors
      }
      await client.close()
    }
  })

  it('executes 200-item pipeline without deadlock and recovers from mid-pipeline errors', async (t) => {
    if (PG_URL === undefined) {
      t.skip('PG_URL not set')
      return
    }
    const client = await PgClient.connect({ url: PG_URL })
    try {
      const items: PipelineItem[] = []
      for (let i = 1; i <= 200; i++) {
        items.push({ sql: 'SELECT $1::int4 * 2 AS doubled', params: [i] })
      }
      const results = await client.pipeline(items)
      assert.equal(results.length, 200)
      for (let i = 0; i < 200; i++) {
        const item = results[i]
        assert.ok(item !== undefined && item.kind === 'ok')
        assert.equal(item.result.rows[0]?.get('doubled'), (i + 1) * 2)
      }

      // [ok, err, aborted] recovery
      const mixed = await client.pipeline([
        { sql: 'SELECT 10 AS v' },
        { sql: 'SELECT 1 / 0 AS boom' },
        { sql: 'SELECT 20 AS v' },
      ])
      assert.equal(mixed.length, 3)
      assert.equal(mixed[0]?.kind, 'ok')
      assert.equal(mixed[1]?.kind, 'err')
      if (mixed[1]?.kind === 'err') {
        assert.ok(mixed[1].error instanceof PgDatabaseError)
        assert.equal(mixed[1].error.sqlState, '22012')
      }
      assert.equal(mixed[2]?.kind, 'aborted')

      // Connection remains completely healthy afterward
      const after = await client.query('SELECT 77 AS ok')
      assert.equal(after.rows[0]?.get('ok'), 77)
    } finally {
      await client.close()
    }
  })

  it('supports explicit prepare() and multi-statement simple()', async (t) => {
    if (PG_URL === undefined) {
      t.skip('PG_URL not set')
      return
    }
    const client = await PgClient.connect({ url: PG_URL })
    try {
      const stmt = await client.prepare('SELECT $1::int4 + 10 AS sum')
      const r1 = await stmt.execute([5])
      const r2 = await stmt.execute([32])
      assert.equal(r1.rows[0]?.get('sum'), 15)
      assert.equal(r2.rows[0]?.get('sum'), 42)
      await stmt.close()

      await assert.rejects(
        () => stmt.execute([1]),
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_CLOSED,
      )

      const simpleRes = await client.simple('SELECT 1 AS a; SELECT 2 AS b;')
      assert.equal(simpleRes.length, 2)
      assert.equal(simpleRes[0]?.rows[0]?.get('a'), 1)
      assert.equal(simpleRes[1]?.rows[0]?.get('b'), 2)
    } finally {
      await client.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 4. Transactions, Savepoints, Handle Invalidation & 40001 Retry
// ---------------------------------------------------------------------------

describe('PostgreSQL 17 transactions, savepoints, invalidation & 40001 retry', () => {
  it('commits, rolls back, invalidates leaked tx handles (1005), and supports nested savepoints', async (t) => {
    if (PG_URL === undefined) {
      t.skip('PG_URL not set')
      return
    }
    const pool = new PgPool({ url: PG_URL, max: 4 })
    const tableName = `t8_tx_${Date.now()}`
    try {
      await pool.simple(`CREATE TABLE ${tableName} (id int PRIMARY KEY, label text)`)

      const leakedHolder: { tx: PgTransaction | undefined } = { tx: undefined }
      await pool.transaction(async (tx) => {
        leakedHolder.tx = tx
        await tx.query(`INSERT INTO ${tableName} VALUES (1, 'outer')`)
        await tx.savepoint(async (sp1) => {
          await sp1.query(`INSERT INTO ${tableName} VALUES (2, 'sp1-ok')`)
        })
        await assert.rejects(
          () =>
            tx.savepoint(async (sp2) => {
              await sp2.query(`INSERT INTO ${tableName} VALUES (3, 'sp2-rollback')`)
              throw new Error('force savepoint rollback')
            }),
          /force savepoint rollback/,
        )
      })

      const capturedTx = leakedHolder.tx
      assert.ok(capturedTx !== undefined)
      await assert.rejects(
        () => capturedTx.query('SELECT 1'),
        (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_CLOSED,
      )

      const rows = await pool.query(`SELECT id, label FROM ${tableName} ORDER BY id`)
      assert.equal(rows.rows.length, 2)
      assert.equal(rows.rows[0]?.get('label'), 'outer')
      assert.equal(rows.rows[1]?.get('label'), 'sp1-ok')

      // Full rollback on throw
      await assert.rejects(
        () =>
          pool.transaction(async (tx) => {
            await tx.query(`INSERT INTO ${tableName} VALUES (4, 'rolled-back')`)
            throw new Error('abort tx')
          }),
        /abort tx/,
      )
      const countRes = await pool.query(`SELECT count(*)::int4 AS c FROM ${tableName}`)
      assert.equal(countRes.rows[0]?.get('c'), 2)
    } finally {
      try {
        await pool.simple(`DROP TABLE IF EXISTS ${tableName}`)
      } catch {
        // Ignore cleanup errors
      }
      await pool.close()
    }
  })

  it('retries real concurrent SERIALIZABLE 40001 write-skew conflict via transactionWithRetry()', async (t) => {
    if (PG_URL === undefined) {
      t.skip('PG_URL not set')
      return
    }
    const pool = new PgPool({ url: PG_URL, max: 4 })
    const tableName = `t8_ssi_${Date.now()}`
    try {
      await pool.simple(
        `CREATE TABLE ${tableName} (id serial PRIMARY KEY, grp int NOT NULL, val int NOT NULL);
         INSERT INTO ${tableName} (grp, val) VALUES (1, 10), (2, 20);`,
      )

      let arrivedAtBarrier = 0
      const barrierResolvers: (() => void)[] = []
      const waitBarrier = (): Promise<void> => {
        arrivedAtBarrier += 1
        if (arrivedAtBarrier >= 2) {
          for (let i = 0; i < barrierResolvers.length; i++) {
            const fn = barrierResolvers[i]
            if (fn !== undefined) fn()
          }
          return Promise.resolve()
        }
        return new Promise<void>((resolve) => {
          barrierResolvers.push(resolve)
        })
      }

      let attemptsA = 0
      let attemptsB = 0

      const txA = pool.transactionWithRetry(
        async (tx) => {
          attemptsA += 1
          const sumRes = await tx.query(
            `SELECT coalesce(sum(val), 0)::int4 AS s FROM ${tableName} WHERE grp = 1`,
          )
          const sumVal = sumRes.rows[0]?.get('s')
          if (attemptsA === 1) {
            await waitBarrier()
          }
          await tx.query(`INSERT INTO ${tableName} (grp, val) VALUES (2, $1)`, [
            typeof sumVal === 'number' ? sumVal : 0,
          ])
          return attemptsA
        },
        { isolationLevel: 'serializable', maxAttempts: 5, baseDelayMs: 10 },
      )

      const txB = pool.transactionWithRetry(
        async (tx) => {
          attemptsB += 1
          const sumRes = await tx.query(
            `SELECT coalesce(sum(val), 0)::int4 AS s FROM ${tableName} WHERE grp = 2`,
          )
          const sumVal = sumRes.rows[0]?.get('s')
          if (attemptsB === 1) {
            await waitBarrier()
          }
          await tx.query(`INSERT INTO ${tableName} (grp, val) VALUES (1, $1)`, [
            typeof sumVal === 'number' ? sumVal : 0,
          ])
          return attemptsB
        },
        { isolationLevel: 'serializable', maxAttempts: 5, baseDelayMs: 10 },
      )

      await Promise.all([txA, txB])
      assert.ok(attemptsA + attemptsB >= 3, 'Expected at least one 40001 serialization retry')

      const totalRes = await pool.query(`SELECT count(*)::int4 AS c FROM ${tableName}`)
      assert.equal(totalRes.rows[0]?.get('c'), 4)
    } finally {
      try {
        await pool.simple(`DROP TABLE IF EXISTS ${tableName}`)
      } catch {
        // Ignore cleanup errors
      }
      await pool.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 5. Out-of-Band CancelRequest (AbortSignal & queryTimeoutMs)
// ---------------------------------------------------------------------------

describe('PostgreSQL 17 out-of-band CancelRequest', () => {
  it('cancels pg_sleep via AbortSignal (3004) and queryTimeoutMs (3002) while keeping connection healthy', async (t) => {
    if (PG_URL === undefined) {
      t.skip('PG_URL not set')
      return
    }
    const client = await PgClient.connect({ url: PG_URL })
    try {
      const ac = new AbortController()
      const timer = setTimeout(() => ac.abort(), 100)
      try {
        await assert.rejects(
          () => client.query('SELECT pg_sleep(10)', [], { signal: ac.signal }),
          (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_CANCELED,
        )
      } finally {
        clearTimeout(timer)
      }

      // Same connection must stay healthy
      const afterAbort = await client.query('SELECT 111 AS ok')
      assert.equal(afterAbort.rows[0]?.get('ok'), 111)

      // queryTimeoutMs -> 3002
      await assert.rejects(
        () => client.query('SELECT pg_sleep(10)', [], { timeoutMs: 100 }),
        (err: unknown) => err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_TIMEOUT,
      )

      const afterTimeout = await client.query('SELECT 222 AS ok')
      assert.equal(afterTimeout.rows[0]?.get('ok'), 222)
    } finally {
      await client.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 6. Named Portal PgCursor
// ---------------------------------------------------------------------------

describe('PostgreSQL 17 named portal PgCursor', () => {
  it('streams 1000 rows in batches of 100, supports early break, and recovers on mid-cursor error', async (t) => {
    if (PG_URL === undefined) {
      t.skip('PG_URL not set')
      return
    }
    const client = await PgClient.connect({ url: PG_URL })
    try {
      // 1. Stream all 1000 rows
      await runTransaction(client, async (tx) => {
        const cursor = await tx.cursor('SELECT g FROM generate_series(1, 1000) AS g', [], {
          batchSize: 100,
        })
        let total = 0
        let batches = 0
        for await (const batch of cursor) {
          batches += 1
          total += batch.length
        }
        assert.equal(total, 1000)
        assert.ok(batches >= 10)

        // 2. Early break after 2 batches -> portal closes cleanly and tx stays usable
        const cursor2 = await tx.cursor('SELECT g FROM generate_series(1, 1000) AS g', [], {
          batchSize: 100,
        })
        let seenBatches = 0
        for await (const _batch of cursor2) {
          seenBatches += 1
          if (seenBatches === 2) {
            break
          }
        }
        const check = await tx.query('SELECT 99 AS ok')
        assert.equal(check.rows[0]?.get('ok'), 99)
      })

      // 3. Error inside cursor -> Sync-only recovery without hang
      await assert.rejects(
        () =>
          runTransaction(client, async (tx) => {
            const cursor = await tx.cursor(
              'SELECT 1 / (CASE WHEN g = 150 THEN 0 ELSE 1 END) AS x FROM generate_series(1, 300) AS g',
              [],
              { batchSize: 100 },
            )
            for await (const _batch of cursor) {
              // Consume until division by zero in batch 2
            }
          }),
        (err: unknown) => err instanceof PgDatabaseError && err.sqlState === '22012',
      )

      const healthy = await client.query('SELECT 333 AS ok')
      assert.equal(healthy.rows[0]?.get('ok'), 333)
    } finally {
      await client.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 7. COPY IN & COPY OUT
// ---------------------------------------------------------------------------

describe('PostgreSQL 17 COPY IN and COPY OUT', () => {
  it('streams 5000 rows via copyIn, handles mid-COPY errors, and supports copyOut + early break', async (t) => {
    if (PG_URL === undefined) {
      t.skip('PG_URL not set')
      return
    }
    const client = await PgClient.connect({ url: PG_URL })
    const tableName = `t8_copy_${Date.now()}`
    const enc = new TextEncoder()
    const dec = new TextDecoder()

    try {
      await client.simple(`CREATE TABLE ${tableName} (id int4 NOT NULL, label text NOT NULL)`)

      async function* generateRows(): AsyncIterableIterator<Uint8Array> {
        let chunk = ''
        for (let i = 1; i <= 5000; i++) {
          chunk += `${i},row_${i}\n`
          if (i % 500 === 0) {
            yield enc.encode(chunk)
            chunk = ''
          }
        }
        if (chunk.length > 0) {
          yield enc.encode(chunk)
        }
      }

      const inRes = await copyIn(client, `COPY ${tableName} (id, label) FROM STDIN WITH (FORMAT csv)`, generateRows())
      assert.equal(inRes.rowCount, 5000)

      const verifyRes = await client.query(
        `SELECT count(*)::int4 AS c, min(id)::int4 AS mn, max(id)::int4 AS mx FROM ${tableName}`,
      )
      assert.equal(verifyRes.rows[0]?.get('c'), 5000)
      assert.equal(verifyRes.rows[0]?.get('mn'), 1)
      assert.equal(verifyRes.rows[0]?.get('mx'), 5000)

      // Mid-COPY malformed CSV error
      await assert.rejects(
        () =>
          copyIn(client, `COPY ${tableName} (id, label) FROM STDIN WITH (FORMAT csv)`, [
            enc.encode('not_an_integer,bad\n'),
          ]),
        (err: unknown) => err instanceof PgDatabaseError,
      )
      const afterErr = await client.query('SELECT 1 AS ok')
      assert.equal(afterErr.rows[0]?.get('ok'), 1)

      // Full COPY OUT verifying 5000 lines
      let totalLines = 0
      for await (const chunk of copyOut(
        client,
        `COPY ${tableName} (id, label) TO STDOUT WITH (FORMAT csv)`,
      )) {
        const text = dec.decode(chunk)
        for (let i = 0; i < text.length; i++) {
          if (text.charCodeAt(i) === 10) {
            totalLines += 1
          }
        }
      }
      assert.equal(totalLines, 5000)

      // Early break during COPY OUT -> CancelRequest + drain, connection stays healthy
      let gotChunks = 0
      for await (const _chunk of copyOut(
        client,
        `COPY (SELECT g, repeat('x', 100) FROM generate_series(1, 50000) AS g) TO STDOUT WITH (FORMAT csv)`,
      )) {
        gotChunks += 1
        break
      }
      assert.equal(gotChunks, 1)

      const afterBreak = await client.query('SELECT 555 AS ok')
      assert.equal(afterBreak.rows[0]?.get('ok'), 555)
    } finally {
      try {
        await client.simple(`DROP TABLE IF EXISTS ${tableName}`)
      } catch {
        // Ignore cleanup errors
      }
      await client.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 8. Dedicated PgListener (LISTEN / NOTIFY)
// ---------------------------------------------------------------------------

describe('PostgreSQL 17 PgListener (LISTEN / NOTIFY)', () => {
  it('delivers notifications via callback and async iterator including quoted mixed-case channels', async (t) => {
    if (PG_URL === undefined) {
      t.skip('PG_URL not set')
      return
    }
    const listener = new PgListener({ url: PG_URL, reconnect: false })
    const sender = await PgClient.connect({ url: PG_URL })
    const channel = 'My"Channel_T8'
    try {
      await listener.connect()
      await listener.listen(channel)

      const callbackPayloads: string[] = []
      const unsub = listener.onNotification((ev) => {
        if (ev.channel === channel) {
          callbackPayloads.push(ev.payload)
        }
      })

      const iter = listener.events()
      await sender.query('SELECT pg_notify($1, $2)', [channel, 'hello-notify'])

      const first = await iter.next()
      assert.equal(first.done, false)
      assert.ok(first.value !== undefined && first.value.kind === 'notification')
      if (first.value.kind === 'notification') {
        assert.equal(first.value.channel, channel)
        assert.equal(first.value.payload, 'hello-notify')
      }
      assert.deepEqual(callbackPayloads, ['hello-notify'])

      unsub()
      await iter.return?.()
    } finally {
      await listener.close()
      await sender.close()
    }
  })
})

// ---------------------------------------------------------------------------
// 9. PgPool Concurrency, Release Hygiene, Idle Shrink & PgBouncer Unnamed Mode
// ---------------------------------------------------------------------------

describe('PostgreSQL 17 PgPool concurrency, hygiene & PgBouncer unnamed mode', () => {
  it('handles 20 concurrent queries over max:4 and rolls back open transactions on release', async (t) => {
    if (PG_URL === undefined) {
      t.skip('PG_URL not set')
      return
    }
    const pool = new PgPool({ url: PG_URL, max: 4 })
    const tableName = `t8_pool_${Date.now()}`
    try {
      await pool.simple(`CREATE TABLE ${tableName} (id int PRIMARY KEY)`)

      const tasks: Promise<number>[] = []
      for (let i = 1; i <= 20; i++) {
        const val = i
        tasks.push(
          pool.query('SELECT $1::int4 AS n', [val]).then((r) => {
            const v = r.rows[0]?.get('n')
            return typeof v === 'number' ? v : -1
          }),
        )
      }
      const results = await Promise.all(tasks)
      assert.equal(results.length, 20)
      for (let i = 0; i < 20; i++) {
        assert.equal(results[i], i + 1)
      }
      assert.ok(pool.stats.total <= 4)

      // Leave an open transaction on a borrowed client and release it -> pool must ROLLBACK
      const dirty = await pool.acquire()
      await dirty.client.simple(`BEGIN; INSERT INTO ${tableName} VALUES (999)`)
      assert.equal(dirty.client.txStatus, 'T')
      dirty.release()

      // Wait briefly for async release hygiene rollback to finish
      await new Promise<void>((resolve) => setTimeout(resolve, 100))

      const countRes = await pool.query(`SELECT count(*)::int4 AS c FROM ${tableName}`)
      assert.equal(countRes.rows[0]?.get('c'), 0)
    } finally {
      try {
        await pool.simple(`DROP TABLE IF EXISTS ${tableName}`)
      } catch {
        // Ignore cleanup errors
      }
      await pool.close()
    }
  })

  it('runs high-concurrency workload cleanly in pgbouncerMode (unnamed prepared statements)', async (t) => {
    const targetUrl = PGBOUNCER_URL ?? PG_URL
    if (targetUrl === undefined) {
      t.skip('Neither PGBOUNCER_URL nor PG_URL is set')
      return
    }
    const pool = new PgPool({
      url: targetUrl,
      max: 4,
      pgbouncerMode: true,
    })
    try {
      assert.equal(pool.config.preparedStatements.kind, 'unnamed')
      const queries: Promise<number>[] = []
      for (let i = 1; i <= 30; i++) {
        const n = i
        queries.push(
          pool.query('SELECT $1::int4 * 3 AS v', [n]).then((r) => {
            const v = r.rows[0]?.get('v')
            return typeof v === 'number' ? v : -1
          }),
        )
      }
      const out = await Promise.all(queries)
      assert.equal(out.length, 30)
      for (let i = 0; i < 30; i++) {
        assert.equal(out[i], (i + 1) * 3)
      }
    } finally {
      await pool.close()
    }
  })
})
