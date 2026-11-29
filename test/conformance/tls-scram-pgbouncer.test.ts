// Live Docker conformance suite: negative TLS/mTLS/ALPN/SCRAM matrix against 4 PG 17
// containers + live PgBouncer transaction-pooling conformance (max_prepared_statements=0).
// Skips cleanly when CONF_PG_TLS_PORT is unset.

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { openTransport } from '../../src/auth/tls.ts'
import {
  OID_INT4_ARRAY,
  OID_TEXT_ARRAY,
  PG_ERR_AUTH_FAILED,
  PG_ERR_TLS_FAILED,
  PgClient,
  PgConnectionError,
  PgDatabaseError,
  PgPool,
  pgArray,
  pgBool,
  pgBytea,
  pgInt4,
  pgInt8,
  pgJsonb,
  pgNumeric,
  pgText,
  pgUuid,
} from '../../src/index.ts'
import type { PgParam } from '../../src/index.ts'

function readPortEnv(name: string): number | undefined {
  const raw = process.env[name]
  if (raw === undefined || raw.length === 0) return undefined
  const n = Number(raw)
  return Number.isInteger(n) && n > 0 ? n : undefined
}

const CONF_PG_TLS_PORT = readPortEnv('CONF_PG_TLS_PORT')
const CONF_PG_NOTLS_PORT = readPortEnv('CONF_PG_NOTLS_PORT')
const CONF_PG_WRONGHOST_PORT = readPortEnv('CONF_PG_WRONGHOST_PORT')
const CONF_PG_EXPIRED_PORT = readPortEnv('CONF_PG_EXPIRED_PORT')
const CONF_PGBOUNCER_PORT = readPortEnv('CONF_PGBOUNCER_PORT')
const CONF_CERT_DIR = process.env['CONF_CERT_DIR']

function isConnErr(code: number): (err: unknown) => boolean {
  return (err: unknown): boolean => err instanceof PgConnectionError && err.code === code
}

describe('Negative TLS / mTLS / ALPN / SCRAM conformance matrix', () => {
  it('enforces verify-full, verify-ca, untrusted CA, expired cert, require vs prefer, direct ALPN, mTLS, and channelBinding=require', async (t) => {
    if (
      CONF_PG_TLS_PORT === undefined ||
      CONF_PG_NOTLS_PORT === undefined ||
      CONF_PG_WRONGHOST_PORT === undefined ||
      CONF_PG_EXPIRED_PORT === undefined ||
      CONF_CERT_DIR === undefined
    ) {
      t.skip('CONF_PG_TLS_PORT / conformance Docker env not set')
      return
    }

    const ca = readFileSync(join(CONF_CERT_DIR, 'ca.crt'), 'utf8')
    const untrustedCa = readFileSync(join(CONF_CERT_DIR, 'untrusted-ca.crt'), 'utf8')
    const clientCert = readFileSync(join(CONF_CERT_DIR, 'client.crt'), 'utf8')
    const clientKey = readFileSync(join(CONF_CERT_DIR, 'client.key'), 'utf8')

    // 1. verify-full vs pg-wronghost -> PG_ERR_TLS_FAILED (1003)
    await assert.rejects(
      () =>
        PgClient.connect({
          host: '127.0.0.1',
          port: CONF_PG_WRONGHOST_PORT,
          user: 'postgres',
          password: 'hyperpg_secret',
          database: 'hyperpg_test',
          ssl: { mode: 'verify-full', ca, servername: 'localhost' },
        }),
      isConnErr(PG_ERR_TLS_FAILED),
    )

    // 2. verify-ca vs pg-wronghost with ca.crt -> succeeds
    {
      const c = await PgClient.connect({
        host: '127.0.0.1',
        port: CONF_PG_WRONGHOST_PORT,
        user: 'postgres',
        password: 'hyperpg_secret',
        database: 'hyperpg_test',
        ssl: { mode: 'verify-ca', ca },
      })
      try {
        const r = await c.query('SELECT 1 AS ok')
        assert.equal(r.rows[0]?.get('ok'), 1)
      } finally {
        await c.close()
      }
    }

    // 3. verify-ca vs pg-tls with untrusted-ca.crt -> PG_ERR_TLS_FAILED (1003)
    await assert.rejects(
      () =>
        PgClient.connect({
          host: '127.0.0.1',
          port: CONF_PG_TLS_PORT,
          user: 'postgres',
          password: 'hyperpg_secret',
          database: 'hyperpg_test',
          ssl: { mode: 'verify-ca', ca: untrustedCa },
        }),
      isConnErr(PG_ERR_TLS_FAILED),
    )

    // 4. verify-ca vs pg-expired with ca.crt -> PG_ERR_TLS_FAILED (1003)
    await assert.rejects(
      () =>
        PgClient.connect({
          host: '127.0.0.1',
          port: CONF_PG_EXPIRED_PORT,
          user: 'postgres',
          password: 'hyperpg_secret',
          database: 'hyperpg_test',
          ssl: { mode: 'verify-ca', ca },
        }),
      isConnErr(PG_ERR_TLS_FAILED),
    )

    // 5. sslmode=require vs pg-notls -> PG_ERR_TLS_FAILED (1003)
    await assert.rejects(
      () =>
        PgClient.connect({
          host: '127.0.0.1',
          port: CONF_PG_NOTLS_PORT,
          user: 'postgres',
          password: 'hyperpg_secret',
          database: 'hyperpg_test',
          ssl: { mode: 'require' },
        }),
      isConnErr(PG_ERR_TLS_FAILED),
    )

    // 6. sslmode=prefer vs pg-notls -> succeeds over cleartext (tlsActive === false)
    {
      const transport = await openTransport(
        { kind: 'tcp', host: '127.0.0.1', port: CONF_PG_NOTLS_PORT },
        { mode: 'prefer' },
        5000,
      )
      try {
        assert.equal(transport.tlsActive, false)
      } finally {
        transport.socket.destroy()
      }

      const c = await PgClient.connect({
        host: '127.0.0.1',
        port: CONF_PG_NOTLS_PORT,
        user: 'postgres',
        password: 'hyperpg_secret',
        database: 'hyperpg_test',
        ssl: { mode: 'prefer' },
      })
      try {
        const r = await c.query('SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()')
        assert.equal(r.rows[0]?.get('ssl'), false)
      } finally {
        await c.close()
      }
    }

    // 7. sslnegotiation=direct vs pg-tls (verify-full + ca.crt) -> succeeds; vs pg-notls -> 1003
    {
      const c = await PgClient.connect({
        host: '127.0.0.1',
        port: CONF_PG_TLS_PORT,
        user: 'postgres',
        password: 'hyperpg_secret',
        database: 'hyperpg_test',
        ssl: { mode: 'verify-full', negotiation: 'direct', ca, servername: 'localhost' },
        channelBinding: 'require',
      })
      try {
        const r = await c.query('SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()')
        assert.equal(r.rows[0]?.get('ssl'), true)
      } finally {
        await c.close()
      }
    }
    await assert.rejects(
      () =>
        PgClient.connect({
          host: '127.0.0.1',
          port: CONF_PG_NOTLS_PORT,
          user: 'postgres',
          password: 'hyperpg_secret',
          database: 'hyperpg_test',
          ssl: { mode: 'require', negotiation: 'direct' },
        }),
      isConnErr(PG_ERR_TLS_FAILED),
    )

    // 8. mTLS: pgmtls succeeds with client cert/key and fails without client cert
    {
      const c = await PgClient.connect({
        host: '127.0.0.1',
        port: CONF_PG_TLS_PORT,
        user: 'pgmtls',
        database: 'hyperpg_test',
        ssl: { mode: 'verify-full', ca, cert: clientCert, key: clientKey, servername: 'localhost' },
      })
      try {
        const r = await c.query('SELECT current_user AS u')
        assert.equal(r.rows[0]?.get('u'), 'pgmtls')
      } finally {
        await c.close()
      }
    }
    await assert.rejects(
      () =>
        PgClient.connect({
          host: '127.0.0.1',
          port: CONF_PG_TLS_PORT,
          user: 'pgmtls',
          database: 'hyperpg_test',
          ssl: { mode: 'verify-full', ca, servername: 'localhost' },
        }),
      (err: unknown) => err instanceof PgDatabaseError || err instanceof PgConnectionError,
    )

    // 9. channelBinding=require matrix
    // 9a. vs pg-notls (plaintext SCRAM) -> PG_ERR_AUTH_FAILED (1004)
    await assert.rejects(
      () =>
        PgClient.connect({
          host: '127.0.0.1',
          port: CONF_PG_NOTLS_PORT,
          user: 'postgres',
          password: 'hyperpg_secret',
          database: 'hyperpg_test',
          ssl: { mode: 'disable' },
          channelBinding: 'require',
        }),
      isConnErr(PG_ERR_AUTH_FAILED),
    )

    // 9b. vs pg-tls as pgmd5 -> PG_ERR_AUTH_FAILED (1004)
    await assert.rejects(
      () =>
        PgClient.connect({
          host: '127.0.0.1',
          port: CONF_PG_TLS_PORT,
          user: 'pgmd5',
          password: 'md5_secret',
          database: 'hyperpg_test',
          ssl: { mode: 'verify-ca', ca },
          channelBinding: 'require',
        }),
      isConnErr(PG_ERR_AUTH_FAILED),
    )

    // 9c. vs pg-tls as pgtrust -> PG_ERR_AUTH_FAILED (1004)
    await assert.rejects(
      () =>
        PgClient.connect({
          host: '127.0.0.1',
          port: CONF_PG_TLS_PORT,
          user: 'pgtrust',
          database: 'hyperpg_test',
          ssl: { mode: 'verify-ca', ca },
          channelBinding: 'require',
        }),
      isConnErr(PG_ERR_AUTH_FAILED),
    )

    // 9d. vs pg-tls as postgres (SCRAM-SHA-256-PLUS) -> succeeds
    {
      const c = await PgClient.connect({
        host: '127.0.0.1',
        port: CONF_PG_TLS_PORT,
        user: 'postgres',
        password: 'hyperpg_secret',
        database: 'hyperpg_test',
        ssl: { mode: 'verify-full', ca, servername: 'localhost' },
        channelBinding: 'require',
      })
      try {
        const r = await c.query('SELECT current_user AS u')
        assert.equal(r.rows[0]?.get('u'), 'postgres')
      } finally {
        await c.close()
      }
    }
  })
})

describe('Live PgBouncer transaction-pooling conformance (max_prepared_statements=0)', () => {
  it('runs 40 concurrent queries, transactions + nested savepoints + rollback, codec round-trips, and DB error recovery', async (t) => {
    if (CONF_PG_TLS_PORT === undefined || CONF_PGBOUNCER_PORT === undefined) {
      t.skip('CONF_PG_TLS_PORT / CONF_PGBOUNCER_PORT not set')
      return
    }

    const pool = new PgPool({
      host: '127.0.0.1',
      port: CONF_PGBOUNCER_PORT,
      user: 'postgres',
      password: 'hyperpg_secret',
      database: 'hyperpg_test',
      pgbouncerMode: true,
      max: 6,
      ssl: { mode: 'disable' },
    })
    const tableName = `t10_pgb_conf_${Date.now()}`

    try {
      // 1. 40 concurrent parameterized queries across transaction-pooled backend swaps
      const concurrent: Promise<number>[] = []
      for (let i = 1; i <= 40; i++) {
        const n = i
        concurrent.push(
          pool.query('SELECT ($1::int4 * 2) AS doubled, $2::text AS tag', [n, `q_${n}`]).then((r) => {
            const val = r.rows[0]?.get('doubled')
            const tag = r.rows[0]?.get('tag')
            assert.equal(tag, `q_${n}`)
            return typeof val === 'number' ? val : -1
          }),
        )
      }
      const results = await Promise.all(concurrent)
      for (let i = 0; i < 40; i++) {
        assert.equal(results[i], (i + 1) * 2)
      }

      // 2. Explicit pool.transaction + nested savepoint + rollback recovery
      await pool.simple(`CREATE TABLE ${tableName} (id int4 PRIMARY KEY, label text NOT NULL)`)
      await pool.transaction(async (tx) => {
        await tx.query(`INSERT INTO ${tableName} VALUES ($1, $2)`, [1, 'outer'])
        await tx.savepoint(async (sp1) => {
          await sp1.query(`INSERT INTO ${tableName} VALUES ($1, $2)`, [2, 'sp-commit'])
          let nestedFailed = false
          try {
            await sp1.savepoint(async (sp2) => {
              await sp2.query(`INSERT INTO ${tableName} VALUES ($1, $2)`, [3, 'sp-abort'])
              throw new Error('force-nested-rollback')
            })
          } catch {
            nestedFailed = true
          }
          assert.equal(nestedFailed, true)
        })
      })

      const countRes = await pool.query(`SELECT count(*)::int4 AS cnt FROM ${tableName}`)
      assert.equal(countRes.rows[0]?.get('cnt'), 2)

      // Outer transaction rollback recovery
      let outerRolledBack = false
      try {
        await pool.transaction(async (tx) => {
          await tx.query(`INSERT INTO ${tableName} VALUES ($1, $2)`, [4, 'rolled-back'])
          throw new Error('abort-outer')
        })
      } catch {
        outerRolledBack = true
      }
      assert.equal(outerRolledBack, true)
      const afterRollback = await pool.query(`SELECT count(*)::int4 AS cnt FROM ${tableName}`)
      assert.equal(afterRollback.rows[0]?.get('cnt'), 2)

      // 3. Codec round-trips through PgBouncer (unnamed statements)
      const uuid = '550e8400-e29b-41d4-a716-446655440000'
      const bin = new Uint8Array([0, 9, 42, 255])
      const params: readonly PgParam[] = [
        pgBool(true),
        pgInt4(98765),
        pgInt8(9007199254740993n),
        pgNumeric('12345678901234567890.0042'),
        pgText('pgbouncer-tx'),
        pgUuid(uuid),
        pgBytea(bin),
        pgJsonb('{"pool":"tx"}'),
        pgArray(OID_INT4_ARRAY, [10, null, 30]),
        pgArray(OID_TEXT_ARRAY, ['x', null, 'NULL']),
      ]
      const codecRes = await pool.query(
        'SELECT $1::bool AS b, $2::int4 AS i4, $3::int8 AS i8, $4::numeric AS num, $5::text AS t, $6::uuid AS u, $7::bytea AS bin, $8::jsonb AS jb, $9::int4[] AS a4, $10::text[] AS at',
        params,
      )
      const row = codecRes.rows[0]
      assert.ok(row !== undefined)
      assert.equal(row.get('b'), true)
      assert.equal(row.get('i4'), 98765)
      assert.equal(row.get('i8'), 9007199254740993n)
      assert.equal(row.get('num'), '12345678901234567890.0042')
      assert.equal(row.get('t'), 'pgbouncer-tx')
      assert.equal(row.get('u'), uuid)
      assert.deepEqual(row.get('bin'), bin)
      assert.equal(row.get('jb'), '{"pool": "tx"}')
      assert.deepEqual(row.get('a4'), [10, null, 30])
      assert.deepEqual(row.get('at'), ['x', null, 'NULL'])

      // 4. DB error recovery across transaction-pooled backend swaps
      await assert.rejects(
        () => pool.query('SELECT 1 / $1::int4', [0]),
        (err: unknown) => err instanceof PgDatabaseError && err.sqlState === '22012',
      )
      const healthy = await pool.query('SELECT $1::int4 AS ok', [77])
      assert.equal(healthy.rows[0]?.get('ok'), 77)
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
