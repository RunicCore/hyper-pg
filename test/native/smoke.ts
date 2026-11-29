// HyperTS native strict end-to-end smoke test against live PostgreSQL 17.
// Zero module-level heap state, zero casts, zero non-null assertions.

import { readFileSync } from '@hyperts/sys/fs'
import { env } from '@hyperts/sys/process'
import {
  OID_INT4_ARRAY,
  OID_TEXT_ARRAY,
  PG_ERR_QUERY_CANCELED,
  PgClient,
  PgListener,
  PgPool,
  PgTimeoutError,
  copyIn,
  copyOut,
  parseConnectionUrl,
  pgArray,
  pgBool,
  pgBytea,
  pgInt4,
  pgInt8,
  pgJsonb,
  pgNumeric,
  pgText,
  pgUuid,
  runTransaction,
} from '../../src/index.ts'
import type { PgParam, PgValue, PipelineItem } from '../../src/index.ts'

const DEFAULT_PG_URL =
  'postgres://postgres:hyperpg_secret@127.0.0.1:15432/hyperpg_test?sslmode=disable'

function assertCond(cond: boolean, message: string): void {
  if (!cond) {
    throw new Error(`Assertion failed: ${message}`)
  }
}

function assertEq(actual: PgValue | undefined, expected: PgValue | undefined, label: string): void {
  if (actual !== expected) {
    throw new Error(
      `Assertion failed (${label}): expected ${String(expected)}, got ${String(actual)}`,
    )
  }
}

function getTcpEndpoint(url: string): { readonly host: string; readonly port: number } {
  const parsed = parseConnectionUrl(url)
  const first = parsed.hosts[0]
  if (first !== undefined && first.kind === 'tcp') {
    return { host: first.host, port: first.port }
  }
  return { host: '127.0.0.1', port: 15432 }
}

async function testPlainScramAndCodecs(url: string): Promise<void> {
  const client = await PgClient.connect({ url })
  try {
    const sql =
      'SELECT $1::bool AS b, $2::int4 AS i4, $3::int8 AS i8, $4::numeric AS num, $5::text AS t, $6::uuid AS u, $7::bytea AS bin, $8::jsonb AS jb, $9::int4[] AS a4, $10::text[] AS at'
    const uuid = '550e8400-e29b-41d4-a716-446655440000'
    const bytes = new Uint8Array([0, 7, 42, 255])
    const params: readonly PgParam[] = [
      pgBool(true),
      pgInt4(123456),
      pgInt8(9007199254740993n),
      pgNumeric('98765432109876543210.12345'),
      pgText('native-strict'),
      pgUuid(uuid),
      pgBytea(bytes),
      pgJsonb('{"ok":true}'),
      pgArray(OID_INT4_ARRAY, [1, null, 3]),
      pgArray(OID_TEXT_ARRAY, ['a', null, 'NULL']),
    ]

    // Run 1: cache miss (text), Run 2: cache hit (binary)
    for (let run = 0; run < 2; run++) {
      const res = await client.query(sql, params)
      const row = res.rows[0]
      assertCond(row !== undefined, 'expected 1 row from codec query')
      if (row === undefined) return
      assertEq(row.get('b'), true, 'bool')
      assertEq(row.get('i4'), 123456, 'int4')
      assertEq(row.get('i8'), 9007199254740993n, 'int8')
      assertEq(row.get('num'), '98765432109876543210.12345', 'numeric')
      assertEq(row.get('t'), 'native-strict', 'text')
      assertEq(row.get('u'), uuid, 'uuid')
      const binVal = row.get('bin')
      assertCond(
        binVal instanceof Uint8Array &&
          binVal.length === 4 &&
          binVal[0] === 0 &&
          binVal[3] === 255,
        'bytea',
      )
      assertEq(row.get('jb'), '{"ok": true}', 'jsonb')
      const a4 = row.get('a4')
      assertCond(Array.isArray(a4) && a4.length === 3 && a4[0] === 1 && a4[1] === null && a4[2] === 3, 'int4[]')
      const at = row.get('at')
      assertCond(Array.isArray(at) && at.length === 3 && at[0] === 'a' && at[1] === null && at[2] === 'NULL', 'text[]')
    }
  } finally {
    await client.close()
  }
}

async function testOptionalTlsAndAlpn(tlsUrl: string, caPath: string | undefined): Promise<void> {
  const ep = getTcpEndpoint(tlsUrl)
  const parsed = parseConnectionUrl(tlsUrl)
  const user = parsed.user ?? 'postgres'
  const password = parsed.password ?? 'hyperpg_secret'
  const database = parsed.database ?? 'hyperpg_test'

  // STARTTLS + SCRAM-SHA-256-PLUS
  const c1 = await PgClient.connect({
    url: tlsUrl,
    channelBinding: 'require',
  })
  try {
    const r = await c1.query('SELECT 1 AS tls_ok')
    assertEq(r.rows[0]?.get('tls_ok'), 1, 'STARTTLS SCRAM-PLUS')
  } finally {
    await c1.close()
  }

  if (caPath !== undefined && caPath.length > 0) {
    const ca = readFileSync(caPath, 'utf8')
    const c2 = await PgClient.connect({
      host: ep.host,
      port: ep.port,
      user,
      password,
      database,
      ssl: { mode: 'verify-full', negotiation: 'direct', ca, servername: 'localhost' },
      channelBinding: 'require',
    })
    try {
      const r = await c2.query('SELECT 2 AS alpn_ok')
      assertEq(r.rows[0]?.get('alpn_ok'), 2, 'PG17 direct ALPN')
    } finally {
      await c2.close()
    }
  }
}

async function testPoolAndTransactions(url: string): Promise<void> {
  const pool = new PgPool({ url, max: 4 })
  const tableName = `t8_native_tx_${Date.now()}`
  try {
    await pool.simple(`CREATE TABLE ${tableName} (id int PRIMARY KEY, v text)`)

    const concurrent: Promise<number>[] = []
    for (let i = 1; i <= 12; i++) {
      const n = i
      concurrent.push(
        pool.query('SELECT $1::int4 AS n', [n]).then((r) => {
          const val = r.rows[0]?.get('n')
          return typeof val === 'number' ? val : -1
        }),
      )
    }
    const vals = await Promise.all(concurrent)
    for (let i = 0; i < 12; i++) {
      assertCond(vals[i] === i + 1, `pool concurrent query ${i + 1}`)
    }

    await pool.transaction(async (tx) => {
      await tx.query(`INSERT INTO ${tableName} VALUES (1, 'committed')`)
      await tx.savepoint(async (sp) => {
        await sp.query(`INSERT INTO ${tableName} VALUES (2, 'sp-ok')`)
      })
      let rolledBack = false
      try {
        await tx.savepoint(async (sp) => {
          await sp.query(`INSERT INTO ${tableName} VALUES (3, 'sp-fail')`)
          throw new Error('rollback-sp')
        })
      } catch {
        rolledBack = true
      }
      assertCond(rolledBack, 'savepoint throw propagated')
    })

    const countRes = await pool.query(`SELECT count(*)::int4 AS c FROM ${tableName}`)
    assertEq(countRes.rows[0]?.get('c'), 2, 'tx + savepoint row count')
  } finally {
    try {
      await pool.simple(`DROP TABLE IF EXISTS ${tableName}`)
    } catch {
      // Ignore cleanup errors
    }
    await pool.close()
  }
}

async function testCursorCopyPipelineCancel(url: string): Promise<void> {
  const client = await PgClient.connect({ url })
  const tableName = `t8_native_copy_${Date.now()}`
  const enc = new TextEncoder()
  const dec = new TextDecoder()

  try {
    // 1. Named portal cursor + early break
    await runTransaction(client, async (tx) => {
      const cur = await tx.cursor('SELECT g FROM generate_series(1, 500) AS g', [], {
        batchSize: 100,
      })
      let total = 0
      for await (const batch of cur) {
        total += batch.length
      }
      assertCond(total === 500, 'cursor full read 500 rows')

      const cur2 = await tx.cursor('SELECT g FROM generate_series(1, 500) AS g', [], {
        batchSize: 100,
      })
      let batches = 0
      for await (const _batch of cur2) {
        batches += 1
        if (batches === 2) {
          break
        }
      }
      const check = await tx.query('SELECT 7 AS ok')
      assertEq(check.rows[0]?.get('ok'), 7, 'tx usable after cursor early break')
    })

    // 2. COPY IN + COPY OUT + early break
    await client.simple(`CREATE TABLE ${tableName} (id int4 NOT NULL, name text NOT NULL)`)
    let csv = ''
    for (let i = 1; i <= 500; i++) {
      csv += `${i},n_${i}\n`
    }
    const copyInRes = await copyIn(
      client,
      `COPY ${tableName} (id, name) FROM STDIN WITH (FORMAT csv)`,
      [enc.encode(csv)],
    )
    assertCond(copyInRes.rowCount === 500, 'copyIn 500 rows')

    let outLines = 0
    for await (const chunk of copyOut(
      client,
      `COPY ${tableName} (id, name) TO STDOUT WITH (FORMAT csv)`,
    )) {
      const s = dec.decode(chunk)
      for (let i = 0; i < s.length; i++) {
        if (s.charCodeAt(i) === 10) outLines += 1
      }
    }
    assertCond(outLines === 500, 'copyOut 500 lines')

    let earlyChunks = 0
    for await (const _chunk of copyOut(
      client,
      `COPY (SELECT g, repeat('a', 64) FROM generate_series(1, 20000) AS g) TO STDOUT WITH (FORMAT csv)`,
    )) {
      earlyChunks += 1
      break
    }
    assertCond(earlyChunks === 1, 'copyOut early break')

    // 3. 100-item pipeline
    const pipeItems: PipelineItem[] = []
    for (let i = 1; i <= 100; i++) {
      pipeItems.push({ sql: 'SELECT $1::int4 + 1 AS v', params: [i] })
    }
    const pipeRes = await client.pipeline(pipeItems)
    assertCond(pipeRes.length === 100, 'pipeline length 100')
    for (let i = 0; i < 100; i++) {
      const item = pipeRes[i]
      assertCond(item !== undefined && item.kind === 'ok', `pipeline item ${i} ok`)
      if (item !== undefined && item.kind === 'ok') {
        assertEq(item.result.rows[0]?.get('v'), i + 2, `pipeline item ${i} value`)
      }
    }

    // 4. Out-of-band CancelRequest via AbortSignal
    const ac = new AbortController()
    const timer = setTimeout(() => ac.abort(), 100)
    let canceled = false
    try {
      await client.query('SELECT pg_sleep(10)', [], { signal: ac.signal })
    } catch (err) {
      if (err instanceof PgTimeoutError && err.code === PG_ERR_QUERY_CANCELED) {
        canceled = true
      } else {
        throw err
      }
    } finally {
      clearTimeout(timer)
    }
    assertCond(canceled, 'CancelRequest rejected with PG_ERR_QUERY_CANCELED')

    const afterCancel = await client.query('SELECT 88 AS ok')
    assertEq(afterCancel.rows[0]?.get('ok'), 88, 'connection healthy after cancel')
  } finally {
    try {
      await client.simple(`DROP TABLE IF EXISTS ${tableName}`)
    } catch {
      // Ignore cleanup errors
    }
    await client.close()
  }
}

async function testListener(url: string): Promise<void> {
  const listener = new PgListener({ url, reconnect: false })
  const sender = await PgClient.connect({ url })
  const channel = 'Native"Chan_T8'
  try {
    await listener.connect()
    await listener.listen(channel)
    const iter = listener.events()
    await sender.query('SELECT pg_notify($1, $2)', [channel, 'ping-native'])
    const step = await iter.next()
    assertCond(!step.done && step.value.kind === 'notification', 'listener received notification')
    if (!step.done && step.value.kind === 'notification') {
      assertCond(step.value.channel === channel, 'listener channel matches')
      assertCond(step.value.payload === 'ping-native', 'listener payload matches')
    }
    await iter.return?.()
  } finally {
    await listener.close()
    await sender.close()
  }
}

async function main(): Promise<void> {
  const pgUrl = env['PG_URL'] ?? DEFAULT_PG_URL
  const tlsUrl = env['PG_TLS_URL']
  const tlsCa = env['PG_TLS_CA']

  await testPlainScramAndCodecs(pgUrl)
  if (tlsUrl !== undefined && tlsUrl.length > 0) {
    await testOptionalTlsAndAlpn(tlsUrl, tlsCa)
  }
  await testPoolAndTransactions(pgUrl)
  await testCursorCopyPipelineCancel(pgUrl)
  await testListener(pgUrl)

  console.log('HYPER_PG_NATIVE_SMOKE_OK')
}

await main()
