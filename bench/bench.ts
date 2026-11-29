// Shared dual-runtime (Node 24 + HyperTS native strict) benchmark for hyper-pg.
// Zero node:* or @hyperts/sys/* imports; zero module-level mutable state.

import { PgClient, pgInt4, pgText } from '../src/index.ts'
import type { PipelineItem } from '../src/index.ts'

interface BenchRow {
  readonly name: string
  readonly ops: number
  readonly ms: number
  readonly opsPerSec: number
}

function formatResultRow(r: BenchRow): string {
  const msStr = String(r.ms)
  const opsStr = String(Math.round(r.opsPerSec))
  return `${r.name.padEnd(42)} | ${String(r.ops).padStart(7)} ops | ${msStr.padStart(6)} ms | ${opsStr.padStart(9)} ops/sec`
}

export async function runBenchmark(url: string): Promise<void> {
  const client = await PgClient.connect({ url })
  try {
    const results: BenchRow[] = []

    // Warm up prepared statement cache for benchmark 1
    const seqSql = 'SELECT $1::int4 AS id, $2::text AS label'
    await client.query(seqSql, [pgInt4(0), pgText('warmup')])

    // 1. 5,000 sequential cached binary queries
    const seqCount = 5000
    const seqStart = Date.now()
    for (let i = 0; i < seqCount; i++) {
      const res = await client.query(seqSql, [pgInt4(i), pgText('hello-hyper-pg')])
      if (res.rawRows.length !== 1) {
        throw new Error('Unexpected row count in sequential benchmark')
      }
    }
    const seqMs = Math.max(1, Date.now() - seqStart)
    results.push({
      name: '1. Sequential cached binary (5k)',
      ops: seqCount,
      ms: seqMs,
      opsPerSec: (seqCount * 1000) / seqMs,
    })

    // 2. 5,000 pipelined queries in batches of 100
    const pipeBatches = 50
    const batchSize = 100
    const pipeTotal = pipeBatches * batchSize
    const batchItems: PipelineItem[] = []
    for (let i = 0; i < batchSize; i++) {
      batchItems.push({ sql: seqSql, params: [pgInt4(i), pgText('pipelined')] })
    }
    const pipeStart = Date.now()
    for (let b = 0; b < pipeBatches; b++) {
      const res = await client.pipeline(batchItems)
      if (res.length !== batchSize) {
        throw new Error('Unexpected pipeline result count')
      }
    }
    const pipeMs = Math.max(1, Date.now() - pipeStart)
    results.push({
      name: '2. Pipelined binary 50x100 (5k)',
      ops: pipeTotal,
      ms: pipeMs,
      opsPerSec: (pipeTotal * 1000) / pipeMs,
    })

    // 3. Decode 10,000 wide rows (int4, int8, numeric, text, uuid, timestamptz, bool)
    const wideSql = `
      SELECT
        g::int4 AS c_int4,
        (g::int8 * 1000000000::int8) AS c_int8,
        (g::numeric + 0.123456::numeric) AS c_num,
        ('row_' || g::text) AS c_text,
        '550e8400-e29b-41d4-a716-446655440000'::uuid AS c_uuid,
        '2026-11-29T07:13:17.500Z'::timestamptz AS c_tstz,
        (g % 2 = 0) AS c_bool
      FROM generate_series(1, $1::int4) AS g
    `
    // Warm up prepared plan so the 10k row decode runs in binary mode
    await client.query(wideSql, [pgInt4(1)])

    const wideRows = 10000
    const wideStart = Date.now()
    const wideRes = await client.query(wideSql, [pgInt4(wideRows)], { rowMode: 'array' })
    const wideMs = Math.max(1, Date.now() - wideStart)
    if (wideRes.rawRows.length !== wideRows) {
      throw new Error(`Expected ${wideRows} wide rows, got ${wideRes.rawRows.length}`)
    }
    results.push({
      name: '3. Decode wide rows binary (10k rows)',
      ops: wideRows,
      ms: wideMs,
      opsPerSec: (wideRows * 1000) / wideMs,
    })

    console.log('hyper-pg Benchmark Summary')
    console.log('-------------------------------------------------------------------------------')
    for (let i = 0; i < results.length; i++) {
      const r = results[i]
      if (r !== undefined) {
        console.log(formatResultRow(r))
      }
    }
  } finally {
    await client.close()
  }
}
