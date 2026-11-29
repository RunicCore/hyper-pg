// Conformance suite ported from PostgreSQL `libpq_pipeline`.
// Verifies mixed batches, NoData/EmptyQueryResponse/cache-hit/cache-miss items,
// mid-pipeline DB ErrorResponse abort & recovery, explicit transactions in pipelines,
// and client-side row decode error isolation.

import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  OID_INT4,
  OID_INT8,
  OID_TEXT,
  PG_ERR_INT8_OVERFLOW,
  PG_ERR_INTEGRITY_CONSTRAINT,
  PgClient,
  PgDatabaseError,
  PgProtocolError,
} from '../../src/index.ts'
import { encodeInt4Binary } from '../../src/types/binary.ts'
import { concatChunks } from '../../src/wire/encoder.ts'
import type { PgTxStatus } from '../../src/wire/messages.ts'
import {
  FrontendFrameReader,
  msgAuthOk,
  msgBackendKeyData,
  msgBindComplete,
  msgCommandComplete,
  msgDataRow,
  msgDiagnostic,
  msgEmptyQueryResponse,
  msgNoData,
  msgParameterDescription,
  msgParseComplete,
  msgReadyForQuery,
  msgRowDescription,
  parseBindPayload,
  parseParsePayload,
  readCStringAt,
  readI32,
  startMockPgServer,
  utf8,
} from './mock-pg.ts'

describe('PostgreSQL libpq_pipeline conformance', () => {
  it('executes mixed batch (SELECT + INSERT NoData + EmptyQueryResponse + cache-hit binary SELECT + cache-miss SELECT)', async () => {
    const cachedSql = 'SELECT $1::int4 AS cached_v'
    let binaryCacheHitCount = 0

    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      const stmtSql = new Map<string, string>()
      let activeSql = ''
      let activeParam0: Uint8Array | null = null
      let activeResultFmt = 0

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgBackendKeyData(10, 20), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'P') {
            const parsed = parseParsePayload(msg.payload)
            stmtSql.set(parsed.stmt, parsed.sql)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            const stmtName = readCStringAt(msg.payload, 1).value
            const sql = stmtSql.get(stmtName) ?? ''
            if (sql.startsWith('INSERT ') || sql === '') {
              sock.write(concatChunks([msgParameterDescription([]), msgNoData()]))
            } else if (sql === cachedSql) {
              sock.write(
                concatChunks([
                  msgParameterDescription([OID_INT4]),
                  msgRowDescription([{ name: 'cached_v', typeOid: OID_INT4, format: 0 }]),
                ]),
              )
            } else if (sql === 'SELECT 1 AS a') {
              sock.write(
                concatChunks([
                  msgParameterDescription([]),
                  msgRowDescription([{ name: 'a', typeOid: OID_INT4, format: 0 }]),
                ]),
              )
            } else {
              sock.write(
                concatChunks([
                  msgParameterDescription([]),
                  msgRowDescription([{ name: 's', typeOid: OID_TEXT, format: 0 }]),
                ]),
              )
            }
          } else if (msg.tag === 'B') {
            const bound = parseBindPayload(msg.payload)
            activeSql = stmtSql.get(bound.stmt) ?? ''
            activeParam0 = bound.params[0] ?? null
            activeResultFmt = bound.resultFormats[0] ?? 0
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            if (activeSql.startsWith('INSERT ')) {
              sock.write(msgCommandComplete('INSERT 0 1'))
            } else if (activeSql === '') {
              sock.write(msgEmptyQueryResponse())
            } else if (activeSql === cachedSql) {
              if (activeResultFmt === 1 && activeParam0 !== null && activeParam0.length === 4) {
                binaryCacheHitCount += 1
                const v = readI32(activeParam0, 0)
                sock.write(
                  concatChunks([
                    msgDataRow([encodeInt4Binary(v)]),
                    msgCommandComplete('SELECT 1'),
                  ]),
                )
              } else {
                const txt = activeParam0 !== null ? new TextDecoder().decode(activeParam0) : '0'
                sock.write(concatChunks([msgDataRow([utf8(txt)]), msgCommandComplete('SELECT 1')]))
              }
            } else if (activeSql === 'SELECT 1 AS a') {
              sock.write(concatChunks([msgDataRow([utf8('1')]), msgCommandComplete('SELECT 1')]))
            } else {
              sock.write(concatChunks([msgDataRow([utf8('tail')]), msgCommandComplete('SELECT 1')]))
            }
          } else if (msg.tag === 'S') {
            sock.write(msgReadyForQuery('I'))
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
    })

    try {
      // Warm cachedSql so item 3 hits the prepared LRU cache in binary mode
      const warm = await client.query(cachedSql, [7])
      assert.equal(warm.rows[0]?.get('cached_v'), 7)

      const res = await client.pipeline([
        { sql: 'SELECT 1 AS a' },
        { sql: 'INSERT INTO t VALUES (1)' },
        { sql: '' },
        { sql: cachedSql, params: [42] },
        { sql: "SELECT 'tail' AS s" },
      ])

      assert.equal(res.length, 5)
      assert.equal(binaryCacheHitCount, 1)

      const r0 = res[0]
      assert.equal(r0?.kind, 'ok')
      if (r0?.kind === 'ok') {
        assert.equal(r0.result.command, 'SELECT')
        assert.equal(r0.result.rowCount, 1)
        assert.equal(r0.result.rows[0]?.get('a'), 1)
      }

      const r1 = res[1]
      assert.equal(r1?.kind, 'ok')
      if (r1?.kind === 'ok') {
        assert.equal(r1.result.command, 'INSERT')
        assert.equal(r1.result.rowCount, 1)
        assert.equal(r1.result.fields.length, 0)
        assert.equal(r1.result.rows.length, 0)
      }

      const r2 = res[2]
      assert.equal(r2?.kind, 'ok')
      if (r2?.kind === 'ok') {
        assert.equal(r2.result.command, '')
        assert.equal(r2.result.rowCount, null)
        assert.equal(r2.result.rows.length, 0)
      }

      const r3 = res[3]
      assert.equal(r3?.kind, 'ok')
      if (r3?.kind === 'ok') {
        assert.equal(r3.result.command, 'SELECT')
        assert.equal(r3.result.rows[0]?.get('cached_v'), 42)
      }

      const r4 = res[4]
      assert.equal(r4?.kind, 'ok')
      if (r4?.kind === 'ok') {
        assert.equal(r4.result.rows[0]?.get('s'), 'tail')
      }
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('handles mid-pipeline DB ErrorResponse (ok, err, aborted...) and recovers cleanly on next query()', async () => {
    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      const stmtSql = new Map<string, string>()
      let activeSql = ''
      let discardUntilSync = false

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgBackendKeyData(11, 21), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'S') {
            discardUntilSync = false
            sock.write(msgReadyForQuery('I'))
          } else if (discardUntilSync) {
            continue
          } else if (msg.tag === 'P') {
            const parsed = parseParsePayload(msg.payload)
            stmtSql.set(parsed.stmt, parsed.sql)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            sock.write(
              concatChunks([
                msgParameterDescription([]),
                msgRowDescription([{ name: 'v', typeOid: OID_INT4, format: 0 }]),
              ]),
            )
          } else if (msg.tag === 'B') {
            const bound = parseBindPayload(msg.payload)
            activeSql = stmtSql.get(bound.stmt) ?? ''
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            if (activeSql === 'FAIL_DUP') {
              discardUntilSync = true
              sock.write(
                msgDiagnostic('E', [
                  ['V', 'ERROR'],
                  ['C', '23505'],
                  ['M', 'duplicate key value violates unique constraint'],
                ]),
              )
            } else if (activeSql === 'SELECT 99 AS v') {
              sock.write(concatChunks([msgDataRow([utf8('99')]), msgCommandComplete('SELECT 1')]))
            } else {
              sock.write(concatChunks([msgDataRow([utf8('1')]), msgCommandComplete('SELECT 1')]))
            }
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
    })

    try {
      const res = await client.pipeline([
        { sql: 'SELECT 1 AS v' },
        { sql: 'FAIL_DUP' },
        { sql: 'SELECT 2 AS v' },
        { sql: 'SELECT 3 AS v' },
      ])

      assert.equal(res.length, 4)
      assert.equal(res[0]?.kind, 'ok')
      const r1 = res[1]
      assert.equal(r1?.kind, 'err')
      if (r1?.kind === 'err') {
        assert.ok(r1.error instanceof PgDatabaseError)
        assert.equal(r1.error.code, PG_ERR_INTEGRITY_CONSTRAINT)
        assert.equal(r1.error.sqlState, '23505')
      }
      assert.equal(res[2]?.kind, 'aborted')
      assert.equal(res[3]?.kind, 'aborted')
      assert.equal(client.txStatus, 'I')

      const recovered = await client.query('SELECT 99 AS v')
      assert.equal(recovered.rows[0]?.get('v'), 99)
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('tracks explicit transaction state inside pipeline (BEGIN -> error -> aborted -> txStatus E -> ROLLBACK -> txStatus I)', async () => {
    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      const stmtSql = new Map<string, string>()
      let activeSql = ''
      let txStatus: PgTxStatus = 'I'
      let discardUntilSync = false

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgBackendKeyData(12, 22), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'S') {
            discardUntilSync = false
            sock.write(msgReadyForQuery(txStatus))
          } else if (discardUntilSync) {
            continue
          } else if (msg.tag === 'P') {
            const parsed = parseParsePayload(msg.payload)
            stmtSql.set(parsed.stmt, parsed.sql)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            const stmtName = readCStringAt(msg.payload, 1).value
            const sql = stmtSql.get(stmtName) ?? ''
            if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') {
              sock.write(concatChunks([msgParameterDescription([]), msgNoData()]))
            } else {
              sock.write(
                concatChunks([
                  msgParameterDescription([]),
                  msgRowDescription([{ name: 'ok', typeOid: OID_INT4, format: 0 }]),
                ]),
              )
            }
          } else if (msg.tag === 'B') {
            const bound = parseBindPayload(msg.payload)
            activeSql = stmtSql.get(bound.stmt) ?? ''
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            if (activeSql === 'BEGIN') {
              txStatus = 'T'
              sock.write(msgCommandComplete('BEGIN'))
            } else if (activeSql === 'ROLLBACK') {
              txStatus = 'I'
              sock.write(msgCommandComplete('ROLLBACK'))
            } else if (activeSql === 'FAIL_IN_TX') {
              txStatus = 'E'
              discardUntilSync = true
              sock.write(
                msgDiagnostic('E', [
                  ['V', 'ERROR'],
                  ['C', '22012'],
                  ['M', 'division by zero'],
                ]),
              )
            } else {
              sock.write(concatChunks([msgDataRow([utf8('1')]), msgCommandComplete('SELECT 1')]))
            }
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
    })

    try {
      const pipe = await client.pipeline([
        { sql: 'BEGIN' },
        { sql: 'FAIL_IN_TX' },
        { sql: 'SELECT 1 AS ok' },
        { sql: 'COMMIT' },
      ])

      assert.equal(pipe.length, 4)
      assert.equal(pipe[0]?.kind, 'ok')
      assert.equal(pipe[1]?.kind, 'err')
      assert.equal(pipe[2]?.kind, 'aborted')
      assert.equal(pipe[3]?.kind, 'aborted')
      assert.equal(client.txStatus, 'E')

      await client.query('ROLLBACK')
      assert.equal(client.txStatus, 'I')

      const healthy = await client.query('SELECT 1 AS ok')
      assert.equal(healthy.rows[0]?.get('ok'), 1)
    } finally {
      await client.close()
      await server.close()
    }
  })

  it('isolates client-side row decode overflow (2004) on item 1 so item 2 still succeeds and connection stays healthy', async () => {
    const server = await startMockPgServer((sock) => {
      const reader = new FrontendFrameReader()
      const stmtSql = new Map<string, string>()
      let activeSql = ''

      sock.on('data', (chunk) => {
        reader.push(chunk)
        const startup = reader.readStartupOrCancel()
        if (startup !== null && startup.kind === 'startup') {
          sock.write(concatChunks([msgAuthOk(), msgBackendKeyData(13, 23), msgReadyForQuery('I')]))
        }
        while (true) {
          const msg = reader.nextMessage()
          if (msg === null) break
          if (msg.tag === 'P') {
            const parsed = parseParsePayload(msg.payload)
            stmtSql.set(parsed.stmt, parsed.sql)
            sock.write(msgParseComplete())
          } else if (msg.tag === 'D') {
            const stmtName = readCStringAt(msg.payload, 1).value
            const sql = stmtSql.get(stmtName) ?? ''
            if (sql === 'SELECT_BIG') {
              sock.write(
                concatChunks([
                  msgParameterDescription([]),
                  msgRowDescription([{ name: 'big', typeOid: OID_INT8, format: 0 }]),
                ]),
              )
            } else {
              sock.write(
                concatChunks([
                  msgParameterDescription([]),
                  msgRowDescription([{ name: 'n', typeOid: OID_INT4, format: 0 }]),
                ]),
              )
            }
          } else if (msg.tag === 'B') {
            const bound = parseBindPayload(msg.payload)
            activeSql = stmtSql.get(bound.stmt) ?? ''
            sock.write(msgBindComplete())
          } else if (msg.tag === 'E') {
            if (activeSql === 'SELECT_BIG') {
              sock.write(
                concatChunks([
                  msgDataRow([utf8('9007199254740993')]),
                  msgCommandComplete('SELECT 1'),
                ]),
              )
            } else if (activeSql === 'SELECT_AFTER') {
              sock.write(concatChunks([msgDataRow([utf8('20')]), msgCommandComplete('SELECT 1')]))
            } else if (activeSql === 'SELECT_HEALTH') {
              sock.write(concatChunks([msgDataRow([utf8('30')]), msgCommandComplete('SELECT 1')]))
            } else {
              sock.write(concatChunks([msgDataRow([utf8('10')]), msgCommandComplete('SELECT 1')]))
            }
          } else if (msg.tag === 'S') {
            sock.write(msgReadyForQuery('I'))
          } else if (msg.tag === 'X') {
            sock.end()
          }
        }
      })
    })

    const client = await PgClient.connect({
      host: '127.0.0.1',
      port: server.port,
      user: 'postgres',
      database: 'postgres',
      ssl: { mode: 'disable' },
      int8AsNumber: true,
    })

    try {
      const pipe = await client.pipeline([
        { sql: 'SELECT_FIRST' },
        { sql: 'SELECT_BIG' },
        { sql: 'SELECT_AFTER' },
      ])

      assert.equal(pipe.length, 3)

      const r0 = pipe[0]
      assert.equal(r0?.kind, 'ok')
      if (r0?.kind === 'ok') {
        assert.equal(r0.result.rows[0]?.get('n'), 10)
      }

      const r1 = pipe[1]
      assert.equal(r1?.kind, 'err')
      if (r1?.kind === 'err') {
        assert.ok(r1.error instanceof PgProtocolError)
        assert.equal(r1.error.code, PG_ERR_INT8_OVERFLOW)
      }

      const r2 = pipe[2]
      assert.equal(r2?.kind, 'ok')
      if (r2?.kind === 'ok') {
        assert.equal(r2.result.rows[0]?.get('n'), 20)
      }

      const health = await client.query('SELECT_HEALTH')
      assert.equal(health.rows[0]?.get('n'), 30)
    } finally {
      await client.close()
      await server.close()
    }
  })
})
