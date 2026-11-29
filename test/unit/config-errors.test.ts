import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  parseConnectionUrl,
  resolveClientConfig,
  resolvePoolConfig,
} from '../../src/config.ts'
import {
  PG_ERR_CACHED_PLAN_INVALIDATED,
  PG_ERR_CONNECT_TIMEOUT,
  PG_ERR_DATABASE,
  PG_ERR_DB_CANCELED,
  PG_ERR_FATAL,
  PG_ERR_INTEGRITY_CONSTRAINT,
  PG_ERR_INVALID_CONFIG,
  PG_ERR_MALFORMED_VALUE,
  PG_ERR_SCHEMA_DECODE,
  PG_ERR_SERIALIZATION_OR_DEADLOCK,
  PG_ERR_SYNTAX_OR_ACCESS,
  PG_ERR_TLS_FAILED,
  PgConnectionError,
  PgDatabaseError,
  PgProtocolError,
  PgSchemaError,
  PgTimeoutError,
  classifyDatabaseErrorCode,
  parseDiagnosticFields,
  pgConnectionError,
  pgDatabaseError,
  pgProtocolError,
  pgSchemaError,
  pgTimeoutError,
} from '../../src/errors.ts'
import { quoteIdentifier, validateNoNul } from '../../src/ident.ts'

function buildDiagPayload(fields: readonly (readonly [string, string])[]): Uint8Array {
  const encoder = new TextEncoder()
  const parts: Uint8Array[] = []
  let total = 1 // trailing NUL
  for (let i = 0; i < fields.length; i++) {
    const pair = fields[i]
    if (pair === undefined) continue
    const valBytes = encoder.encode(pair[1])
    const chunk = new Uint8Array(1 + valBytes.length + 1)
    chunk[0] = pair[0].charCodeAt(0)
    chunk.set(valBytes, 1)
    chunk[1 + valBytes.length] = 0
    parts.push(chunk)
    total += chunk.length
  }
  const out = new Uint8Array(total)
  let pos = 0
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i]
    if (p === undefined) continue
    out.set(p, pos)
    pos += p.length
  }
  out[pos] = 0
  return out
}

describe('parseConnectionUrl', () => {
  it('parses multi-host authority with IPv4, IPv6, Unix socket, credentials, and query params', () => {
    const parsed = parseConnectionUrl(
      'POSTGRESQL://alice%40corp:p%3As%2Fs@10.0.0.1:5433,[::1]:5434,%2Fvar%2Frun%2Fpostgresql/app_db?sslmode=verify-full&sslnegotiation=direct&channel_binding=require&target_session_attrs=prefer-standby&application_name=hyper-app&connect_timeout=15&options=-c%20search_path%3Dpublic',
    )
    assert.equal(parsed.user, 'alice@corp')
    assert.equal(parsed.password, 'p:s/s')
    assert.equal(parsed.database, 'app_db')
    assert.deepEqual(parsed.hosts, [
      { kind: 'tcp', host: '10.0.0.1', port: 5433 },
      { kind: 'tcp', host: '::1', port: 5434 },
      { kind: 'unix', path: '/var/run/postgresql' },
    ])
    assert.deepEqual(parsed.ssl, { mode: 'verify-full', negotiation: 'direct' })
    assert.equal(parsed.channelBinding, 'require')
    assert.equal(parsed.targetSessionAttrs, 'prefer-standby')
    assert.equal(parsed.applicationName, 'hyper-app')
    assert.equal(parsed.connectTimeoutMs, 15_000)
    assert.equal(parsed.options, '-c search_path=public')
  })

  it('supports query host= and port= zipping (1 port to N hosts and N ports to N hosts)', () => {
    const singlePort = parseConnectionUrl('postgres:///mydb?host=h1,h2,/tmp/pg&port=6432')
    assert.deepEqual(singlePort.hosts, [
      { kind: 'tcp', host: 'h1', port: 6432 },
      { kind: 'tcp', host: 'h2', port: 6432 },
      { kind: 'unix', path: '/tmp/pg' },
    ])

    const zipped = parseConnectionUrl('postgres:///mydb?host=h1,h2&port=5432,5433')
    assert.deepEqual(zipped.hosts, [
      { kind: 'tcp', host: 'h1', port: 5432 },
      { kind: 'tcp', host: 'h2', port: 5433 },
    ])
  })

  it('rejects mismatched host/port counts, invalid schemes, and malformed percent escapes', () => {
    assert.throws(
      () => parseConnectionUrl('postgres:///db?host=h1,h2,h3&port=5432,5433'),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
    assert.throws(
      () => parseConnectionUrl('mysql://localhost/db'),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
    assert.throws(
      () => parseConnectionUrl('postgres://user%ZZ@localhost/db'),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
    assert.throws(
      () => parseConnectionUrl('postgres://localhost/db?sslmode=bogus'),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
  })
})

describe('resolveClientConfig and resolvePoolConfig', () => {
  it('applies documented defaults', () => {
    const client = resolveClientConfig({})
    assert.deepEqual(client.hosts, [{ kind: 'tcp', host: '127.0.0.1', port: 5432 }])
    assert.equal(client.user, 'postgres')
    assert.equal(client.database, 'postgres')
    assert.deepEqual(client.ssl, { mode: 'prefer' })
    assert.equal(client.channelBinding, 'prefer')
    assert.equal(client.connectTimeoutMs, 10_000)
    assert.equal(client.queryTimeoutMs, 0)
    assert.equal(client.cancelGraceMs, 2_000)
    assert.equal(client.maxMessageBytes, 512 * 1024 * 1024)
    assert.deepEqual(client.preparedStatements, { kind: 'lru', max: 512 })
    assert.equal(client.targetSessionAttrs, 'any')
    assert.equal(client.allowCleartextOverPlaintext, false)
    assert.equal(client.int8AsNumber, false)
    assert.equal(client.timestamptzMode, 'date')

    const pool = resolvePoolConfig({})
    assert.equal(pool.min, 0)
    assert.equal(pool.max, 10)
    assert.equal(pool.idleTimeoutMs, 30_000)
    assert.equal(pool.maxLifetimeMs, 3_600_000)
    assert.equal(pool.acquireTimeoutMs, 5_000)
    assert.equal(pool.resetOnRelease, 'none')
    assert.equal(pool.pgbouncerMode, false)
  })

  it('enforces PgBouncer, pool bounds, port, LRU, NUL, and Unix TLS rules', () => {
    const pgb = resolvePoolConfig({ pgbouncerMode: true })
    assert.deepEqual(pgb.preparedStatements, { kind: 'unnamed' })

    assert.throws(
      () => resolvePoolConfig({ pgbouncerMode: true, preparedStatements: { kind: 'lru', max: 16 } }),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
    assert.throws(
      () => resolvePoolConfig({ pgbouncerMode: true, resetOnRelease: 'discard-all' }),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
    assert.throws(
      () => resolvePoolConfig({ min: 5, max: 2 }),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
    assert.throws(
      () => resolvePoolConfig({ min: 0, max: 0 }),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
    assert.throws(
      () => resolveClientConfig({ preparedStatements: { kind: 'lru', max: 0 } }),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
    assert.throws(
      () => resolveClientConfig({ port: 70000 }),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG,
    )
    assert.throws(
      () => resolveClientConfig({ host: '/var/run/postgresql', ssl: { mode: 'require' } }),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_TLS_FAILED,
    )
    const unixOk = resolveClientConfig({ host: '/var/run/postgresql', ssl: { mode: 'prefer' } })
    assert.deepEqual(unixOk.hosts, [{ kind: 'unix', path: '/var/run/postgresql' }])

    assert.throws(
      () => resolveClientConfig({ user: 'bad\0user' }),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
    )
  })
})

describe('quoteIdentifier and validateNoNul', () => {
  it('quotes identifiers, doubles internal quotes, and enforces 63-byte UTF-8 boundary', () => {
    assert.equal(quoteIdentifier('my_channel'), '"my_channel"')
    assert.equal(quoteIdentifier('a"b""c'), '"a""b""""c"')

    const ascii63 = 'a'.repeat(63)
    assert.equal(quoteIdentifier(ascii63), `"${ascii63}"`)

    // 21 x 3-byte UTF-8 char ('\u2603' = snowman) = 63 bytes (allowed)
    const utf8Exact63 = '\u2603'.repeat(21)
    assert.equal(quoteIdentifier(utf8Exact63), `"${utf8Exact63}"`)

    assert.throws(
      () => quoteIdentifier(''),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
    )
    assert.throws(
      () => quoteIdentifier('chan\0nel'),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
    )
    assert.throws(
      () => quoteIdentifier('a'.repeat(64)),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
    )
    assert.throws(
      () => quoteIdentifier('\u2603'.repeat(22)),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
    )
    assert.throws(
      () => validateNoNul('abc\0def', 'test'),
      (err: unknown) => err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE,
    )
  })
})

describe('parseDiagnosticFields and classifyDatabaseErrorCode', () => {
  it('parses non-localized severity, localized severity, numeric positions, and all fields', () => {
    const payload = buildDiagPayload([
      ['S', 'FEHLER'],
      ['V', 'ERROR'],
      ['C', '23505'],
      ['M', 'duplicate key value violates unique constraint "users_email_key"'],
      ['D', 'Key (email)=(a@b.com) already exists.'],
      ['H', 'Use ON CONFLICT DO NOTHING'],
      ['P', '42'],
      ['p', '12'],
      ['q', 'INSERT INTO users ...'],
      ['W', 'PL/pgSQL function foo() line 3'],
      ['s', 'public'],
      ['t', 'users'],
      ['c', 'email'],
      ['d', 'text'],
      ['n', 'users_email_key'],
      ['F', 'nbtinsert.c'],
      ['L', '663'],
      ['R', '_bt_check_unique'],
    ])
    const diag = parseDiagnosticFields(payload, 0, payload.length, new TextDecoder())
    assert.equal(diag.severity, 'ERROR')
    assert.equal(diag.severityLocalized, 'FEHLER')
    assert.equal(diag.sqlState, '23505')
    assert.equal(diag.position, 42)
    assert.equal(diag.internalPosition, 12)
    assert.equal(diag.schema, 'public')
    assert.equal(diag.table, 'users')
    assert.equal(diag.column, 'email')
    assert.equal(diag.dataType, 'text')
    assert.equal(diag.constraint, 'users_email_key')
    assert.equal(diag.routine, '_bt_check_unique')

    const dbErr = pgDatabaseError(diag)
    assert.ok(dbErr instanceof PgDatabaseError)
    assert.equal(dbErr.code, PG_ERR_INTEGRITY_CONSTRAINT)
    assert.equal(dbErr.sqlState, '23505')
  })

  it('classifies all database error categories 4000-4006', () => {
    const decoder = new TextDecoder()
    const mk = (fields: readonly (readonly [string, string])[]) => {
      const p = buildDiagPayload(fields)
      return parseDiagnosticFields(p, 0, p.length, decoder)
    }

    assert.equal(classifyDatabaseErrorCode(mk([['V', 'FATAL'], ['C', '57P01'], ['M', 'terminating']])), PG_ERR_FATAL)
    assert.equal(classifyDatabaseErrorCode(mk([['S', 'PANIC'], ['C', 'XX000'], ['M', 'panic']])), PG_ERR_FATAL)
    assert.equal(classifyDatabaseErrorCode(mk([['V', 'ERROR'], ['C', '40001'], ['M', 'serialization']])), PG_ERR_SERIALIZATION_OR_DEADLOCK)
    assert.equal(classifyDatabaseErrorCode(mk([['V', 'ERROR'], ['C', '40P01'], ['M', 'deadlock']])), PG_ERR_SERIALIZATION_OR_DEADLOCK)
    assert.equal(classifyDatabaseErrorCode(mk([['V', 'ERROR'], ['C', '57014'], ['M', 'canceling']])), PG_ERR_DB_CANCELED)
    assert.equal(
      classifyDatabaseErrorCode(mk([['V', 'ERROR'], ['C', '0A000'], ['R', 'RevalidateCachedQuery'], ['M', 'plan']])),
      PG_ERR_CACHED_PLAN_INVALIDATED,
    )
    assert.equal(
      classifyDatabaseErrorCode(mk([['V', 'ERROR'], ['C', '0A000'], ['M', 'cached plan must not change result type']])),
      PG_ERR_CACHED_PLAN_INVALIDATED,
    )
    assert.equal(
      classifyDatabaseErrorCode(mk([['V', 'ERROR'], ['C', '0A000'], ['M', 'feature not supported']])),
      PG_ERR_DATABASE,
    )
    assert.equal(classifyDatabaseErrorCode(mk([['V', 'ERROR'], ['C', '23503'], ['M', 'fk']])), PG_ERR_INTEGRITY_CONSTRAINT)
    assert.equal(classifyDatabaseErrorCode(mk([['V', 'ERROR'], ['C', '42601'], ['M', 'syntax']])), PG_ERR_SYNTAX_OR_ACCESS)
    assert.equal(classifyDatabaseErrorCode(mk([['V', 'ERROR'], ['C', '22P02'], ['M', 'invalid input']])), PG_ERR_DATABASE)

    // Verify error factory helpers
    assert.ok(pgConnectionError(PG_ERR_INVALID_CONFIG, 'bad', '127.0.0.1:5432') instanceof PgConnectionError)
    assert.ok(pgProtocolError(PG_ERR_MALFORMED_VALUE, 'bad') instanceof PgProtocolError)
    assert.ok(pgTimeoutError(PG_ERR_CONNECT_TIMEOUT, 'timeout', 5000) instanceof PgTimeoutError)
    assert.ok(pgSchemaError(PG_ERR_SCHEMA_DECODE, 'bad row', ['issue1']) instanceof PgSchemaError)
  })
})
