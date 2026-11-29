// Conformance suite ported from PostgreSQL libpq `001_uri.pl`.
// Verifies canonical postgres:// and postgresql:// URI parsing, multi-host zipping,
// percent-decoding, query parameter handling, and strict negative validation.

import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  PG_ERR_INVALID_CONFIG,
  PG_ERR_MALFORMED_VALUE,
  PG_ERR_TLS_FAILED,
  PgConnectionError,
  PgProtocolError,
  parseConnectionUrl,
  resolveClientConfig,
} from '../../src/index.ts'
import type { ChannelBindingMode, SslConfig, TargetSessionAttrs } from '../../src/index.ts'

function isInvalidConfig(err: unknown): boolean {
  return err instanceof PgConnectionError && err.code === PG_ERR_INVALID_CONFIG
}

function isMalformedValue(err: unknown): boolean {
  return err instanceof PgProtocolError && err.code === PG_ERR_MALFORMED_VALUE
}

describe('libpq URI conformance (001_uri.pl)', () => {
  it('handles default authority, schemes, empty path, and empty port fallbacks', () => {
    const bare = parseConnectionUrl('postgres://')
    assert.deepEqual(bare.hosts, [])
    assert.equal(bare.user, undefined)
    assert.equal(bare.password, undefined)
    assert.equal(bare.database, undefined)

    const resolvedBare = resolveClientConfig({ url: 'postgres://' })
    assert.deepEqual(resolvedBare.hosts, [{ kind: 'tcp', host: '127.0.0.1', port: 5432 }])
    assert.equal(resolvedBare.user, 'postgres')
    assert.equal(resolvedBare.database, 'postgres')

    const withDbOnly = parseConnectionUrl('postgresql:///mydb')
    assert.deepEqual(withDbOnly.hosts, [])
    assert.equal(withDbOnly.database, 'mydb')

    const resolvedDbOnly = resolveClientConfig({ url: 'postgresql:///mydb' })
    assert.deepEqual(resolvedDbOnly.hosts, [{ kind: 'tcp', host: '127.0.0.1', port: 5432 }])
    assert.equal(resolvedDbOnly.database, 'mydb')

    const upperScheme = parseConnectionUrl('POSTGRESQL://alice@')
    assert.equal(upperScheme.user, 'alice')
    assert.equal(upperScheme.database, undefined)
    assert.equal(resolveClientConfig({ url: 'POSTGRESQL://alice@' }).database, 'alice')

    const portOnly = parseConnectionUrl('postgres://:5433/app')
    assert.deepEqual(portOnly.hosts, [{ kind: 'tcp', host: '127.0.0.1', port: 5433 }])
    assert.equal(portOnly.database, 'app')

    const emptyPort = parseConnectionUrl('postgres://db.example.com:/app')
    assert.deepEqual(emptyPort.hosts, [{ kind: 'tcp', host: 'db.example.com', port: 5432 }])

    const emptyPass = parseConnectionUrl('postgres://alice:@localhost/app')
    assert.equal(emptyPass.user, 'alice')
    assert.equal(emptyPass.password, '')
  })

  it('parses IPv6 host literals with default port, explicit port, and zone identifiers', () => {
    const v6Default = parseConnectionUrl('postgres://[::1]/mydb')
    assert.deepEqual(v6Default.hosts, [{ kind: 'tcp', host: '::1', port: 5432 }])
    assert.equal(v6Default.database, 'mydb')

    const v6Port = parseConnectionUrl('postgresql://[::1]:5433/mydb')
    assert.deepEqual(v6Port.hosts, [{ kind: 'tcp', host: '::1', port: 5433 }])

    const v6EmptyPort = parseConnectionUrl('postgres://[::1]:/mydb')
    assert.deepEqual(v6EmptyPort.hosts, [{ kind: 'tcp', host: '::1', port: 5432 }])

    const v6Full = parseConnectionUrl('postgres://[2001:db8:85a3::8a2e:370:7334]:6432/prod')
    assert.deepEqual(v6Full.hosts, [
      { kind: 'tcp', host: '2001:db8:85a3::8a2e:370:7334', port: 6432 },
    ])

    const v6Zone = parseConnectionUrl('postgres://[fe80::1%25en0]:5432/localdb')
    assert.deepEqual(v6Zone.hosts, [{ kind: 'tcp', host: 'fe80::1%en0', port: 5432 }])
  })

  it('parses multi-host authority mixing IPv4, IPv6, hostname, and Unix domain sockets', () => {
    const parsed = parseConnectionUrl(
      'postgres://10.0.0.1:5433,[::1]:5434,%2Fvar%2Frun%2Fpostgresql,replica.internal/app_db',
    )
    assert.deepEqual(parsed.hosts, [
      { kind: 'tcp', host: '10.0.0.1', port: 5433 },
      { kind: 'tcp', host: '::1', port: 5434 },
      { kind: 'unix', path: '/var/run/postgresql' },
      { kind: 'tcp', host: 'replica.internal', port: 5432 },
    ])

    const resolvedPrefer = resolveClientConfig({
      url: 'postgres://10.0.0.1:5433,[::1]:5434,%2Fvar%2Frun%2Fpostgresql/app_db?sslmode=prefer',
    })
    assert.equal(resolvedPrefer.hosts.length, 3)

    // TLS required modes reject Unix domain sockets in host list with PG_ERR_TLS_FAILED
    assert.throws(
      () =>
        resolveClientConfig({
          url: 'postgres://10.0.0.1:5433,%2Fvar%2Frun%2Fpostgresql/app_db?sslmode=require',
        }),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_TLS_FAILED,
    )
  })

  it('zips query host= and port= parameters (1:N, N:N, empty port entries, and authority override)', () => {
    const zipEqual = parseConnectionUrl(
      'postgres:///db?host=10.0.0.1,::1,/tmp/pg&port=5432,5433,5434',
    )
    assert.deepEqual(zipEqual.hosts, [
      { kind: 'tcp', host: '10.0.0.1', port: 5432 },
      { kind: 'tcp', host: '::1', port: 5433 },
      { kind: 'unix', path: '/tmp/pg' },
    ])

    const broadcastPort = parseConnectionUrl('postgres:///db?host=h1,h2,h3&port=6432')
    assert.deepEqual(broadcastPort.hosts, [
      { kind: 'tcp', host: 'h1', port: 6432 },
      { kind: 'tcp', host: 'h2', port: 6432 },
      { kind: 'tcp', host: 'h3', port: 6432 },
    ])

    const defaultPorts = parseConnectionUrl('postgres:///db?host=h1,h2&port=,5435')
    assert.deepEqual(defaultPorts.hosts, [
      { kind: 'tcp', host: 'h1', port: 5432 },
      { kind: 'tcp', host: 'h2', port: 5435 },
    ])

    const authorityWithQueryPorts = parseConnectionUrl(
      'postgres://a.local,b.local,%2Ftmp%2Fsock/db?port=6001,6002,6003',
    )
    assert.deepEqual(authorityWithQueryPorts.hosts, [
      { kind: 'tcp', host: 'a.local', port: 6001 },
      { kind: 'tcp', host: 'b.local', port: 6002 },
      { kind: 'unix', path: '/tmp/sock' },
    ])

    const queryPortsWithoutHost = parseConnectionUrl('postgres:///db?port=5433,5434')
    assert.deepEqual(queryPortsWithoutHost.hosts, [
      { kind: 'tcp', host: '127.0.0.1', port: 5433 },
      { kind: 'tcp', host: '127.0.0.1', port: 5434 },
    ])
  })

  it('decodes percent-encoded user, password, database, socket path, and UTF-8 sequences', () => {
    const url =
      'postgres://alice%40corp%3A1:p%2F%40%3A%25w%C3%A9@%2Fvar%2Frun%2Fpg%252/my%2Fdb%40%3A%251?application_name=app%20%251&options=-c%20search_path%3Dpublic%2Cextra'
    const parsed = parseConnectionUrl(url)
    assert.equal(parsed.user, 'alice@corp:1')
    assert.equal(parsed.password, 'p/@:%wé')
    assert.deepEqual(parsed.hosts, [{ kind: 'unix', path: '/var/run/pg%2' }])
    assert.equal(parsed.database, 'my/db@:%1')
    assert.equal(parsed.applicationName, 'app %1')
    assert.equal(parsed.options, '-c search_path=public,extra')

    const resolved = resolveClientConfig({ url: `${url}&sslmode=disable` })
    assert.equal(resolved.user, 'alice@corp:1')
    assert.equal(resolved.password, 'p/@:%wé')
    assert.equal(resolved.database, 'my/db@:%1')
    assert.equal(resolved.applicationName, 'app %1')
    assert.equal(resolved.options, '-c search_path=public,extra')
  })

  it('parses sslmode, sslnegotiation, channel_binding, all 6 target_session_attrs, connect_timeout, and query overrides', () => {
    const sslCases: readonly (readonly [string, SslConfig])[] = [
      ['sslmode=disable', { mode: 'disable' }],
      ['sslmode=prefer', { mode: 'prefer' }],
      ['sslmode=require', { mode: 'require' }],
      ['sslmode=verify-ca', { mode: 'verify-ca' }],
      ['sslmode=verify-full', { mode: 'verify-full' }],
      ['sslmode=verify-full&sslnegotiation=direct', { mode: 'verify-full', negotiation: 'direct' }],
      ['sslmode=require&sslnegotiation=postgres', { mode: 'require', negotiation: 'postgres' }],
      ['sslnegotiation=direct', { mode: 'prefer', negotiation: 'direct' }],
      ['sslmode=disable&sslnegotiation=direct', { mode: 'disable' }],
    ]
    for (let i = 0; i < sslCases.length; i++) {
      const entry = sslCases[i]
      if (entry === undefined) continue
      const parsed = parseConnectionUrl(`postgres://localhost/db?${entry[0]}`)
      assert.deepEqual(parsed.ssl, entry[1], `ssl query: ${entry[0]}`)
    }

    const cbModes: readonly ChannelBindingMode[] = ['disable', 'prefer', 'require']
    for (let i = 0; i < cbModes.length; i++) {
      const mode = cbModes[i]
      if (mode === undefined) continue
      const resolved = resolveClientConfig({
        url: `postgres://localhost/db?channel_binding=${mode}`,
      })
      assert.equal(resolved.channelBinding, mode)
    }

    const tsaModes: readonly TargetSessionAttrs[] = [
      'any',
      'read-write',
      'read-only',
      'primary',
      'standby',
      'prefer-standby',
    ]
    for (let i = 0; i < tsaModes.length; i++) {
      const mode = tsaModes[i]
      if (mode === undefined) continue
      const resolved = resolveClientConfig({
        url: `postgres://localhost/db?target_session_attrs=${mode}`,
      })
      assert.equal(resolved.targetSessionAttrs, mode)
    }

    const withMeta = resolveClientConfig({
      url: 'postgres://u1:p1@localhost/db1?user=u2&password=p2&dbname=db2&application_name=conformance&connect_timeout=7&options=-c%20work_mem%3D16MB',
    })
    assert.equal(withMeta.user, 'u2')
    assert.equal(withMeta.password, 'p2')
    assert.equal(withMeta.database, 'db2')
    assert.equal(withMeta.applicationName, 'conformance')
    assert.equal(withMeta.connectTimeoutMs, 7000)
    assert.equal(withMeta.options, '-c work_mem=16MB')

    const zeroTimeout = resolveClientConfig({
      url: 'postgres://localhost/db?connect_timeout=0',
    })
    assert.equal(zeroTimeout.connectTimeoutMs, 0)
  })

  it('rejects bad schemes, invalid ports, mismatched counts, bad percent escapes, NUL bytes, unclosed IPv6, and invalid enum options', () => {
    const invalidConfigUrls: readonly string[] = [
      // Bad / missing schemes
      'http://localhost/db',
      'mysql://localhost/db',
      'localhost:5432/db',
      '://localhost/db',
      // Invalid authority ports
      'postgres://localhost:0/db',
      'postgres://localhost:65536/db',
      'postgres://localhost:-1/db',
      'postgres://localhost:abc/db',
      'postgres://[::1]:0/db',
      'postgres://[::1]:65536/db',
      'postgres://[::1]:-1/db',
      'postgres://[::1]:abc/db',
      // Invalid query ports
      'postgres:///db?host=localhost&port=0',
      'postgres:///db?host=localhost&port=65536',
      'postgres:///db?host=localhost&port=-1',
      'postgres:///db?host=localhost&port=abc',
      // Mismatched host/port counts
      'postgres:///db?host=h1,h2&port=5432,5433,5434',
      'postgres:///db?host=h1,h2,h3&port=5432,5433',
      'postgres://h1,h2,h3/db?port=5432,5433',
      // Malformed percent escapes
      'postgres://user%ZZ@localhost/db',
      'postgres://user%2@localhost/db',
      'postgres://localhost/db%2',
      'postgres://localhost/db?application_name=%GG',
      'postgres://localhost/db?options=abc%',
      // Unclosed / empty / malformed IPv6
      'postgres://[::1/db',
      'postgres://[]/db',
      'postgres://[::1]5432/db',
      // Invalid TLS / SCRAM / HA / timeout query parameters
      'postgres://localhost/db?sslmode=allow',
      'postgres://localhost/db?sslmode=bogus',
      'postgres://localhost/db?sslnegotiation=fast',
      'postgres://localhost/db?channel_binding=always',
      'postgres://localhost/db?target_session_attrs=master',
      'postgres://localhost/db?connect_timeout=-1',
      'postgres://localhost/db?connect_timeout=abc',
      'postgres://localhost/db?connect_timeout=',
    ]

    for (let i = 0; i < invalidConfigUrls.length; i++) {
      const bad = invalidConfigUrls[i]
      if (bad === undefined) continue
      assert.throws(() => parseConnectionUrl(bad), isInvalidConfig, `expected 1006 for: ${bad}`)
    }

    // Direct numeric port validation in resolveClientConfig
    const badPorts: readonly number[] = [0, 65536, -1, 1.5, Number.NaN]
    for (let i = 0; i < badPorts.length; i++) {
      const p = badPorts[i]
      if (p === undefined) continue
      assert.throws(() => resolveClientConfig({ port: p }), isInvalidConfig, `port ${p}`)
    }

    // Embedded NUL bytes (%00) rejected with PG_ERR_MALFORMED_VALUE (2002)
    const nulUrls: readonly string[] = [
      'postgres://al%00ice@localhost/db',
      'postgres://alice:pa%00ss@localhost/db',
      'postgres://local%00host/db',
      'postgres://%2Ftmp%2Fpg%00sock/db?sslmode=disable',
      'postgres://localhost/my%00db',
      'postgres://localhost/db?application_name=app%00name',
      'postgres://localhost/db?options=-c%20x%00y',
    ]
    for (let i = 0; i < nulUrls.length; i++) {
      const nulUrl = nulUrls[i]
      if (nulUrl === undefined) continue
      assert.throws(
        () => resolveClientConfig({ url: nulUrl }),
        isMalformedValue,
        `expected 2002 for NUL URL: ${nulUrl}`,
      )
    }
  })
})
