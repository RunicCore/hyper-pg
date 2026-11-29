import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  PG_ERR_NO_MATCHING_HOST,
  PgConnectionError,
  PgPool,
  connectWithHa,
  parseConnectionUrl,
  resolveClientConfig,
  verifySessionAttrs,
} from '../../src/index.ts'
import type { PgHostEndpoint, SslConfig } from '../../src/index.ts'

const DISABLE_SSL: SslConfig = { mode: 'disable' }

const PG_PRIMARY_URL = process.env['PG_PRIMARY_URL']
const PG_STANDBY_URL = process.env['PG_STANDBY_URL']
const PG_RO_PRIMARY_URL = process.env['PG_RO_PRIMARY_URL']

function firstEndpoint(url: string): PgHostEndpoint {
  const parsed = parseConnectionUrl(url)
  const ep = parsed.hosts[0]
  if (ep === undefined) {
    throw new Error(`No host found in URL: ${url}`)
  }
  return ep
}

describe('PostgreSQL 17 Multi-Host HA (all 6 libpq targetSessionAttrs modes)', () => {
  it('selects primary vs standby accurately across any, read-write, read-only, primary, standby, prefer-standby', async (t) => {
    if (PG_PRIMARY_URL === undefined || PG_STANDBY_URL === undefined) {
      t.skip('PG_PRIMARY_URL or PG_STANDBY_URL not set')
      return
    }

    const primaryParsed = parseConnectionUrl(PG_PRIMARY_URL)
    const primaryEp = firstEndpoint(PG_PRIMARY_URL)
    const standbyEp = firstEndpoint(PG_STANDBY_URL)

    const baseCreds = {
      user: primaryParsed.user ?? 'postgres',
      password: primaryParsed.password ?? 'hyperpg_secret',
      database: primaryParsed.database ?? 'hyperpg_test',
      ssl: DISABLE_SSL,
    }

    // 1. 'any': picks first reachable host (standby when listed first)
    const cAny = await connectWithHa(
      resolveClientConfig({
        ...baseCreds,
        hosts: [standbyEp, primaryEp],
        targetSessionAttrs: 'any',
      }),
    )
    try {
      const r = await cAny.query('SELECT pg_is_in_recovery() AS rec')
      assert.equal(r.rows[0]?.get('rec'), true)
    } finally {
      await cAny.close()
    }

    // 2. 'read-write': skips standby and connects to primary
    const cRw = await connectWithHa(
      resolveClientConfig({
        ...baseCreds,
        hosts: [standbyEp, primaryEp],
        targetSessionAttrs: 'read-write',
      }),
    )
    try {
      const r = await cRw.query('SELECT pg_is_in_recovery() AS rec')
      assert.equal(r.rows[0]?.get('rec'), false)
      assert.equal(await verifySessionAttrs(cRw, 'read-write'), true)
      assert.equal(await verifySessionAttrs(cRw, 'primary'), true)
      assert.equal(await verifySessionAttrs(cRw, 'standby'), false)
    } finally {
      await cRw.close()
    }

    // 3. 'read-only': skips primary and connects to standby
    const cRo = await connectWithHa(
      resolveClientConfig({
        ...baseCreds,
        hosts: [primaryEp, standbyEp],
        targetSessionAttrs: 'read-only',
      }),
    )
    try {
      const r = await cRo.query('SELECT pg_is_in_recovery() AS rec')
      assert.equal(r.rows[0]?.get('rec'), true)
    } finally {
      await cRo.close()
    }

    // 4. 'primary': skips standby and connects to primary
    const cPrimary = await connectWithHa(
      resolveClientConfig({
        ...baseCreds,
        hosts: [standbyEp, primaryEp],
        targetSessionAttrs: 'primary',
      }),
    )
    try {
      const r = await cPrimary.query('SELECT pg_is_in_recovery() AS rec')
      assert.equal(r.rows[0]?.get('rec'), false)
    } finally {
      await cPrimary.close()
    }

    // 5. 'standby': skips primary and connects to standby
    const cStandby = await connectWithHa(
      resolveClientConfig({
        ...baseCreds,
        hosts: [primaryEp, standbyEp],
        targetSessionAttrs: 'standby',
      }),
    )
    try {
      const r = await cStandby.query('SELECT pg_is_in_recovery() AS rec')
      assert.equal(r.rows[0]?.get('rec'), true)
    } finally {
      await cStandby.close()
    }

    // 6a. 'prefer-standby' Pass 1: prefers standby even when primary is listed first
    const cPref1 = await connectWithHa(
      resolveClientConfig({
        ...baseCreds,
        hosts: [primaryEp, standbyEp],
        targetSessionAttrs: 'prefer-standby',
      }),
    )
    try {
      const r = await cPref1.query('SELECT pg_is_in_recovery() AS rec')
      assert.equal(r.rows[0]?.get('rec'), true)
    } finally {
      await cPref1.close()
    }

    // 6b. 'prefer-standby' Pass 2: falls back to primary when no standby is in list
    const cPref2 = await connectWithHa(
      resolveClientConfig({
        ...baseCreds,
        hosts: [primaryEp],
        targetSessionAttrs: 'prefer-standby',
      }),
    )
    try {
      const r = await cPref2.query('SELECT pg_is_in_recovery() AS rec')
      assert.equal(r.rows[0]?.get('rec'), false)
    } finally {
      await cPref2.close()
    }

    // 7. Rejects with PG_ERR_NO_MATCHING_HOST (1007) when only standby is given for read-write
    await assert.rejects(
      () =>
        connectWithHa(
          resolveClientConfig({
            ...baseCreds,
            hosts: [standbyEp],
            targetSessionAttrs: 'read-write',
          }),
        ),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_NO_MATCHING_HOST,
    )
  })

  it('distinguishes primary vs read-write for pg_ro role (default_transaction_read_only=on on Primary)', async (t) => {
    if (PG_RO_PRIMARY_URL === undefined) {
      t.skip('PG_RO_PRIMARY_URL not set')
      return
    }

    const roParsed = parseConnectionUrl(PG_RO_PRIMARY_URL)
    const primaryEp = firstEndpoint(PG_RO_PRIMARY_URL)

    const roCreds = {
      hosts: [primaryEp],
      user: roParsed.user ?? 'pg_ro',
      password: roParsed.password ?? 'ro_secret',
      database: roParsed.database ?? 'hyperpg_test',
      ssl: DISABLE_SSL,
    }

    // Matches 'primary'
    const cPrimary = await connectWithHa(
      resolveClientConfig({ ...roCreds, targetSessionAttrs: 'primary' }),
    )
    try {
      const r = await cPrimary.query('SELECT pg_is_in_recovery() AS rec')
      assert.equal(r.rows[0]?.get('rec'), false)
      assert.equal(await verifySessionAttrs(cPrimary, 'primary'), true)
      assert.equal(await verifySessionAttrs(cPrimary, 'read-only'), true)
      assert.equal(await verifySessionAttrs(cPrimary, 'read-write'), false)
      assert.equal(await verifySessionAttrs(cPrimary, 'standby'), false)
    } finally {
      await cPrimary.close()
    }

    // Matches 'read-only'
    const cRo = await connectWithHa(
      resolveClientConfig({ ...roCreds, targetSessionAttrs: 'read-only' }),
    )
    try {
      const r = await cRo.query('SHOW transaction_read_only')
      assert.equal(r.rows[0]?.get('transaction_read_only'), 'on')
    } finally {
      await cRo.close()
    }

    // Rejects 'read-write' with 1007
    await assert.rejects(
      () =>
        connectWithHa(
          resolveClientConfig({ ...roCreds, targetSessionAttrs: 'read-write' }),
        ),
      (err: unknown) => err instanceof PgConnectionError && err.code === PG_ERR_NO_MATCHING_HOST,
    )

    // PgPool also enforces targetSessionAttrs end-to-end
    const pool = new PgPool({ ...roCreds, targetSessionAttrs: 'primary', max: 2 })
    try {
      const res = await pool.query('SELECT current_user AS u')
      assert.equal(res.rows[0]?.get('u'), 'ro_user')
    } finally {
      await pool.close()
    }
  })
})
