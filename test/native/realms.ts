// HyperTS native strict 4-realm serve() test with PgRealmHandle and createPgSqlDb(config).
// Zero module-level heap state, zero casts, zero non-null assertions.

import { connect } from '@hyperts/sys/net'
import { env, exit } from '@hyperts/sys/process'
import { build, freeze, realmLocal, serve, type Shared } from '@hyperts/threads'
import {
  PgRealmHandle,
  realmConfigToPoolConfig,
  type RealmPgConfig,
} from '../../src/realms.ts'
import { createPgSqlDb, type SqlQuery } from '../../src/sql-driver.ts'

function assertCond(cond: boolean, message: string): void {
  if (!cond) {
    throw new Error(`Assertion failed: ${message}`)
  }
}

function httpGetBody(port: number, path: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const sock = connect({ host: '127.0.0.1', port })
    const chunks: Uint8Array[] = []
    let settled = false

    const fail = (err: Error): void => {
      if (settled) return
      settled = true
      sock.destroy()
      reject(err)
    }

    sock.once('error', fail)
    sock.once('connect', () => {
      sock.write(`GET ${path} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`)
    })
    sock.on('data', (chunk) => {
      if (typeof chunk === 'string') {
        chunks.push(new TextEncoder().encode(chunk))
      } else {
        chunks.push(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength))
      }
    })
    sock.once('end', () => {
      if (settled) return
      settled = true
      let total = 0
      for (let i = 0; i < chunks.length; i++) {
        total += chunks[i]?.length ?? 0
      }
      const merged = new Uint8Array(total)
      let off = 0
      for (let i = 0; i < chunks.length; i++) {
        const c = chunks[i]
        if (c === undefined) continue
        merged.set(c, off)
        off += c.length
      }
      const raw = new TextDecoder().decode(merged)
      const sep = raw.indexOf('\r\n\r\n')
      if (sep === -1) {
        reject(new Error(`Malformed HTTP response from ${path}`))
        return
      }
      const statusLineEnd = raw.indexOf('\r\n')
      const statusLine = statusLineEnd === -1 ? raw : raw.slice(0, statusLineEnd)
      if (!statusLine.includes(' 200 ')) {
        reject(new Error(`Expected HTTP 200 from ${path}, got: ${statusLine}`))
        return
      }
      resolve(raw.slice(sep + 4))
    })
  })
}

const sharedCfg = freeze(
  build((): RealmPgConfig => {
    const pgUrl = env['PG_URL']
    if (pgUrl === undefined || pgUrl.length === 0) {
      throw new Error('PG_URL environment variable is required to run test/native/realms.ts')
    }
    return {
      url: pgUrl,
      max: 2,
    }
  }),
)

function makeSqlDb(cfg: Shared<RealmPgConfig>) {
  return createPgSqlDb(realmConfigToPoolConfig(cfg))
}

const realmDb = realmLocal(() => new PgRealmHandle(sharedCfg))
const sqlDb = realmLocal(() => makeSqlDb(sharedCfg))

async function main(): Promise<void> {
  const server = await serve(
    { port: 0, hostname: '127.0.0.1', realms: 4 },
    async (req: Request): Promise<Response> => {
      if (req.url.endsWith('/realm')) {
        const res = await realmDb.get().query('SELECT $1::int4 + 1 AS v', [41], { rowMode: 'array' })
        const v = res.rawRows[0]?.[0]
        const vNum = typeof v === 'number' ? v : -1
        let eachVal = -1
        await realmDb.get().forEachRow('SELECT $1::int4 + 1 AS v', [41], (row) => {
          const cell = row[0]
          if (typeof cell === 'number') {
            eachVal = cell
          }
        })
        return new Response(`${vNum}:${eachVal}`)
      }
      if (req.url.endsWith('/sql')) {
        const q: SqlQuery = {
          name: 'realm_add',
          text: 'SELECT $1::int4 + 2 AS v',
          writes: false,
        }
        const row = await sqlDb.get().one(q, [40])
        let eachVal = -1
        await sqlDb.get().forEachRow(q, [40], (r) => {
          const cell = r[0]
          if (typeof cell === 'number') {
            eachVal = cell
          }
        })
        const first = row !== undefined ? row[0] : undefined
        const firstNum = typeof first === 'number' ? first : -1
        return new Response(`${firstNum}:${eachVal}`)
      }
      return new Response('not found', { status: 404 })
    },
  )

  try {
    const requests: Promise<string>[] = []
    for (let i = 0; i < 16; i++) {
      requests.push(httpGetBody(server.port, '/realm'))
      requests.push(httpGetBody(server.port, '/sql'))
    }
    const bodies = await Promise.all(requests)
    for (let i = 0; i < bodies.length; i++) {
      const body = bodies[i]
      assertCond(body === '42:42', `expected '42:42' for request ${i}, got '${String(body)}'`)
    }
  } finally {
    await server.close()
  }

  console.log('HYPER_PG_NATIVE_REALMS_OK')
  exit(0)
}

await main()
