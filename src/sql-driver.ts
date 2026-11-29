// Native driver seam for @exprtlabs/hyper-sql.
// Core only: zero imports from @hyperts/{threads,di,schema}; zero module-level heap state.

import { PgClient } from './client/client.ts'
import type { PreparedStatement, QueryOptions, QueryResult } from './client/types.ts'
import { PG_ERR_CLOSED, pgConnectionError } from './errors.ts'
import { PgTransaction, runTransaction, type TransactionOptions } from './features/transaction.ts'
import { PgPool } from './pool/pool.ts'
import type { PgParam, PgValue } from './types/values.ts'
import type { PgFieldDescription } from './wire/messages.ts'

export interface PgSqlExecResult {
  readonly command: string
  readonly rowCount: number | null
}

export interface PgSqlDriver {
  queryRows(
    sql: string,
    params?: readonly PgParam[],
    opts?: QueryOptions,
  ): Promise<readonly (readonly PgValue[])[]>
  exec(
    sql: string,
    params?: readonly PgParam[],
    opts?: QueryOptions,
  ): Promise<PgSqlExecResult>
  transaction<T>(
    fn: (tx: PgSqlDriver) => Promise<T>,
    opts?: TransactionOptions,
  ): Promise<T>
  prepare(
    sql: string,
    paramOids?: readonly number[],
    opts?: QueryOptions,
  ): Promise<PreparedStatement>
}

export interface HyperSqlCompatQueryConfig {
  readonly text: string
  readonly values?: readonly PgParam[] | undefined
  readonly rowMode?: 'array' | undefined
}

export interface HyperSqlCompatQueryResult {
  readonly rows: readonly (readonly PgValue[])[]
  readonly rowCount: number | null
  readonly command: string
}

export interface HyperSqlCompatClient {
  query(cfg: HyperSqlCompatQueryConfig): Promise<HyperSqlCompatQueryResult>
}

function withArrayRowMode(opts: QueryOptions | undefined): QueryOptions {
  if (opts === undefined) {
    return { rowMode: 'array' }
  }
  const out: {
    signal?: AbortSignal
    timeoutMs?: number
    rowMode: 'array'
  } = { rowMode: 'array' }
  if (opts.signal !== undefined) out.signal = opts.signal
  if (opts.timeoutMs !== undefined) out.timeoutMs = opts.timeoutMs
  return out
}

class PooledPreparedStatement implements PreparedStatement {
  readonly name: string
  readonly sql: string
  readonly paramOids: readonly number[]
  readonly fields: readonly PgFieldDescription[]
  private readonly inner: PreparedStatement
  private readonly releaseClient: () => void
  private released = false

  constructor(inner: PreparedStatement, releaseClient: () => void) {
    this.name = inner.name
    this.sql = inner.sql
    this.paramOids = inner.paramOids
    this.fields = inner.fields
    this.inner = inner
    this.releaseClient = releaseClient
  }

  execute(params?: readonly PgParam[], opts?: QueryOptions): Promise<QueryResult> {
    return this.inner.execute(params, opts)
  }

  async close(): Promise<void> {
    if (this.released) {
      return
    }
    this.released = true
    try {
      await this.inner.close()
    } finally {
      this.releaseClient()
    }
  }
}

class TransactionPreparedStatement implements PreparedStatement {
  readonly name: string
  readonly sql: string
  readonly paramOids: readonly number[]
  readonly fields: readonly PgFieldDescription[]
  private readonly tx: PgTransaction
  private closed = false

  constructor(tx: PgTransaction, sql: string, paramOids: readonly number[]) {
    this.name = ''
    this.sql = sql
    this.paramOids = paramOids
    this.fields = []
    this.tx = tx
  }

  execute(params?: readonly PgParam[], opts?: QueryOptions): Promise<QueryResult> {
    if (this.closed) {
      return Promise.reject(
        pgConnectionError(PG_ERR_CLOSED, 'Prepared statement has been closed'),
      )
    }
    return this.tx.query(this.sql, params, opts)
  }

  close(): Promise<void> {
    this.closed = true
    return Promise.resolve()
  }
}

class TransactionSqlDriver implements PgSqlDriver {
  private readonly tx: PgTransaction

  constructor(tx: PgTransaction) {
    this.tx = tx
  }

  async queryRows(
    sql: string,
    params?: readonly PgParam[],
    opts?: QueryOptions,
  ): Promise<readonly (readonly PgValue[])[]> {
    const res = await this.tx.query(sql, params, withArrayRowMode(opts))
    return res.rawRows
  }

  async exec(
    sql: string,
    params?: readonly PgParam[],
    opts?: QueryOptions,
  ): Promise<PgSqlExecResult> {
    const res = await this.tx.query(sql, params, withArrayRowMode(opts))
    return { command: res.command, rowCount: res.rowCount }
  }

  transaction<T>(fn: (tx: PgSqlDriver) => Promise<T>): Promise<T> {
    return this.tx.savepoint((sp) => fn(new TransactionSqlDriver(sp)))
  }

  prepare(
    sql: string,
    paramOids?: readonly number[],
  ): Promise<PreparedStatement> {
    return Promise.resolve(new TransactionPreparedStatement(this.tx, sql, paramOids ?? []))
  }
}

class ClientSqlDriver implements PgSqlDriver {
  private readonly client: PgClient

  constructor(client: PgClient) {
    this.client = client
  }

  async queryRows(
    sql: string,
    params?: readonly PgParam[],
    opts?: QueryOptions,
  ): Promise<readonly (readonly PgValue[])[]> {
    const res = await this.client.query(sql, params, withArrayRowMode(opts))
    return res.rawRows
  }

  async exec(
    sql: string,
    params?: readonly PgParam[],
    opts?: QueryOptions,
  ): Promise<PgSqlExecResult> {
    const res = await this.client.query(sql, params, withArrayRowMode(opts))
    return { command: res.command, rowCount: res.rowCount }
  }

  transaction<T>(
    fn: (tx: PgSqlDriver) => Promise<T>,
    opts?: TransactionOptions,
  ): Promise<T> {
    return runTransaction(this.client, (tx) => fn(new TransactionSqlDriver(tx)), opts)
  }

  prepare(
    sql: string,
    paramOids?: readonly number[],
    opts?: QueryOptions,
  ): Promise<PreparedStatement> {
    return this.client.prepare(sql, paramOids, opts)
  }
}

class PoolSqlDriver implements PgSqlDriver {
  private readonly pool: PgPool

  constructor(pool: PgPool) {
    this.pool = pool
  }

  async queryRows(
    sql: string,
    params?: readonly PgParam[],
    opts?: QueryOptions,
  ): Promise<readonly (readonly PgValue[])[]> {
    const res = await this.pool.query(sql, params, withArrayRowMode(opts))
    return res.rawRows
  }

  async exec(
    sql: string,
    params?: readonly PgParam[],
    opts?: QueryOptions,
  ): Promise<PgSqlExecResult> {
    const res = await this.pool.query(sql, params, withArrayRowMode(opts))
    return { command: res.command, rowCount: res.rowCount }
  }

  transaction<T>(
    fn: (tx: PgSqlDriver) => Promise<T>,
    opts?: TransactionOptions,
  ): Promise<T> {
    return this.pool.transaction((tx) => fn(new TransactionSqlDriver(tx)), opts)
  }

  async prepare(
    sql: string,
    paramOids?: readonly number[],
    opts?: QueryOptions,
  ): Promise<PreparedStatement> {
    const acquireOpts = opts?.signal !== undefined ? { signal: opts.signal } : undefined
    const borrowed = await this.pool.acquire(acquireOpts)
    try {
      const stmt = await borrowed.client.prepare(sql, paramOids, opts)
      return new PooledPreparedStatement(stmt, () => borrowed.release())
    } catch (err) {
      borrowed.release()
      throw err
    }
  }
}

class HyperSqlCompatAdapter implements HyperSqlCompatClient {
  private readonly target: PgPool | PgClient

  constructor(target: PgPool | PgClient) {
    this.target = target
  }

  async query(cfg: HyperSqlCompatQueryConfig): Promise<HyperSqlCompatQueryResult> {
    const res =
      this.target instanceof PgPool
        ? await this.target.query(cfg.text, cfg.values, { rowMode: 'array' })
        : await this.target.query(cfg.text, cfg.values, { rowMode: 'array' })
    return {
      rows: res.rawRows,
      rowCount: res.rowCount,
      command: res.command,
    }
  }
}

export function createPgSqlDriver(target: PgPool | PgClient): PgSqlDriver {
  if (target instanceof PgPool) {
    return new PoolSqlDriver(target)
  }
  return new ClientSqlDriver(target)
}

export function createHyperSqlCompatClient(target: PgPool | PgClient): HyperSqlCompatClient {
  return new HyperSqlCompatAdapter(target)
}
