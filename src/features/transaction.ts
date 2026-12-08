// Scoped PgTransaction with handle invalidation, nested savepoints, cursor/COPY integration,
// and SQLSTATE 40001/40P01 retry helper. Zero module-level heap state.

import type { PgClient } from '../client/client.ts'
import type {
  PgExclusiveSession,
  PipelineItem,
  PipelineItemResult,
  QueryOptions,
  QueryResult,
  SimpleQueryResult,
} from '../client/types.ts'
import {
  PG_ERR_CLOSED,
  PG_ERR_INVALID_CONFIG,
  PG_ERR_QUERY_CANCELED,
  PG_ERR_UNEXPECTED_STATE,
  PgDatabaseError,
  pgConnectionError,
  pgProtocolError,
  pgTimeoutError,
} from '../errors.ts'
import type { PgParam, PgValue } from '../types/values.ts'
import type { PgTxStatus } from '../wire/messages.ts'
import {
  copyInOnSession,
  copyOutOnSession,
  type CopyInOptions,
  type CopyInResult,
  type CopyOutOptions,
  type CopyStream,
} from './copy.ts'
import { openCursor, type CursorOptions, type PgCursor } from './cursor.ts'

const DEFAULT_RETRY_MAX_ATTEMPTS = 3
const DEFAULT_RETRY_BASE_DELAY_MS = 25
const DEFAULT_RETRY_MAX_DELAY_MS = 1000

export type IsolationLevel =
  | 'read uncommitted'
  | 'read committed'
  | 'repeatable read'
  | 'serializable'

export interface TransactionOptions {
  readonly isolationLevel?: IsolationLevel | undefined
  readonly readOnly?: boolean | undefined
  readonly deferrable?: boolean | undefined
  readonly signal?: AbortSignal | undefined
}

export interface TransactionRetryOptions extends TransactionOptions {
  readonly maxAttempts?: number | undefined
  readonly baseDelayMs?: number | undefined
  readonly maxDelayMs?: number | undefined
}

export function buildBeginSql(opts?: TransactionOptions): string {
  let sql = 'BEGIN'
  if (opts?.isolationLevel !== undefined) {
    switch (opts.isolationLevel) {
      case 'read uncommitted':
        sql += ' ISOLATION LEVEL READ UNCOMMITTED'
        break
      case 'read committed':
        sql += ' ISOLATION LEVEL READ COMMITTED'
        break
      case 'repeatable read':
        sql += ' ISOLATION LEVEL REPEATABLE READ'
        break
      case 'serializable':
        sql += ' ISOLATION LEVEL SERIALIZABLE'
        break
    }
  }
  if (opts?.readOnly !== undefined) {
    sql += opts.readOnly ? ' READ ONLY' : ' READ WRITE'
  }
  if (opts?.deferrable !== undefined) {
    sql += opts.deferrable ? ' DEFERRABLE' : ' NOT DEFERRABLE'
  }
  return sql
}

export function isRetryableTxError(err: unknown): boolean {
  return err instanceof PgDatabaseError && (err.sqlState === '40001' || err.sqlState === '40P01')
}

function sleepWithAbort(ms: number, signal: AbortSignal | undefined): Promise<void> {
  if (signal !== undefined && signal.aborted) {
    return Promise.reject(
      pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Transaction retry was canceled by AbortSignal', 0),
    )
  }
  if (ms <= 0) {
    return Promise.resolve()
  }
  return new Promise<void>((resolve, reject) => {
    let settled = false
    let abortListener: (() => void) | undefined = undefined
    const cleanup = (): void => {
      if (signal !== undefined && abortListener !== undefined) {
        signal.removeEventListener('abort', abortListener)
        abortListener = undefined
      }
    }
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      cleanup()
      resolve()
    }, ms)
    if (signal !== undefined) {
      abortListener = (): void => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        cleanup()
        reject(
          pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Transaction retry was canceled by AbortSignal', 0),
        )
      }
      signal.addEventListener('abort', abortListener, { once: true })
    }
  })
}

export class PgTransaction {
  private readonly session: PgExclusiveSession
  private readonly onFinish: (() => void) | undefined
  private active = true

  constructor(session: PgExclusiveSession, onFinish?: () => void) {
    this.session = session
    this.onFinish = onFinish
  }

  get isActive(): boolean {
    return this.active
  }

  get txStatus(): PgTxStatus {
    return this.session.txStatus
  }

  invalidate(): void {
    this.active = false
  }

  async commit(opts?: QueryOptions): Promise<void> {
    this.assertActive()
    if (opts?.signal !== undefined && opts.signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Transaction commit was canceled by AbortSignal', 0)
    }
    this.active = false
    try {
      const commitRes = await this.session.query('COMMIT', [], opts)
      if (commitRes.command !== 'COMMIT') {
        throw pgProtocolError(
          PG_ERR_UNEXPECTED_STATE,
          `Transaction was rolled back by server on COMMIT (command='${commitRes.command}')`,
        )
      }
    } catch (err) {
      if (this.session.txStatus !== 'I') {
        try {
          await this.session.query('ROLLBACK')
        } catch {
          // Best-effort rollback if COMMIT failed/canceled while still in transaction
        }
      }
      throw err
    } finally {
      if (this.onFinish !== undefined) {
        this.onFinish()
      }
    }
  }

  async rollback(opts?: QueryOptions): Promise<void> {
    if (!this.active) {
      return
    }
    if (opts?.signal !== undefined && opts.signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Transaction rollback was canceled by AbortSignal', 0)
    }
    this.active = false
    try {
      await this.session.query('ROLLBACK', [], opts)
    } finally {
      if (this.onFinish !== undefined) {
        this.onFinish()
      }
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    if (this.active) {
      await this.rollback()
    }
  }

  async query(
    sql: string,
    params?: readonly PgParam[],
    opts?: QueryOptions,
  ): Promise<QueryResult> {
    this.assertActive()
    return await this.session.query(sql, params, opts)
  }

  async forEachRow(
    sql: string,
    params: readonly PgParam[] | undefined,
    onRow: (row: readonly PgValue[]) => void,
    opts?: QueryOptions,
  ): Promise<void> {
    this.assertActive()
    await this.session.forEachRow(sql, params, onRow, opts)
  }

  async simple(sql: string, opts?: QueryOptions): Promise<readonly SimpleQueryResult[]> {
    this.assertActive()
    return await this.session.simple(sql, opts)
  }

  async pipeline(
    items: readonly PipelineItem[],
    opts?: QueryOptions,
  ): Promise<readonly PipelineItemResult[]> {
    this.assertActive()
    return await this.session.pipeline(items, opts)
  }

  async cursor(
    sql: string,
    params: readonly PgParam[] | undefined,
    opts: CursorOptions,
  ): Promise<PgCursor> {
    this.assertActive()
    return await openCursor(this.session, () => this.active, sql, params ?? [], opts)
  }

  async copyIn(
    sql: string,
    chunks: AsyncIterable<Uint8Array> | Iterable<Uint8Array>,
    opts?: CopyInOptions,
  ): Promise<CopyInResult> {
    this.assertActive()
    return await copyInOnSession(this.session, sql, chunks, opts)
  }

  copyOut(sql: string, opts?: CopyOutOptions): CopyStream {
    this.assertActive()
    return copyOutOnSession(this.session, sql, opts)
  }

  async savepoint<T>(fn: (sp: PgTransaction) => Promise<T>): Promise<T> {
    this.assertActive()
    const spName = this.session.nextSavepointName()
    await this.session.query(`SAVEPOINT ${spName}`)
    const child = new PgTransaction(this.session)
    try {
      const result = await fn(child)
      child.invalidate()
      await this.session.query(`RELEASE SAVEPOINT ${spName}`)
      return result
    } catch (err) {
      child.invalidate()
      try {
        await this.session.query(`ROLLBACK TO SAVEPOINT ${spName}`)
        await this.session.query(`RELEASE SAVEPOINT ${spName}`)
      } catch {
        // Best-effort savepoint rollback; preserve original error
      }
      throw err
    }
  }

  private assertActive(): void {
    if (!this.active) {
      throw pgConnectionError(PG_ERR_CLOSED, 'Transaction handle is closed')
    }
  }
}

export async function runTransaction<T>(
  client: PgClient,
  fn: (tx: PgTransaction) => Promise<T>,
  opts?: TransactionOptions,
): Promise<T> {
  if (opts?.signal !== undefined && opts.signal.aborted) {
    throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Transaction was canceled by AbortSignal', 0)
  }

  const acquired = await client.acquireExclusiveSession()
  const tx = new PgTransaction(acquired.session)
  let began = false

  try {
    const beginOpts: QueryOptions | undefined =
      opts?.signal !== undefined ? { signal: opts.signal } : undefined
    await acquired.session.query(buildBeginSql(opts), [], beginOpts)
    began = true
    const result = await fn(tx)
    tx.invalidate()
    const commitRes = await acquired.session.query('COMMIT')
    if (commitRes.command !== 'COMMIT') {
      throw pgProtocolError(
        PG_ERR_UNEXPECTED_STATE,
        `Transaction was rolled back by server on COMMIT (command='${commitRes.command}')`,
      )
    }
    return result
  } catch (err) {
    tx.invalidate()
    if (began) {
      try {
        await acquired.session.query('ROLLBACK')
      } catch {
        // Best-effort rollback if socket is still alive
      }
    }
    throw err
  } finally {
    tx.invalidate()
    acquired.release()
  }
}

export async function runTransactionWithRetry<T>(
  acquireClient: () => Promise<{ readonly client: PgClient; readonly release: () => void }>,
  fn: (tx: PgTransaction) => Promise<T>,
  opts?: TransactionRetryOptions,
): Promise<T> {
  const maxAttempts =
    opts?.maxAttempts !== undefined ? opts.maxAttempts : DEFAULT_RETRY_MAX_ATTEMPTS
  const baseDelayMs =
    opts?.baseDelayMs !== undefined ? opts.baseDelayMs : DEFAULT_RETRY_BASE_DELAY_MS
  const maxDelayMs =
    opts?.maxDelayMs !== undefined ? opts.maxDelayMs : DEFAULT_RETRY_MAX_DELAY_MS

  if (!Number.isInteger(maxAttempts) || maxAttempts < 1) {
    throw pgConnectionError(
      PG_ERR_INVALID_CONFIG,
      `Transaction retry maxAttempts must be an integer >= 1 (got ${maxAttempts})`,
    )
  }
  if (!Number.isFinite(baseDelayMs) || baseDelayMs < 0) {
    throw pgConnectionError(
      PG_ERR_INVALID_CONFIG,
      `Transaction retry baseDelayMs must be a non-negative finite number (got ${baseDelayMs})`,
    )
  }
  if (!Number.isFinite(maxDelayMs) || maxDelayMs < 0) {
    throw pgConnectionError(
      PG_ERR_INVALID_CONFIG,
      `Transaction retry maxDelayMs must be a non-negative finite number (got ${maxDelayMs})`,
    )
  }

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    if (opts?.signal !== undefined && opts.signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Transaction was canceled by AbortSignal', 0)
    }

    const handle = await acquireClient()
    let retryErr: unknown = undefined
    let shouldRetry = false
    try {
      return await runTransaction(handle.client, fn, opts)
    } catch (err) {
      if (isRetryableTxError(err) && attempt < maxAttempts) {
        retryErr = err
        shouldRetry = true
      } else {
        throw err
      }
    } finally {
      handle.release()
    }

    if (shouldRetry) {
      const exp = Math.min(maxDelayMs, baseDelayMs * Math.pow(2, attempt - 1))
      const jitteredDelay = Math.floor(Math.random() * (exp + 1))
      await sleepWithAbort(jitteredDelay, opts?.signal)
    } else if (retryErr !== undefined) {
      throw retryErr
    }
  }

  throw pgProtocolError(PG_ERR_UNEXPECTED_STATE, 'Transaction retry loop exited unexpectedly')
}
