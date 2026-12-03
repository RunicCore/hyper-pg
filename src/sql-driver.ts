// Native driver seam and official strict-mode hyper-pg/sql adapter for @exprtlabs/hyper-sql.
// Core only: zero imports from @hyperts/{threads,di,schema}; zero module-level heap state.

import { PgClient } from './client/client.ts'
import type { PgPoolConfig } from './config.ts'
import type {
  PipelineItem,
  PipelineItemResult,
  PreparedStatement,
  QueryOptions,
  QueryResult,
} from './client/types.ts'
import {
  PG_ERR_CLOSED,
  PG_ERR_INVALID_CONFIG,
  PG_ERR_QUERY_CANCELED,
  PG_ERR_SCHEMA_ROW_COUNT,
  PG_ERR_UNEXPECTED_STATE,
  pgConnectionError,
  pgProtocolError,
  pgSchemaError,
  pgTimeoutError,
} from './errors.ts'
import {
  PgTransaction,
  runTransaction,
  type TransactionOptions,
} from './features/transaction.ts'
import { PgPool } from './pool/pool.ts'
import {
  OID_BOOL,
  OID_BPCHAR,
  OID_BYTEA,
  OID_CHAR,
  OID_CIDR,
  OID_DATE,
  OID_FLOAT4,
  OID_FLOAT8,
  OID_INET,
  OID_INT2,
  OID_INT4,
  OID_INT8,
  OID_JSON,
  OID_JSONB,
  OID_NAME,
  OID_NUMERIC,
  OID_OID,
  OID_TEXT,
  OID_TIME,
  OID_TIMESTAMP,
  OID_TIMESTAMPTZ,
  OID_TIMETZ,
  OID_UUID,
  OID_VARCHAR,
} from './types/oids.ts'
import type { TypeRegistry } from './types/registry.ts'
import { encodeIntervalText } from './types/text.ts'
import { isPgInterval, type PgParam, type PgValue } from './types/values.ts'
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

// ---------------------------------------------------------------------------
// Official strict-mode hyper-pg/sql adapter (structurally compatible with hyper-sql PgDb)
// ---------------------------------------------------------------------------

export type SqlValue = null | number | bigint | string | ArrayBufferView

export type SqlOutput = null | number | bigint | string | Uint8Array | boolean | Date

export interface SqlQuery {
  readonly name: string
  readonly text: string
  readonly writes: boolean
  readonly readBigInts?: boolean | undefined
}

export type Query = SqlQuery

export interface SqlQueryOptions {
  readonly signal?: AbortSignal | undefined
}

export interface SqlRunResult {
  changes: number
}

export interface PgSqlPipeline {
  all(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlOutput[][]>
  one(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlOutput[] | undefined>
  run(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlRunResult>
}

export interface PgSqlDb extends AsyncDisposable {
  readonly dialect: 'postgres'
  all(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlOutput[][]>
  one(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlOutput[] | undefined>
  run(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlRunResult>
  transaction<T>(
    body: (tx: PgSqlDb) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T>
  beginTransaction(options?: SqlQueryOptions | AbortSignal): Promise<PgSqlTx>
  withConnection<T>(
    fn: (conn: PgSqlDb) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T>
  pipeline<T>(
    fn: (pipe: PgSqlPipeline) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T>
  close(): Promise<void>
  [Symbol.asyncDispose](): Promise<void>
}

export interface PgSqlTx extends PgSqlDb {
  commit(): Promise<void>
  rollback(): Promise<void>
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

function sqlOptsToQueryOptions(opts: SqlQueryOptions | undefined): QueryOptions {
  if (opts?.signal !== undefined) {
    return { rowMode: 'array', signal: opts.signal }
  }
  return { rowMode: 'array' }
}

function extractSignal(
  options: SqlQueryOptions | AbortSignal | undefined,
): AbortSignal | undefined {
  if (options === undefined) {
    return undefined
  }
  if ('aborted' in options) {
    return options
  }
  return options.signal
}

function toPgParam(value: SqlValue): PgParam {
  if (
    value === null ||
    typeof value === 'number' ||
    typeof value === 'bigint' ||
    typeof value === 'string'
  ) {
    return value
  }
  if (value instanceof Uint8Array) {
    return value
  }
  return new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
}

function toPgParams(params: readonly SqlValue[]): readonly PgParam[] {
  if (params.length === 0) {
    return []
  }
  const out: PgParam[] = []
  for (let i = 0; i < params.length; i++) {
    const v = params[i]
    out.push(v === undefined ? null : toPgParam(v))
  }
  return out
}

function isDirectSqlOutputOid(oid: number): boolean {
  switch (oid) {
    case OID_BOOL:
    case OID_BYTEA:
    case OID_CHAR:
    case OID_NAME:
    case OID_INT8:
    case OID_INT2:
    case OID_INT4:
    case OID_TEXT:
    case OID_OID:
    case OID_JSON:
    case OID_CIDR:
    case OID_FLOAT4:
    case OID_FLOAT8:
    case OID_INET:
    case OID_BPCHAR:
    case OID_VARCHAR:
    case OID_DATE:
    case OID_TIME:
    case OID_TIMESTAMP:
    case OID_TIMESTAMPTZ:
    case OID_TIMETZ:
    case OID_NUMERIC:
    case OID_UUID:
    case OID_JSONB:
      return true
    default:
      return false
  }
}

function areRowsDirectSqlOutput(
  rows: readonly (readonly PgValue[])[],
  fields: readonly PgFieldDescription[],
  registry: TypeRegistry | undefined,
): rows is SqlOutput[][] {
  for (let i = 0; i < fields.length; i++) {
    const field = fields[i]
    if (field === undefined) {
      return false
    }
    if (!isDirectSqlOutputOid(field.typeOid)) {
      return false
    }
    if (registry !== undefined && registry.hasCustomCodec(field.typeOid)) {
      return false
    }
  }
  return true
}

function pgValueToJsonCompatible(value: PgValue): unknown {
  if (
    value === null ||
    typeof value === 'boolean' ||
    typeof value === 'number' ||
    typeof value === 'string'
  ) {
    return value
  }
  if (typeof value === 'bigint') {
    return value.toString()
  }
  if (value instanceof Date) {
    return value.toISOString()
  }
  if (value instanceof Uint8Array) {
    const hex: string[] = []
    for (let i = 0; i < value.length; i++) {
      const b = value[i] ?? 0
      hex.push(b.toString(16).padStart(2, '0'))
    }
    return `\\x${hex.join('')}`
  }
  if (Array.isArray(value)) {
    const arr: unknown[] = []
    for (let i = 0; i < value.length; i++) {
      const item = value[i]
      arr.push(item === undefined ? null : pgValueToJsonCompatible(item))
    }
    return arr
  }
  if (isPgInterval(value)) {
    return encodeIntervalText(value)
  }
  return String(value)
}

function normalizeCell(value: PgValue): SqlOutput {
  if (
    value === null ||
    typeof value === 'number' ||
    typeof value === 'bigint' ||
    typeof value === 'string' ||
    typeof value === 'boolean' ||
    value instanceof Uint8Array ||
    value instanceof Date
  ) {
    return value
  }
  if (isPgInterval(value)) {
    return encodeIntervalText(value)
  }
  return JSON.stringify(pgValueToJsonCompatible(value))
}

function normalizeRows(rows: readonly (readonly PgValue[])[]): SqlOutput[][] {
  const out: SqlOutput[][] = []
  for (let r = 0; r < rows.length; r++) {
    const row = rows[r]
    if (row === undefined) continue
    const outRow: SqlOutput[] = []
    for (let c = 0; c < row.length; c++) {
      const cell = row[c]
      outRow.push(cell === undefined ? null : normalizeCell(cell))
    }
    out.push(outRow)
  }
  return out
}

function extractSqlRows(res: QueryResult, registry: TypeRegistry | undefined): SqlOutput[][] {
  if (areRowsDirectSqlOutput(res.rawRows, res.fields, registry)) {
    return res.rawRows
  }
  return normalizeRows(res.rawRows)
}

function extractOneRow(
  q: SqlQuery,
  res: QueryResult,
  registry: TypeRegistry | undefined,
): SqlOutput[] | undefined {
  const rows = extractSqlRows(res, registry)
  if (rows.length > 1) {
    throw pgSchemaError(
      PG_ERR_SCHEMA_ROW_COUNT,
      `Expected at most 1 row for query '${q.name}', got ${rows.length}`,
      [],
    )
  }
  return rows[0]
}

function extractRunResult(q: SqlQuery, res: QueryResult): SqlRunResult {
  if (res.rowCount === null) {
    throw pgProtocolError(
      PG_ERR_UNEXPECTED_STATE,
      `Query '${q.name}' did not return a row count (command='${res.command}')`,
    )
  }
  return { changes: res.rowCount }
}

type QueuedPipelineEntry =
  | {
      readonly kind: 'all'
      readonly query: SqlQuery
      readonly item: PipelineItem
      readonly resolve: (rows: SqlOutput[][]) => void
      readonly reject: (err: unknown) => void
    }
  | {
      readonly kind: 'one'
      readonly query: SqlQuery
      readonly item: PipelineItem
      readonly resolve: (row: SqlOutput[] | undefined) => void
      readonly reject: (err: unknown) => void
    }
  | {
      readonly kind: 'run'
      readonly query: SqlQuery
      readonly item: PipelineItem
      readonly resolve: (res: SqlRunResult) => void
      readonly reject: (err: unknown) => void
    }

class SqlPipelineRunner implements PgSqlPipeline {
  private readonly executePipeline: (
    items: readonly PipelineItem[],
    opts: QueryOptions,
  ) => Promise<readonly PipelineItemResult[]>
  private readonly registry: TypeRegistry | undefined
  private readonly queryOpts: QueryOptions
  private pending: QueuedPipelineEntry[] = []
  private flushScheduled = false
  private inflightFlush: Promise<void> = Promise.resolve()
  private closed = false

  constructor(
    executePipeline: (
      items: readonly PipelineItem[],
      opts: QueryOptions,
    ) => Promise<readonly PipelineItemResult[]>,
    registry: TypeRegistry | undefined,
    queryOpts: QueryOptions,
  ) {
    this.executePipeline = executePipeline
    this.registry = registry
    this.queryOpts = queryOpts
  }

  all(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlOutput[][]> {
    if (this.closed) {
      return Promise.reject(pgConnectionError(PG_ERR_CLOSED, 'Pipeline handle is closed'))
    }
    if (options?.signal !== undefined && options.signal.aborted) {
      return Promise.reject(
        pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Pipeline query was canceled by AbortSignal', 0),
      )
    }
    return new Promise<SqlOutput[][]>((resolve, reject) => {
      this.enqueue({
        kind: 'all',
        query: q,
        item: { sql: q.text, params: toPgParams(params) },
        resolve,
        reject,
      })
    })
  }

  one(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlOutput[] | undefined> {
    if (this.closed) {
      return Promise.reject(pgConnectionError(PG_ERR_CLOSED, 'Pipeline handle is closed'))
    }
    if (options?.signal !== undefined && options.signal.aborted) {
      return Promise.reject(
        pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Pipeline query was canceled by AbortSignal', 0),
      )
    }
    return new Promise<SqlOutput[] | undefined>((resolve, reject) => {
      this.enqueue({
        kind: 'one',
        query: q,
        item: { sql: q.text, params: toPgParams(params) },
        resolve,
        reject,
      })
    })
  }

  run(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlRunResult> {
    if (this.closed) {
      return Promise.reject(pgConnectionError(PG_ERR_CLOSED, 'Pipeline handle is closed'))
    }
    if (options?.signal !== undefined && options.signal.aborted) {
      return Promise.reject(
        pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Pipeline query was canceled by AbortSignal', 0),
      )
    }
    return new Promise<SqlRunResult>((resolve, reject) => {
      this.enqueue({
        kind: 'run',
        query: q,
        item: { sql: q.text, params: toPgParams(params) },
        resolve,
        reject,
      })
    })
  }

  async drain(): Promise<void> {
    if (this.pending.length > 0) {
      this.scheduleFlush()
    }
    await this.inflightFlush
  }

  async closeAndDrain(): Promise<void> {
    this.closed = true
    if (this.pending.length > 0) {
      this.scheduleFlush()
    }
    await this.inflightFlush
  }

  private enqueue(entry: QueuedPipelineEntry): void {
    this.pending.push(entry)
    if (!this.flushScheduled) {
      this.flushScheduled = true
      queueMicrotask(() => {
        this.scheduleFlush()
      })
    }
  }

  private scheduleFlush(): void {
    this.flushScheduled = false
    if (this.pending.length === 0) {
      return
    }
    const batch = this.pending
    this.pending = []
    this.inflightFlush = this.inflightFlush.then(() => this.executeBatch(batch))
  }

  private async executeBatch(batch: readonly QueuedPipelineEntry[]): Promise<void> {
    const items: PipelineItem[] = []
    for (let i = 0; i < batch.length; i++) {
      const entry = batch[i]
      if (entry !== undefined) {
        items.push(entry.item)
      }
    }

    let results: readonly PipelineItemResult[]
    try {
      results = await this.executePipeline(items, this.queryOpts)
    } catch (err) {
      for (let i = 0; i < batch.length; i++) {
        const entry = batch[i]
        if (entry !== undefined) {
          entry.reject(err)
        }
      }
      return
    }

    for (let i = 0; i < batch.length; i++) {
      const entry = batch[i]
      if (entry === undefined) continue
      const res = results[i]
      if (res === undefined || res.kind === 'aborted') {
        entry.reject(
          pgProtocolError(
            PG_ERR_UNEXPECTED_STATE,
            `Pipeline query '${entry.query.name}' was aborted`,
          ),
        )
        continue
      }
      if (res.kind === 'err') {
        entry.reject(res.error)
        continue
      }
      try {
        if (entry.kind === 'all') {
          entry.resolve(extractSqlRows(res.result, this.registry))
        } else if (entry.kind === 'one') {
          entry.resolve(extractOneRow(entry.query, res.result, this.registry))
        } else {
          entry.resolve(extractRunResult(entry.query, res.result))
        }
      } catch (err) {
        entry.reject(err)
      }
    }
  }
}

async function runSqlPipeline<T>(
  executePipeline: (
    items: readonly PipelineItem[],
    opts: QueryOptions,
  ) => Promise<readonly PipelineItemResult[]>,
  registry: TypeRegistry | undefined,
  fn: (pipe: PgSqlPipeline) => Promise<T>,
  options: SqlQueryOptions | undefined,
): Promise<T> {
  if (options?.signal !== undefined && options.signal.aborted) {
    throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Pipeline was canceled by AbortSignal', 0)
  }
  const runner = new SqlPipelineRunner(
    executePipeline,
    registry,
    sqlOptsToQueryOptions(options),
  )
  try {
    const result = await fn(runner)
    await runner.drain()
    return result
  } finally {
    await runner.closeAndDrain()
  }
}

class TransactionSqlDb implements PgSqlDb {
  readonly dialect: 'postgres' = 'postgres'
  protected readonly tx: PgTransaction
  protected readonly registry: TypeRegistry | undefined
  protected readonly spPrefix: string
  private spSeq = 0

  constructor(tx: PgTransaction, registry: TypeRegistry | undefined, spPrefix = '_hpg_sql_sp') {
    this.tx = tx
    this.registry = registry
    this.spPrefix = spPrefix
  }

  protected assertActive(): void {
    // Overridden by SavepointSqlTx
  }

  async all(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlOutput[][]> {
    this.assertActive()
    const res = await this.tx.query(q.text, toPgParams(params), sqlOptsToQueryOptions(options))
    return extractSqlRows(res, this.registry)
  }

  async one(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlOutput[] | undefined> {
    this.assertActive()
    const res = await this.tx.query(q.text, toPgParams(params), sqlOptsToQueryOptions(options))
    return extractOneRow(q, res, this.registry)
  }

  async run(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlRunResult> {
    this.assertActive()
    const res = await this.tx.query(q.text, toPgParams(params), sqlOptsToQueryOptions(options))
    return extractRunResult(q, res)
  }

  transaction<T>(
    body: (tx: PgSqlDb) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T> {
    this.assertActive()
    if (options?.signal !== undefined && options.signal.aborted) {
      return Promise.reject(
        pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Transaction was canceled by AbortSignal', 0),
      )
    }
    return this.tx.savepoint((sp) => body(new TransactionSqlDb(sp, this.registry)))
  }

  async beginTransaction(options?: SqlQueryOptions | AbortSignal): Promise<PgSqlTx> {
    this.assertActive()
    const signal = extractSignal(options)
    if (signal !== undefined && signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Transaction was canceled by AbortSignal', 0)
    }
    this.spSeq += 1
    const spName = `${this.spPrefix}_${this.spSeq}`
    await this.tx.query(`SAVEPOINT ${spName}`, [], signal !== undefined ? { signal } : undefined)
    return new SavepointSqlTx(this.tx, this.registry, spName)
  }

  async withConnection<T>(
    fn: (conn: PgSqlDb) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T> {
    this.assertActive()
    if (options?.signal !== undefined && options.signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Operation was canceled by AbortSignal', 0)
    }
    return await fn(this)
  }

  pipeline<T>(
    fn: (pipe: PgSqlPipeline) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T> {
    this.assertActive()
    return runSqlPipeline(
      (items, opts) => this.tx.pipeline(items, opts),
      this.registry,
      fn,
      options,
    )
  }

  close(): Promise<void> {
    return this[Symbol.asyncDispose]()
  }

  [Symbol.asyncDispose](): Promise<void> {
    return Promise.resolve()
  }
}

class SavepointSqlTx extends TransactionSqlDb implements PgSqlTx {
  private readonly spName: string
  private active = true

  constructor(tx: PgTransaction, registry: TypeRegistry | undefined, spName: string) {
    super(tx, registry, spName)
    this.spName = spName
  }

  protected override assertActive(): void {
    if (!this.active) {
      throw pgConnectionError(PG_ERR_CLOSED, 'Transaction handle is closed')
    }
  }

  async commit(): Promise<void> {
    this.assertActive()
    this.active = false
    await this.tx.query(`RELEASE SAVEPOINT ${this.spName}`)
  }

  async rollback(): Promise<void> {
    if (!this.active) {
      return
    }
    this.active = false
    await this.tx.query(`ROLLBACK TO SAVEPOINT ${this.spName}`)
    await this.tx.query(`RELEASE SAVEPOINT ${this.spName}`)
  }

  override async [Symbol.asyncDispose](): Promise<void> {
    if (this.active) {
      await this.rollback()
    }
  }
}

class TransactionSqlTx extends TransactionSqlDb implements PgSqlTx {
  commit(): Promise<void> {
    return this.tx.commit()
  }

  rollback(): Promise<void> {
    return this.tx.rollback()
  }

  override [Symbol.asyncDispose](): Promise<void> {
    return this.tx[Symbol.asyncDispose]()
  }
}

class ClientSqlDb implements PgSqlDb {
  readonly dialect: 'postgres' = 'postgres'
  private readonly client: PgClient

  constructor(client: PgClient) {
    this.client = client
  }

  async all(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlOutput[][]> {
    const res = await this.client.query(
      q.text,
      toPgParams(params),
      sqlOptsToQueryOptions(options),
    )
    return extractSqlRows(res, this.client.registry)
  }

  async one(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlOutput[] | undefined> {
    const res = await this.client.query(
      q.text,
      toPgParams(params),
      sqlOptsToQueryOptions(options),
    )
    return extractOneRow(q, res, this.client.registry)
  }

  async run(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlRunResult> {
    const res = await this.client.query(
      q.text,
      toPgParams(params),
      sqlOptsToQueryOptions(options),
    )
    return extractRunResult(q, res)
  }

  transaction<T>(
    body: (tx: PgSqlDb) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T> {
    const txOpts: TransactionOptions | undefined =
      options?.signal !== undefined ? { signal: options.signal } : undefined
    return runTransaction(
      this.client,
      (tx) => body(new TransactionSqlDb(tx, this.client.registry)),
      txOpts,
    )
  }

  async beginTransaction(options?: SqlQueryOptions | AbortSignal): Promise<PgSqlTx> {
    const signal = extractSignal(options)
    if (signal !== undefined && signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Transaction was canceled by AbortSignal', 0)
    }
    const acquired = await this.client.acquireExclusiveSession()
    try {
      await acquired.session.query(
        'BEGIN',
        [],
        signal !== undefined ? { signal } : undefined,
      )
    } catch (err) {
      acquired.release()
      throw err
    }
    const pgTx = new PgTransaction(acquired.session, () => acquired.release())
    return new TransactionSqlTx(pgTx, acquired.session.registry)
  }

  async withConnection<T>(
    fn: (conn: PgSqlDb) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T> {
    if (options?.signal !== undefined && options.signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Operation was canceled by AbortSignal', 0)
    }
    return await fn(this)
  }

  pipeline<T>(
    fn: (pipe: PgSqlPipeline) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T> {
    return runSqlPipeline(
      (items, opts) => this.client.pipeline(items, opts),
      this.client.registry,
      fn,
      options,
    )
  }

  close(): Promise<void> {
    return this[Symbol.asyncDispose]()
  }

  [Symbol.asyncDispose](): Promise<void> {
    return Promise.resolve()
  }
}

class PoolSqlDb implements PgSqlDb {
  readonly dialect: 'postgres' = 'postgres'
  private readonly pool: PgPool
  private readonly ownsPool: boolean

  constructor(pool: PgPool, ownsPool = false) {
    this.pool = pool
    this.ownsPool = ownsPool
  }

  async all(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlOutput[][]> {
    const acquireOpts = options?.signal !== undefined ? { signal: options.signal } : undefined
    const borrowed = await this.pool.acquire(acquireOpts)
    try {
      const res = await borrowed.client.query(
        q.text,
        toPgParams(params),
        sqlOptsToQueryOptions(options),
      )
      return extractSqlRows(res, borrowed.client.registry)
    } finally {
      borrowed.release()
    }
  }

  async one(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlOutput[] | undefined> {
    const acquireOpts = options?.signal !== undefined ? { signal: options.signal } : undefined
    const borrowed = await this.pool.acquire(acquireOpts)
    try {
      const res = await borrowed.client.query(
        q.text,
        toPgParams(params),
        sqlOptsToQueryOptions(options),
      )
      return extractOneRow(q, res, borrowed.client.registry)
    } finally {
      borrowed.release()
    }
  }

  async run(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlRunResult> {
    const acquireOpts = options?.signal !== undefined ? { signal: options.signal } : undefined
    const borrowed = await this.pool.acquire(acquireOpts)
    try {
      const res = await borrowed.client.query(
        q.text,
        toPgParams(params),
        sqlOptsToQueryOptions(options),
      )
      return extractRunResult(q, res)
    } finally {
      borrowed.release()
    }
  }

  async transaction<T>(
    body: (tx: PgSqlDb) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T> {
    const acquireOpts = options?.signal !== undefined ? { signal: options.signal } : undefined
    const borrowed = await this.pool.acquire(acquireOpts)
    try {
      const txOpts: TransactionOptions | undefined =
        options?.signal !== undefined ? { signal: options.signal } : undefined
      return await runTransaction(
        borrowed.client,
        (tx) => body(new TransactionSqlDb(tx, borrowed.client.registry)),
        txOpts,
      )
    } finally {
      borrowed.release()
    }
  }

  async beginTransaction(options?: SqlQueryOptions | AbortSignal): Promise<PgSqlTx> {
    const signal = extractSignal(options)
    if (signal !== undefined && signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Transaction was canceled by AbortSignal', 0)
    }
    const borrowed = await this.pool.acquire(signal !== undefined ? { signal } : undefined)
    let acquired: Awaited<ReturnType<PgClient['acquireExclusiveSession']>>
    try {
      acquired = await borrowed.client.acquireExclusiveSession()
    } catch (err) {
      borrowed.release()
      throw err
    }
    try {
      await acquired.session.query(
        'BEGIN',
        [],
        signal !== undefined ? { signal } : undefined,
      )
    } catch (err) {
      acquired.release()
      borrowed.release()
      throw err
    }
    const pgTx = new PgTransaction(acquired.session, () => {
      acquired.release()
      borrowed.release()
    })
    return new TransactionSqlTx(pgTx, acquired.session.registry)
  }

  async withConnection<T>(
    fn: (conn: PgSqlDb) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T> {
    const acquireOpts = options?.signal !== undefined ? { signal: options.signal } : undefined
    const borrowed = await this.pool.acquire(acquireOpts)
    try {
      return await fn(new ClientSqlDb(borrowed.client))
    } finally {
      borrowed.release()
    }
  }

  async pipeline<T>(
    fn: (pipe: PgSqlPipeline) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T> {
    const acquireOpts = options?.signal !== undefined ? { signal: options.signal } : undefined
    const borrowed = await this.pool.acquire(acquireOpts)
    try {
      return await runSqlPipeline(
        (items, opts) => borrowed.client.pipeline(items, opts),
        borrowed.client.registry,
        fn,
        options,
      )
    } finally {
      borrowed.release()
    }
  }

  close(): Promise<void> {
    return this.ownsPool ? this.pool.close() : Promise.resolve()
  }

  [Symbol.asyncDispose](): Promise<void> {
    return this.close()
  }
}

function assertSqlDbConfig(int8AsNumber: boolean, timestamptzMode: string): void {
  if (int8AsNumber) {
    throw pgConnectionError(
      PG_ERR_INVALID_CONFIG,
      'createPgSqlDb requires int8AsNumber: false so PostgreSQL int8 decodes as bigint',
    )
  }
  if (timestamptzMode !== 'date') {
    throw pgConnectionError(
      PG_ERR_INVALID_CONFIG,
      "createPgSqlDb requires timestamptzMode: 'date' so PostgreSQL timestamptz decodes as Date",
    )
  }
}

export function createPgSqlDb(target: PgPool | PgClient | PgPoolConfig): PgSqlDb {
  if (target instanceof PgPool) {
    assertSqlDbConfig(target.config.int8AsNumber, target.config.timestamptzMode)
    return new PoolSqlDb(target, false)
  }
  if (target instanceof PgClient) {
    assertSqlDbConfig(target.config.int8AsNumber, target.config.timestamptzMode)
    return new ClientSqlDb(target)
  }
  assertSqlDbConfig(target.int8AsNumber === true, target.timestamptzMode ?? 'date')
  const pool = new PgPool(target)
  assertSqlDbConfig(pool.config.int8AsNumber, pool.config.timestamptzMode)
  return new PoolSqlDb(pool, true)
}

// ---------------------------------------------------------------------------
// Legacy PgSqlDriver & HyperSqlCompatClient adapters
// ---------------------------------------------------------------------------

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
