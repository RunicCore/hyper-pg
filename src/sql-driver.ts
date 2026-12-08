// Native driver seam and official strict-mode hyper-pg/sql adapter for @exprtlabs/hyper-sql.
// Core only: zero imports from @hyperts/{threads,di,schema}; zero module-level heap state.

import { PgClient } from './client/client.ts'
import type { PgPoolConfig, TimestamptzMode } from './config.ts'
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
  assertNever,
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
import { formatTextArray } from './types/array-lexer.ts'
import type { TypeRegistry } from './types/registry.ts'
import { encodeByteaText, encodeFloatText, encodeIntervalText } from './types/text.ts'
import {
  isPgInterval,
  isPgParamArray,
  isPgTypedParam,
  isPgValueArray,
  type PgParam,
  type PgValue,
} from './types/values.ts'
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
  readonly values?: readonly (PgParam | ArrayBufferView)[] | undefined
  readonly rowMode?: 'array' | undefined
  readonly binary?: boolean | undefined
  readonly signal?: AbortSignal | undefined
}

export interface HyperSqlCompatQueryResult {
  readonly rows: readonly (readonly SqlOutput[])[]
  readonly rowCount: number | null
  readonly command: string
}

export interface HyperSqlCompatClient {
  readonly binaryMode: boolean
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
  forEachRow(
    q: SqlQuery,
    params: readonly SqlValue[],
    onRow: (row: readonly SqlOutput[]) => void,
    options?: SqlQueryOptions,
  ): Promise<void>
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
  commit(options?: SqlQueryOptions): Promise<void>
  rollback(options?: SqlQueryOptions): Promise<void>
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

function formatSqlArrayElement(item: PgParam): string {
  if (item === null) {
    return 'NULL'
  }
  if (typeof item === 'boolean') {
    return item ? 't' : 'f'
  }
  if (typeof item === 'number') {
    return encodeFloatText(item)
  }
  if (typeof item === 'bigint') {
    return item.toString()
  }
  if (typeof item === 'string') {
    return item
  }
  if (item instanceof Date) {
    return item.toISOString()
  }
  if (item instanceof Uint8Array) {
    return encodeByteaText(item)
  }
  if (isPgInterval(item)) {
    return encodeIntervalText(item)
  }
  if (isPgTypedParam(item)) {
    return formatSqlArrayElement(item.value)
  }
  if (isPgParamArray(item)) {
    return formatTextArray(item, formatSqlArrayElement)
  }
  return assertNever(item)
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
  if (isPgValueArray(value)) {
    return formatTextArray(value, formatSqlArrayElement)
  }
  return assertNever(value)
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

function noop(): void {}

function combineAbortSignals(
  baseSignal: AbortSignal | undefined,
  extraSignals: readonly AbortSignal[],
): { readonly signal: AbortSignal | undefined; readonly cleanup: () => void } {
  const unique: AbortSignal[] = []
  if (baseSignal !== undefined) {
    unique.push(baseSignal)
  }
  for (let i = 0; i < extraSignals.length; i++) {
    const s = extraSignals[i]
    if (s !== undefined && !unique.includes(s)) {
      unique.push(s)
    }
  }
  if (unique.length === 0) {
    return { signal: undefined, cleanup: noop }
  }
  if (unique.length === 1) {
    return { signal: unique[0], cleanup: noop }
  }
  const controller = new AbortController()
  for (let i = 0; i < unique.length; i++) {
    const s = unique[i]
    if (s !== undefined && s.aborted) {
      controller.abort()
      return { signal: controller.signal, cleanup: noop }
    }
  }
  const onAbort = (): void => {
    controller.abort()
  }
  for (let i = 0; i < unique.length; i++) {
    const s = unique[i]
    if (s !== undefined) {
      s.addEventListener('abort', onAbort, { once: true })
    }
  }
  return {
    signal: controller.signal,
    cleanup: (): void => {
      for (let i = 0; i < unique.length; i++) {
        const s = unique[i]
        if (s !== undefined) {
          s.removeEventListener('abort', onAbort)
        }
      }
    },
  }
}

type QueuedPipelineEntry =
  | {
      readonly kind: 'all'
      readonly query: SqlQuery
      readonly item: PipelineItem
      readonly signal: AbortSignal | undefined
      readonly resolve: (rows: SqlOutput[][]) => void
      readonly reject: (err: unknown) => void
    }
  | {
      readonly kind: 'one'
      readonly query: SqlQuery
      readonly item: PipelineItem
      readonly signal: AbortSignal | undefined
      readonly resolve: (row: SqlOutput[] | undefined) => void
      readonly reject: (err: unknown) => void
    }
  | {
      readonly kind: 'run'
      readonly query: SqlQuery
      readonly item: PipelineItem
      readonly signal: AbortSignal | undefined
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
        signal: options?.signal,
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
        signal: options?.signal,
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
        signal: options?.signal,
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
    const extraSignals: AbortSignal[] = []
    for (let i = 0; i < batch.length; i++) {
      const entry = batch[i]
      if (entry !== undefined) {
        items.push(entry.item)
        if (entry.signal !== undefined) {
          extraSignals.push(entry.signal)
        }
      }
    }

    const combined = combineAbortSignals(this.queryOpts.signal, extraSignals)
    const batchOpts: QueryOptions =
      combined.signal === this.queryOpts.signal
        ? this.queryOpts
        : {
            rowMode: this.queryOpts.rowMode,
            timeoutMs: this.queryOpts.timeoutMs,
            signal: combined.signal,
          }

    let results: readonly PipelineItemResult[]
    try {
      results = await this.executePipeline(items, batchOpts)
    } catch (err) {
      for (let i = 0; i < batch.length; i++) {
        const entry = batch[i]
        if (entry !== undefined) {
          entry.reject(err)
        }
      }
      return
    } finally {
      combined.cleanup()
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

  async forEachRow(
    q: SqlQuery,
    params: readonly SqlValue[],
    onRow: (row: readonly SqlOutput[]) => void,
    options?: SqlQueryOptions,
  ): Promise<void> {
    this.assertActive()
    const scratchOut: SqlOutput[] = []
    await this.tx.forEachRow(
      q.text,
      toPgParams(params),
      (row: readonly PgValue[]): void => {
        scratchOut.length = row.length
        for (let i = 0; i < row.length; i++) {
          const cell = row[i]
          scratchOut[i] = cell === undefined ? null : normalizeCell(cell)
        }
        onRow(scratchOut)
      },
      sqlOptsToQueryOptions(options),
    )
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

type SavepointState = 'active' | 'committing' | 'closed'

class SavepointSqlTx extends TransactionSqlDb implements PgSqlTx {
  private readonly spName: string
  private state: SavepointState = 'active'

  constructor(tx: PgTransaction, registry: TypeRegistry | undefined, spName: string) {
    super(tx, registry, spName)
    this.spName = spName
  }

  protected override assertActive(): void {
    switch (this.state) {
      case 'active':
        return
      case 'committing':
        throw pgProtocolError(
          PG_ERR_UNEXPECTED_STATE,
          `Savepoint '${this.spName}' commit is already in progress`,
        )
      case 'closed':
        throw pgConnectionError(PG_ERR_CLOSED, 'Transaction handle is closed')
      default:
        assertNever(this.state)
    }
  }

  async commit(options?: SqlQueryOptions): Promise<void> {
    this.assertActive()
    if (options?.signal !== undefined && options.signal.aborted) {
      throw pgTimeoutError(
        PG_ERR_QUERY_CANCELED,
        'Transaction commit was canceled by AbortSignal',
        0,
      )
    }
    this.state = 'committing'
    try {
      await this.tx.query(`RELEASE SAVEPOINT ${this.spName}`, [], sqlOptsToQueryOptions(options))
      this.state = 'closed'
    } catch (err) {
      this.state = 'active'
      throw err
    }
  }

  async rollback(options?: SqlQueryOptions): Promise<void> {
    switch (this.state) {
      case 'closed':
        return
      case 'committing':
        throw pgProtocolError(
          PG_ERR_UNEXPECTED_STATE,
          `Cannot roll back savepoint '${this.spName}' while commit is in progress`,
        )
      case 'active': {
        if (options?.signal !== undefined && options.signal.aborted) {
          throw pgTimeoutError(
            PG_ERR_QUERY_CANCELED,
            'Transaction rollback was canceled by AbortSignal',
            0,
          )
        }
        this.state = 'closed'
        const queryOpts = sqlOptsToQueryOptions(options)
        await this.tx.query(`ROLLBACK TO SAVEPOINT ${this.spName}`, [], queryOpts)
        await this.tx.query(`RELEASE SAVEPOINT ${this.spName}`, [], queryOpts)
        return
      }
      default:
        assertNever(this.state)
    }
  }

  override async [Symbol.asyncDispose](): Promise<void> {
    switch (this.state) {
      case 'closed':
        return
      case 'committing':
        throw pgProtocolError(
          PG_ERR_UNEXPECTED_STATE,
          `Cannot dispose savepoint '${this.spName}' while commit is in progress`,
        )
      case 'active':
        await this.rollback()
        return
      default:
        assertNever(this.state)
    }
  }
}

class TransactionSqlTx extends TransactionSqlDb implements PgSqlTx {
  commit(options?: SqlQueryOptions): Promise<void> {
    return this.tx.commit(options?.signal !== undefined ? { signal: options.signal } : undefined)
  }

  rollback(options?: SqlQueryOptions): Promise<void> {
    return this.tx.rollback(options?.signal !== undefined ? { signal: options.signal } : undefined)
  }

  override [Symbol.asyncDispose](): Promise<void> {
    return this.tx[Symbol.asyncDispose]()
  }
}

export class PgSqlDatabase implements PgSqlDb {
  readonly dialect: 'postgres' = 'postgres'
  private readonly target: PgPool | PgClient
  private readonly ownsPool: boolean

  constructor(target: PgPool | PgClient, ownsPool = false) {
    this.target = target
    this.ownsPool = ownsPool
  }

  async all(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlOutput[][]> {
    if (this.target instanceof PgPool) {
      const acquireOpts = options?.signal !== undefined ? { signal: options.signal } : undefined
      const borrowed = await this.target.acquire(acquireOpts)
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
    const res = await this.target.query(
      q.text,
      toPgParams(params),
      sqlOptsToQueryOptions(options),
    )
    return extractSqlRows(res, this.target.registry)
  }

  async one(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlOutput[] | undefined> {
    if (this.target instanceof PgPool) {
      const acquireOpts = options?.signal !== undefined ? { signal: options.signal } : undefined
      const borrowed = await this.target.acquire(acquireOpts)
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
    const res = await this.target.query(
      q.text,
      toPgParams(params),
      sqlOptsToQueryOptions(options),
    )
    return extractOneRow(q, res, this.target.registry)
  }

  async run(
    q: SqlQuery,
    params: readonly SqlValue[],
    options?: SqlQueryOptions,
  ): Promise<SqlRunResult> {
    if (this.target instanceof PgPool) {
      const acquireOpts = options?.signal !== undefined ? { signal: options.signal } : undefined
      const borrowed = await this.target.acquire(acquireOpts)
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
    const res = await this.target.query(
      q.text,
      toPgParams(params),
      sqlOptsToQueryOptions(options),
    )
    return extractRunResult(q, res)
  }

  /**
   * Executes a query and invokes `onRow` synchronously for each decoded row without
   * allocating a `SqlOutput[][]` matrix.
   *
   * The `row` array passed to `onRow` is reused across rows within this query and
   * must not be retained after `onRow` returns. `onRow` is never awaited.
   */
  async forEachRow(
    q: SqlQuery,
    params: readonly SqlValue[],
    onRow: (row: readonly SqlOutput[]) => void,
    options?: SqlQueryOptions,
  ): Promise<void> {
    const scratchOut: SqlOutput[] = []
    const forwardRow = (row: readonly PgValue[]): void => {
      scratchOut.length = row.length
      for (let i = 0; i < row.length; i++) {
        const cell = row[i]
        scratchOut[i] = cell === undefined ? null : normalizeCell(cell)
      }
      onRow(scratchOut)
    }
    if (this.target instanceof PgPool) {
      const acquireOpts = options?.signal !== undefined ? { signal: options.signal } : undefined
      const borrowed = await this.target.acquire(acquireOpts)
      try {
        await borrowed.client.forEachRow(
          q.text,
          toPgParams(params),
          forwardRow,
          sqlOptsToQueryOptions(options),
        )
      } finally {
        borrowed.release()
      }
      return
    }
    await this.target.forEachRow(
      q.text,
      toPgParams(params),
      forwardRow,
      sqlOptsToQueryOptions(options),
    )
  }

  async transaction<T>(
    body: (tx: PgSqlDb) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T> {
    const txOpts: TransactionOptions | undefined =
      options?.signal !== undefined ? { signal: options.signal } : undefined
    if (this.target instanceof PgPool) {
      const acquireOpts = options?.signal !== undefined ? { signal: options.signal } : undefined
      const borrowed = await this.target.acquire(acquireOpts)
      try {
        return await runTransaction(
          borrowed.client,
          (tx) => body(new TransactionSqlDb(tx, borrowed.client.registry)),
          txOpts,
        )
      } finally {
        borrowed.release()
      }
    }
    const client = this.target
    return await runTransaction(
      client,
      (tx) => body(new TransactionSqlDb(tx, client.registry)),
      txOpts,
    )
  }

  async beginTransaction(options?: SqlQueryOptions | AbortSignal): Promise<PgSqlTx> {
    const signal = extractSignal(options)
    if (signal !== undefined && signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Transaction was canceled by AbortSignal', 0)
    }
    if (this.target instanceof PgPool) {
      const borrowed = await this.target.acquire(signal !== undefined ? { signal } : undefined)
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
    const acquired = await this.target.acquireExclusiveSession()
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
    fn: (conn: PgSqlDatabase) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T> {
    if (this.target instanceof PgPool) {
      const acquireOpts = options?.signal !== undefined ? { signal: options.signal } : undefined
      const borrowed = await this.target.acquire(acquireOpts)
      try {
        return await fn(new PgSqlDatabase(borrowed.client, false))
      } finally {
        borrowed.release()
      }
    }
    if (options?.signal !== undefined && options.signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Operation was canceled by AbortSignal', 0)
    }
    return await fn(this)
  }

  async pipeline<T>(
    fn: (pipe: PgSqlPipeline) => Promise<T>,
    options?: SqlQueryOptions,
  ): Promise<T> {
    if (this.target instanceof PgPool) {
      const acquireOpts = options?.signal !== undefined ? { signal: options.signal } : undefined
      const borrowed = await this.target.acquire(acquireOpts)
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
    const client = this.target
    return await runSqlPipeline(
      (items, opts) => client.pipeline(items, opts),
      client.registry,
      fn,
      options,
    )
  }

  close(): Promise<void> {
    return this.ownsPool && this.target instanceof PgPool ? this.target.close() : Promise.resolve()
  }

  [Symbol.asyncDispose](): Promise<void> {
    return this.close()
  }
}

function assertSqlDbConfig(int8AsNumber: boolean, timestamptzMode: TimestamptzMode): void {
  if (int8AsNumber) {
    throw pgConnectionError(
      PG_ERR_INVALID_CONFIG,
      'createPgSqlDb requires int8AsNumber: false so PostgreSQL int8 decodes as bigint',
    )
  }
  switch (timestamptzMode) {
    case 'date':
    case 'string':
      return
    case 'micros':
      throw pgConnectionError(
        PG_ERR_INVALID_CONFIG,
        "createPgSqlDb requires timestamptzMode: 'date' or 'string' (not 'micros')",
      )
    default:
      assertNever(timestamptzMode)
  }
}

export function createPgSqlDb(target: PgPool | PgClient | PgPoolConfig): PgSqlDatabase {
  if (target instanceof PgPool) {
    assertSqlDbConfig(target.config.int8AsNumber, target.config.timestamptzMode)
    return new PgSqlDatabase(target, false)
  }
  if (target instanceof PgClient) {
    assertSqlDbConfig(target.config.int8AsNumber, target.config.timestamptzMode)
    return new PgSqlDatabase(target, false)
  }
  const pool = new PgPool(target)
  try {
    assertSqlDbConfig(pool.config.int8AsNumber, pool.config.timestamptzMode)
  } catch (err) {
    void pool.close()
    throw err
  }
  return new PgSqlDatabase(pool, true)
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

function toCompatPgParams(
  values: readonly (PgParam | ArrayBufferView)[] | undefined,
): readonly PgParam[] | undefined {
  if (values === undefined || values.length === 0) {
    return undefined
  }
  const out: PgParam[] = []
  for (let i = 0; i < values.length; i++) {
    const v = values[i]
    if (v === undefined || v === null) {
      out.push(null)
    } else if (ArrayBuffer.isView(v)) {
      out.push(
        v instanceof Uint8Array ? v : new Uint8Array(v.buffer, v.byteOffset, v.byteLength),
      )
    } else {
      out.push(v)
    }
  }
  return out
}

class HyperSqlCompatAdapter implements HyperSqlCompatClient {
  readonly binaryMode = true
  private readonly target: PgPool | PgClient

  constructor(target: PgPool | PgClient) {
    this.target = target
  }

  async query(cfg: HyperSqlCompatQueryConfig): Promise<HyperSqlCompatQueryResult> {
    const params = toCompatPgParams(cfg.values)
    const queryOpts: QueryOptions =
      cfg.signal !== undefined ? { rowMode: 'array', signal: cfg.signal } : { rowMode: 'array' }
    if (this.target instanceof PgPool) {
      const acquireOpts = cfg.signal !== undefined ? { signal: cfg.signal } : undefined
      const borrowed = await this.target.acquire(acquireOpts)
      try {
        const res = await borrowed.client.query(cfg.text, params, queryOpts)
        return {
          rows: extractSqlRows(res, borrowed.client.registry),
          rowCount: res.rowCount,
          command: res.command,
        }
      } finally {
        borrowed.release()
      }
    }
    const res = await this.target.query(cfg.text, params, queryOpts)
    return {
      rows: extractSqlRows(res, this.target.registry),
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
  assertSqlDbConfig(target.config.int8AsNumber, target.config.timestamptzMode)
  return new HyperSqlCompatAdapter(target)
}
