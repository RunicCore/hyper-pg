// Optional HyperTS multi-realm integration (subpath: hyper-pg/realms).
// Imports @hyperts/threads only; zero module-level runtime state.

import type { Shared } from '@hyperts/threads'
import type {
  PipelineItem,
  PipelineItemResult,
  QueryOptions,
  QueryResult,
  SimpleQueryResult,
} from './client/types.ts'
import type {
  ChannelBindingMode,
  PgPoolConfig,
  PreparedStatementsConfig,
  ResetOnRelease,
  SslConfig,
  SslNegotiation,
  TargetSessionAttrs,
  TimestamptzMode,
} from './config.ts'
import { PG_ERR_CLOSED, pgConnectionError } from './errors.ts'
import { PgPool } from './pool/pool.ts'
import type { PgParam, PgValue } from './types/values.ts'

export interface RealmPgConfig {
  readonly url?: string | undefined
  readonly host?: string | undefined
  readonly port?: number | undefined
  readonly user?: string | undefined
  readonly password?: string | undefined
  readonly database?: string | undefined
  readonly applicationName?: string | undefined
  readonly sslMode?: 'disable' | 'prefer' | 'require' | 'verify-ca' | 'verify-full' | undefined
  readonly sslNegotiation?: SslNegotiation | undefined
  readonly sslCa?: string | undefined
  readonly sslCert?: string | undefined
  readonly sslKey?: string | undefined
  readonly sslServername?: string | undefined
  readonly channelBinding?: ChannelBindingMode | undefined
  readonly targetSessionAttrs?: TargetSessionAttrs | undefined
  readonly min?: number | undefined
  readonly max?: number | undefined
  readonly idleTimeoutMs?: number | undefined
  readonly maxLifetimeMs?: number | undefined
  readonly acquireTimeoutMs?: number | undefined
  readonly connectTimeoutMs?: number | undefined
  readonly queryTimeoutMs?: number | undefined
  readonly pgbouncerMode?: boolean | undefined
  readonly preparedStatementsMax?: number | undefined
  readonly resetOnRelease?: ResetOnRelease | undefined
  readonly int8AsNumber?: boolean | undefined
  readonly timestamptzMode?: TimestamptzMode | undefined
}

interface MutableSslTls {
  negotiation?: SslNegotiation
  ca?: string
  cert?: string
  key?: string
  servername?: string
}

interface MutablePoolConfig {
  url?: string
  host?: string
  port?: number
  user?: string
  password?: string
  database?: string
  applicationName?: string
  ssl?: SslConfig
  channelBinding?: ChannelBindingMode
  targetSessionAttrs?: TargetSessionAttrs
  min?: number
  max?: number
  idleTimeoutMs?: number
  maxLifetimeMs?: number
  acquireTimeoutMs?: number
  connectTimeoutMs?: number
  queryTimeoutMs?: number
  pgbouncerMode?: boolean
  preparedStatements?: PreparedStatementsConfig
  resetOnRelease?: ResetOnRelease
  int8AsNumber?: boolean
  timestamptzMode?: TimestamptzMode
}

function buildRealmSslConfig(cfg: Shared<RealmPgConfig> | RealmPgConfig): SslConfig | undefined {
  const hasAnySsl =
    cfg.sslMode !== undefined ||
    cfg.sslNegotiation !== undefined ||
    cfg.sslCa !== undefined ||
    cfg.sslCert !== undefined ||
    cfg.sslKey !== undefined ||
    cfg.sslServername !== undefined
  if (!hasAnySsl) {
    return undefined
  }
  const mode = cfg.sslMode !== undefined ? cfg.sslMode : 'prefer'
  if (mode === 'disable') {
    return { mode: 'disable' }
  }
  const tls: MutableSslTls = {}
  if (cfg.sslNegotiation !== undefined) tls.negotiation = cfg.sslNegotiation
  if (cfg.sslCa !== undefined) tls.ca = cfg.sslCa
  if (cfg.sslCert !== undefined) tls.cert = cfg.sslCert
  if (cfg.sslKey !== undefined) tls.key = cfg.sslKey
  if (cfg.sslServername !== undefined) tls.servername = cfg.sslServername

  switch (mode) {
    case 'prefer':
      return { mode: 'prefer', ...tls }
    case 'require':
      return { mode: 'require', ...tls }
    case 'verify-ca':
      return { mode: 'verify-ca', ...tls }
    case 'verify-full':
      return { mode: 'verify-full', ...tls }
  }
}

export function realmConfigToPoolConfig(cfg: Shared<RealmPgConfig> | RealmPgConfig): PgPoolConfig {
  const out: MutablePoolConfig = {}
  if (cfg.url !== undefined) out.url = cfg.url
  if (cfg.host !== undefined) out.host = cfg.host
  if (cfg.port !== undefined) out.port = cfg.port
  if (cfg.user !== undefined) out.user = cfg.user
  if (cfg.password !== undefined) out.password = cfg.password
  if (cfg.database !== undefined) out.database = cfg.database
  if (cfg.applicationName !== undefined) out.applicationName = cfg.applicationName

  const ssl = buildRealmSslConfig(cfg)
  if (ssl !== undefined) out.ssl = ssl

  if (cfg.channelBinding !== undefined) out.channelBinding = cfg.channelBinding
  if (cfg.targetSessionAttrs !== undefined) out.targetSessionAttrs = cfg.targetSessionAttrs
  if (cfg.min !== undefined) out.min = cfg.min
  if (cfg.max !== undefined) out.max = cfg.max
  if (cfg.idleTimeoutMs !== undefined) out.idleTimeoutMs = cfg.idleTimeoutMs
  if (cfg.maxLifetimeMs !== undefined) out.maxLifetimeMs = cfg.maxLifetimeMs
  if (cfg.acquireTimeoutMs !== undefined) out.acquireTimeoutMs = cfg.acquireTimeoutMs
  if (cfg.connectTimeoutMs !== undefined) out.connectTimeoutMs = cfg.connectTimeoutMs
  if (cfg.queryTimeoutMs !== undefined) out.queryTimeoutMs = cfg.queryTimeoutMs
  if (cfg.pgbouncerMode !== undefined) out.pgbouncerMode = cfg.pgbouncerMode

  if (cfg.preparedStatementsMax !== undefined) {
    out.preparedStatements =
      cfg.preparedStatementsMax > 0
        ? { kind: 'lru', max: cfg.preparedStatementsMax }
        : { kind: 'unnamed' }
  } else if (cfg.pgbouncerMode === true) {
    out.preparedStatements = { kind: 'unnamed' }
  }

  if (cfg.resetOnRelease !== undefined) out.resetOnRelease = cfg.resetOnRelease
  if (cfg.int8AsNumber !== undefined) out.int8AsNumber = cfg.int8AsNumber
  if (cfg.timestamptzMode !== undefined) out.timestamptzMode = cfg.timestamptzMode
  return out
}

export class PgRealmHandle {
  private readonly cfg: Shared<RealmPgConfig>
  private instance: PgPool | undefined = undefined
  private closed = false

  constructor(cfg: Shared<RealmPgConfig>) {
    this.cfg = cfg
  }

  pool(): PgPool {
    if (this.closed) {
      throw pgConnectionError(PG_ERR_CLOSED, 'PgRealmHandle is closed')
    }
    if (this.instance === undefined) {
      this.instance = new PgPool(realmConfigToPoolConfig(this.cfg))
    }
    return this.instance
  }

  query(
    sql: string,
    params?: readonly PgParam[],
    opts?: QueryOptions,
  ): Promise<QueryResult> {
    return this.pool().query(sql, params, opts)
  }

  forEachRow(
    sql: string,
    params: readonly PgParam[] | undefined,
    onRow: (row: readonly PgValue[]) => void,
    opts?: QueryOptions,
  ): Promise<void> {
    return this.pool().forEachRow(sql, params, onRow, opts)
  }

  simple(sql: string, opts?: QueryOptions): Promise<readonly SimpleQueryResult[]> {
    return this.pool().simple(sql, opts)
  }

  pipeline(
    items: readonly PipelineItem[],
    opts?: QueryOptions,
  ): Promise<readonly PipelineItemResult[]> {
    return this.pool().pipeline(items, opts)
  }

  async queryScalar(sql: string): Promise<string> {
    const res = await this.pool().query(sql, [], { rowMode: 'array' })
    const firstRow = res.rawRows[0]
    if (firstRow === undefined || firstRow.length === 0) {
      return ''
    }
    return String(firstRow[0])
  }

  get isClosed(): boolean {
    return this.closed
  }

  async close(drainTimeoutMs?: number): Promise<void> {
    if (this.closed) {
      return
    }
    this.closed = true
    const current = this.instance
    this.instance = undefined
    if (current !== undefined) {
      await current.close(drainTimeoutMs)
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close()
  }
}
