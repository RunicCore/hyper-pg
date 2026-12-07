// Core query, pipeline, prepared statement, and exclusive session interfaces for PgClient.

import type { ResolvedClientConfig } from '../config.ts'
import type { PgDiagnosticFields, PgError } from '../errors.ts'
import type { TypeRegistry } from '../types/registry.ts'
import type { PgParam, PgValue } from '../types/values.ts'
import type { BackendMessage, PgFieldDescription, PgTxStatus } from '../wire/messages.ts'

export type PgRow = ReadonlyMap<string, PgValue>

export type PgRowMode = 'map' | 'array' | 'both'

export interface QueryOptions {
  readonly signal?: AbortSignal | undefined
  readonly timeoutMs?: number | undefined
  readonly rowMode?: PgRowMode | undefined
}

export interface QueryResult {
  readonly command: string
  readonly rowCount: number | null
  readonly fields: readonly PgFieldDescription[]
  readonly rows: readonly PgRow[]
  readonly rawRows: readonly (readonly PgValue[])[]
}

export type SimpleQueryResult = QueryResult

export interface PipelineItem {
  readonly sql: string
  readonly params?: readonly PgParam[] | undefined
}

export type PipelineItemResult =
  | { readonly kind: 'ok'; readonly result: QueryResult }
  | { readonly kind: 'err'; readonly error: PgError }
  | { readonly kind: 'aborted' }

export interface PreparedStatement {
  readonly name: string
  readonly sql: string
  readonly paramOids: readonly number[]
  readonly fields: readonly PgFieldDescription[]
  execute(params?: readonly PgParam[], opts?: QueryOptions): Promise<QueryResult>
  close(): Promise<void>
}

export interface NotificationEvent {
  readonly processId: number
  readonly channel: string
  readonly payload: string
}

export type NoticeListener = (notice: PgDiagnosticFields) => void
export type NotificationListener = (notification: NotificationEvent) => void
export type ErrorListener = (error: PgError) => void

export interface AcquiredExclusiveSession {
  readonly session: PgExclusiveSession
  readonly release: () => void
}

export interface PgExclusiveSession {
  readonly txStatus: PgTxStatus
  readonly registry: TypeRegistry
  readonly config: ResolvedClientConfig
  query(sql: string, params?: readonly PgParam[], opts?: QueryOptions): Promise<QueryResult>
  forEachRow(
    sql: string,
    params: readonly PgParam[] | undefined,
    onRow: (row: readonly PgValue[]) => void,
    opts?: QueryOptions,
  ): Promise<void>
  simple(sql: string, opts?: QueryOptions): Promise<readonly SimpleQueryResult[]>
  pipeline(items: readonly PipelineItem[], opts?: QueryOptions): Promise<readonly PipelineItemResult[]>
  writeFrames(chunks: readonly Uint8Array[]): Promise<void>
  readNextMessage(signal?: AbortSignal): Promise<BackendMessage>
  pauseReading(): void
  resumeReading(): void
  nextPortalName(): string
  nextSavepointName(): string
  sendCancelRequest(): Promise<void>
  destroy(err?: Error): void
}
