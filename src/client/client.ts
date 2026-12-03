// PgClient: PostgreSQL v3.0 connection, startup/auth, FIFO queue, LRU prepared cache,
// pipelining, explicit prepare(), simple(), registerTypes(), and out-of-band CancelRequest.
// Zero module-level heap state.

import { Buffer } from '#buffer'
import type { Socket } from '#net'
import { computeMd5PasswordResponse } from '../auth/md5.ts'
import { ScramClientSession } from '../auth/scram.ts'
import { openTransport } from '../auth/tls.ts'
import {
  resolveClientConfig,
  type PgClientConfig,
  type ResolvedClientConfig,
} from '../config.ts'
import {
  PG_ERR_AUTH_FAILED,
  PG_ERR_CACHED_PLAN_INVALIDATED,
  PG_ERR_CLOSED,
  PG_ERR_CONNECTION_DROPPED,
  PG_ERR_CONNECT_TIMEOUT,
  PG_ERR_INVALID_CONFIG,
  PG_ERR_MALFORMED_VALUE,
  PG_ERR_QUERY_CANCELED,
  PG_ERR_QUERY_TIMEOUT,
  PG_ERR_UNEXPECTED_STATE,
  PgConnectionError,
  PgDatabaseError,
  PgError,
  PgTimeoutError,
  pgConnectionError,
  pgDatabaseError,
  pgProtocolError,
  pgTimeoutError,
  unknownToError,
} from '../errors.ts'
import { OID_TEXT_ARRAY } from '../types/oids.ts'
import { TypeRegistry, type TypeCodec } from '../types/registry.ts'
import { pgArray, type PgParam, type PgValue } from '../types/values.ts'
import { WireDecoder, scanDataRowInPlace } from '../wire/decoder.ts'
import { WireWriteCursor, concatChunks } from '../wire/encoder.ts'
import type {
  BackendMessage,
  PgFieldDescription,
  PgFormatCode,
  PgTxStatus,
} from '../wire/messages.ts'
import { sendCancelRequest, type CancelTarget } from './cancel.ts'
import {
  PreparedStatementCache,
  buildStatementCacheKey,
  computeResultFormats,
  refreshCachedStatementCodecs,
  type CachedStatement,
} from './prepared-cache.ts'
import {
  decodeDataRowBufferInPlace,
  decodeDataRowColumns,
  type DecodeErrorBox,
} from './row-decoder.ts'
import type {
  AcquiredExclusiveSession,
  ErrorListener,
  NoticeListener,
  NotificationListener,
  PgExclusiveSession,
  PgRow,
  PgRowMode,
  PipelineItem,
  PipelineItemResult,
  PreparedStatement,
  QueryOptions,
  QueryResult,
  SimpleQueryResult,
} from './types.ts'

const PIPELINE_FLUSH_BATCH_ITEMS = 16
const PIPELINE_FLUSH_BATCH_BYTES = 16384
const CLOSE_DRAIN_TIMEOUT_MS = 1000

type RawDataRowHandler = (buf: Uint8Array, payloadStart: number, payloadEnd: number) => void

interface CancelReason {
  readonly code: number
  readonly message: string
  readonly timeoutMs: number
}

interface MessageWaiter {
  readonly resolve: (msg: BackendMessage) => void
  readonly reject: (err: Error) => void
  readonly cleanup: () => void
}

interface PipelineItemPlan {
  readonly cached: boolean
  readonly fields: readonly PgFieldDescription[]
  readonly resultFormats: readonly PgFormatCode[]
  readonly columnCodecs: readonly (TypeCodec | undefined)[]
}

function isResolvedClientConfig(
  config: PgClientConfig | ResolvedClientConfig,
): config is ResolvedClientConfig {
  return (
    config.hosts !== undefined &&
    config.hosts.length > 0 &&
    typeof config.user === 'string' &&
    'password' in config &&
    typeof config.database === 'string' &&
    config.ssl !== undefined &&
    config.channelBinding !== undefined &&
    config.targetSessionAttrs !== undefined &&
    'applicationName' in config &&
    'options' in config &&
    typeof config.connectTimeoutMs === 'number' &&
    typeof config.queryTimeoutMs === 'number' &&
    typeof config.cancelGraceMs === 'number' &&
    typeof config.maxMessageBytes === 'number' &&
    config.preparedStatements !== undefined &&
    typeof config.allowCleartextOverPlaintext === 'boolean' &&
    typeof config.int8AsNumber === 'boolean' &&
    config.timestamptzMode !== undefined
  )
}

function parseNonNegativeDecimal(raw: string): number | null {
  if (raw.length === 0) return null
  let value = 0
  for (let i = 0; i < raw.length; i++) {
    const ch = raw.charCodeAt(i)
    if (ch < 48 || ch > 57) return null
    value = value * 10 + (ch - 48)
    if (!Number.isSafeInteger(value)) return null
  }
  return value
}

export function parseCommandCompleteTag(
  tag: string,
): { readonly command: string; readonly rowCount: number | null } {
  const lastSpace = tag.lastIndexOf(' ')
  if (lastSpace === -1) {
    return { command: tag, rowCount: null }
  }
  const tail = tag.slice(lastSpace + 1)
  const parsedCount = parseNonNegativeDecimal(tail)
  if (parsedCount === null) {
    return { command: tag, rowCount: null }
  }
  const firstSpace = tag.indexOf(' ')
  const command = firstSpace === -1 ? tag : tag.slice(0, firstSpace)
  return { command, rowCount: parsedCount }
}

export interface FlushWriteCursorTarget {
  readonly writableLength: number
}

export function flushCursorToBuffer(
  cursor: WireWriteCursor,
  target: FlushWriteCursorTarget,
  writeFn: (bytes: Uint8Array) => Promise<void> | undefined,
  replaceCursor: (next: WireWriteCursor) => void,
  copy = false,
): Promise<void> | undefined {
  const bytes = copy ? cursor.toUint8Array() : cursor.view()
  let pending: Promise<void> | undefined
  try {
    pending = writeFn(bytes)
  } catch (err) {
    if (!copy && target.writableLength > 0) {
      replaceCursor(new WireWriteCursor())
    } else {
      cursor.reset()
      cursor.shrinkIfOversized()
    }
    throw err
  }
  if (!copy && target.writableLength > 0) {
    replaceCursor(new WireWriteCursor())
    return pending
  }
  if (pending === undefined) {
    cursor.reset()
    cursor.shrinkIfOversized()
    return undefined
  }
  return pending.finally(() => {
    if (!copy && target.writableLength > 0) {
      replaceCursor(new WireWriteCursor())
    } else {
      cursor.reset()
      cursor.shrinkIfOversized()
    }
  })
}

function toPgError(err: unknown, fallbackCode: number, fallbackPrefix: string): PgError {
  if (err instanceof PgError) {
    return err
  }
  const cause = unknownToError(err)
  return pgConnectionError(fallbackCode, `${fallbackPrefix}: ${cause.message}`, undefined, {
    cause,
  })
}

class ClientExclusiveSession implements PgExclusiveSession {
  private readonly getTxStatus: () => PgTxStatus
  readonly registry: TypeRegistry
  readonly config: ResolvedClientConfig
  private readonly queryFn: (
    sql: string,
    params?: readonly PgParam[],
    opts?: QueryOptions,
  ) => Promise<QueryResult>
  private readonly simpleFn: (
    sql: string,
    opts?: QueryOptions,
  ) => Promise<readonly SimpleQueryResult[]>
  private readonly pipelineFn: (
    items: readonly PipelineItem[],
    opts?: QueryOptions,
  ) => Promise<readonly PipelineItemResult[]>
  private readonly writeFramesFn: (chunks: readonly Uint8Array[]) => Promise<void>
  private readonly readNextMessageFn: (signal?: AbortSignal) => Promise<BackendMessage>
  private readonly pauseReadingFn: () => void
  private readonly resumeReadingFn: () => void
  private readonly nextPortalNameFn: () => string
  private readonly nextSavepointNameFn: () => string
  private readonly sendCancelRequestFn: () => Promise<void>
  private readonly destroyFn: (err?: Error) => void

  constructor(
    getTxStatus: () => PgTxStatus,
    registry: TypeRegistry,
    config: ResolvedClientConfig,
    queryFn: (
      sql: string,
      params?: readonly PgParam[],
      opts?: QueryOptions,
    ) => Promise<QueryResult>,
    simpleFn: (
      sql: string,
      opts?: QueryOptions,
    ) => Promise<readonly SimpleQueryResult[]>,
    pipelineFn: (
      items: readonly PipelineItem[],
      opts?: QueryOptions,
    ) => Promise<readonly PipelineItemResult[]>,
    writeFramesFn: (chunks: readonly Uint8Array[]) => Promise<void>,
    readNextMessageFn: (signal?: AbortSignal) => Promise<BackendMessage>,
    pauseReadingFn: () => void,
    resumeReadingFn: () => void,
    nextPortalNameFn: () => string,
    nextSavepointNameFn: () => string,
    sendCancelRequestFn: () => Promise<void>,
    destroyFn: (err?: Error) => void,
  ) {
    this.getTxStatus = getTxStatus
    this.registry = registry
    this.config = config
    this.queryFn = queryFn
    this.simpleFn = simpleFn
    this.pipelineFn = pipelineFn
    this.writeFramesFn = writeFramesFn
    this.readNextMessageFn = readNextMessageFn
    this.pauseReadingFn = pauseReadingFn
    this.resumeReadingFn = resumeReadingFn
    this.nextPortalNameFn = nextPortalNameFn
    this.nextSavepointNameFn = nextSavepointNameFn
    this.sendCancelRequestFn = sendCancelRequestFn
    this.destroyFn = destroyFn
  }

  get txStatus(): PgTxStatus {
    return this.getTxStatus()
  }

  query(
    sql: string,
    params?: readonly PgParam[],
    opts?: QueryOptions,
  ): Promise<QueryResult> {
    return this.queryFn(sql, params, opts)
  }

  simple(sql: string, opts?: QueryOptions): Promise<readonly SimpleQueryResult[]> {
    return this.simpleFn(sql, opts)
  }

  pipeline(
    items: readonly PipelineItem[],
    opts?: QueryOptions,
  ): Promise<readonly PipelineItemResult[]> {
    return this.pipelineFn(items, opts)
  }

  writeFrames(chunks: readonly Uint8Array[]): Promise<void> {
    return this.writeFramesFn(chunks)
  }

  readNextMessage(signal?: AbortSignal): Promise<BackendMessage> {
    return this.readNextMessageFn(signal)
  }

  pauseReading(): void {
    this.pauseReadingFn()
  }

  resumeReading(): void {
    this.resumeReadingFn()
  }

  nextPortalName(): string {
    return this.nextPortalNameFn()
  }

  nextSavepointName(): string {
    return this.nextSavepointNameFn()
  }

  sendCancelRequest(): Promise<void> {
    return this.sendCancelRequestFn()
  }

  destroy(err?: Error): void {
    this.destroyFn(err)
  }
}

export class PgClient {
  readonly config: ResolvedClientConfig
  readonly registry: TypeRegistry

  private readonly decoder: WireDecoder
  private writeCursor = new WireWriteCursor()
  private readonly preparedCache: PreparedStatementCache
  private readonly _parameterStatuses = new Map<string, string>()
  private readonly noticeListeners = new Set<NoticeListener>()
  private readonly notificationListeners = new Set<NotificationListener>()
  private readonly errorListeners = new Set<ErrorListener>()

  private socket: Socket | undefined = undefined
  private cancelTarget: CancelTarget | undefined = undefined
  private messageQueue: BackendMessage[] = []
  private messageQueueHead = 0
  private pendingWaiter: MessageWaiter | undefined = undefined
  private activeConsumer: ((msg: BackendMessage) => boolean) | undefined = undefined
  private activeRowHandler: RawDataRowHandler | undefined = undefined
  private activeReject: ((err: Error) => void) | undefined = undefined
  private pendingCloseStatements: string[] = []
  private queueInFlight = false
  private queueWaiters: (() => void)[] = []
  private queueWaiterHead = 0
  private queueDrainPromise: Promise<void> | undefined = undefined
  private queueDrainResolve: (() => void) | undefined = undefined
  private queueTicketSeq = 0
  private activeQueueTicket = 0

  private fatalError: PgError | undefined = undefined
  private connected = false
  private closed = false
  private closing = false
  private closePromise: Promise<void> | undefined = undefined
  private _txStatus: PgTxStatus = 'I'
  private _backendPid: number | undefined = undefined
  private _backendSecretKey: number | undefined = undefined
  private portalSeq = 0
  private savepointSeq = 0

  private readonly handleSocketData: (chunk: Buffer | string) => void
  private readonly handleSocketError: (err: Error) => void
  private readonly handleSocketClose: () => void

  constructor(config: PgClientConfig | ResolvedClientConfig, registry?: TypeRegistry) {
    this.config = isResolvedClientConfig(config) ? config : resolveClientConfig(config)
    this.registry =
      registry !== undefined
        ? registry
        : new TypeRegistry({
            int8AsNumber: this.config.int8AsNumber,
            timestamptzMode: this.config.timestamptzMode,
          })
    this.decoder = new WireDecoder(this.config.maxMessageBytes)
    this.preparedCache = new PreparedStatementCache(this.config.preparedStatements)

    this.handleSocketData = (chunk: Buffer | string): void => {
      this.onSocketData(chunk)
    }
    this.handleSocketError = (err: Error): void => {
      this.onSocketError(err)
    }
    this.handleSocketClose = (): void => {
      this.onSocketClose()
    }
  }

  static async connect(
    config: PgClientConfig | ResolvedClientConfig,
    endpointIndex = 0,
    signal?: AbortSignal,
  ): Promise<PgClient> {
    const client = new PgClient(config)
    await client.connect(endpointIndex, signal)
    return client
  }

  get txStatus(): PgTxStatus {
    return this._txStatus
  }

  get backendPid(): number | undefined {
    return this._backendPid
  }

  get backendSecretKey(): number | undefined {
    return this._backendSecretKey
  }

  get isConnected(): boolean {
    return this.connected && !this.closed && this.fatalError === undefined
  }

  get isClosed(): boolean {
    return this.closed
  }

  get parameterStatuses(): ReadonlyMap<string, string> {
    return this._parameterStatuses
  }

  getParameterStatus(name: string): string | undefined {
    return this._parameterStatuses.get(name)
  }

  onNotice(listener: NoticeListener): () => void {
    this.noticeListeners.add(listener)
    return () => {
      this.noticeListeners.delete(listener)
    }
  }

  onNotification(listener: NotificationListener): () => void {
    this.notificationListeners.add(listener)
    return () => {
      this.notificationListeners.delete(listener)
    }
  }

  onError(listener: ErrorListener): () => void {
    this.errorListeners.add(listener)
    return () => {
      this.errorListeners.delete(listener)
    }
  }

  async connect(endpointIndex = 0, signal?: AbortSignal): Promise<void> {
    if (this.closed) {
      throw pgConnectionError(PG_ERR_CLOSED, 'Cannot connect a closed PgClient')
    }
    if (this.connected) {
      throw pgProtocolError(PG_ERR_UNEXPECTED_STATE, 'PgClient is already connected')
    }
    if (signal !== undefined && signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Connection was aborted before connecting', 0)
    }

    const endpoint = this.config.hosts[endpointIndex]
    if (endpoint === undefined) {
      throw pgConnectionError(
        PG_ERR_INVALID_CONFIG,
        `Endpoint index ${endpointIndex} out of range (hosts.length=${this.config.hosts.length})`,
      )
    }

    const transport = await openTransport(
      endpoint,
      this.config.ssl,
      this.config.connectTimeoutMs,
      signal,
    )

    const sock = transport.socket
    this.socket = sock
    if (transport.unixPath !== undefined) {
      this.cancelTarget = { kind: 'unix', path: transport.unixPath }
    } else if (
      transport.resolvedAddress !== undefined &&
      transport.resolvedPort !== undefined
    ) {
      this.cancelTarget = {
        kind: 'tcp',
        address: transport.resolvedAddress,
        port: transport.resolvedPort,
      }
    } else if (endpoint.kind === 'tcp') {
      this.cancelTarget = { kind: 'tcp', address: endpoint.host, port: endpoint.port }
    } else {
      this.cancelTarget = { kind: 'unix', path: endpoint.path }
    }

    sock.on('data', this.handleSocketData)
    sock.on('error', this.handleSocketError)
    sock.on('close', this.handleSocketClose)

    let startupTimer: ReturnType<typeof setTimeout> | undefined = undefined
    let startupAbortListener: (() => void) | undefined = undefined
    let startupError: PgError | undefined = undefined

    const failStartup = (err: PgError): void => {
      if (startupError === undefined) {
        startupError = err
      }
      this.destroy(err)
    }

    if (this.config.connectTimeoutMs > 0) {
      const timeoutMs = this.config.connectTimeoutMs
      startupTimer = setTimeout(() => {
        failStartup(
          pgTimeoutError(
            PG_ERR_CONNECT_TIMEOUT,
            `PostgreSQL startup timed out after ${timeoutMs}ms`,
            timeoutMs,
          ),
        )
      }, timeoutMs)
    }

    if (signal !== undefined) {
      startupAbortListener = (): void => {
        failStartup(
          pgTimeoutError(PG_ERR_QUERY_CANCELED, 'PostgreSQL startup was aborted', 0),
        )
      }
      if (signal.aborted) {
        startupAbortListener()
      } else {
        signal.addEventListener('abort', startupAbortListener, { once: true })
      }
    }

    try {
      const startupParams: (readonly [string, string])[] = [
        ['user', this.config.user],
        ['database', this.config.database],
        ['client_encoding', 'UTF8'],
        ['DateStyle', 'ISO, MDY'],
      ]
      if (this.config.applicationName !== undefined) {
        startupParams.push(['application_name', this.config.applicationName])
      }
      if (this.config.options !== undefined) {
        startupParams.push(['options', this.config.options])
      }

      this.writeCursor.reset()
      this.writeCursor.writeStartupMessage(startupParams)
      await this.flushWriteCursor(sock)

      let scramSession: ScramClientSession | undefined = undefined

      while (true) {
        const msg = await this.readNextMessage()
        switch (msg.kind) {
          case 'AuthenticationOk': {
            if (scramSession === undefined && this.config.channelBinding === 'require') {
              throw pgConnectionError(
                PG_ERR_AUTH_FAILED,
                'Channel binding is required, but server selected non-SCRAM authentication',
              )
            }
            if (scramSession !== undefined && !scramSession.verified) {
              throw pgConnectionError(
                PG_ERR_AUTH_FAILED,
                'Server sent AuthenticationOk before completing SCRAM verification',
              )
            }
            break
          }
          case 'AuthenticationCleartextPassword': {
            if (this.config.channelBinding === 'require') {
              throw pgConnectionError(
                PG_ERR_AUTH_FAILED,
                'Channel binding is required, but server selected non-SCRAM authentication',
              )
            }
            if (
              !transport.tlsActive &&
              endpoint.kind === 'tcp' &&
              !this.config.allowCleartextOverPlaintext
            ) {
              throw pgConnectionError(
                PG_ERR_AUTH_FAILED,
                'Refusing cleartext password over non-TLS TCP',
              )
            }
            if (this.config.password === undefined) {
              throw pgConnectionError(
                PG_ERR_AUTH_FAILED,
                'Server requested cleartext password but no password was configured',
              )
            }
            this.writeCursor.reset()
            this.writeCursor.writePasswordMessage(this.config.password)
            await this.flushWriteCursor(sock)
            break
          }
          case 'AuthenticationMD5Password': {
            if (this.config.channelBinding === 'require') {
              throw pgConnectionError(
                PG_ERR_AUTH_FAILED,
                'Channel binding is required, but server selected non-SCRAM authentication',
              )
            }
            if (this.config.password === undefined) {
              throw pgConnectionError(
                PG_ERR_AUTH_FAILED,
                'Server requested MD5 password but no password was configured',
              )
            }
            const md5Resp = computeMd5PasswordResponse(
              this.config.user,
              this.config.password,
              msg.salt,
            )
            this.writeCursor.reset()
            this.writeCursor.writePasswordMessage(md5Resp)
            await this.flushWriteCursor(sock)
            break
          }
          case 'AuthenticationSASL': {
            if (this.config.password === undefined) {
              throw pgConnectionError(
                PG_ERR_AUTH_FAILED,
                'Server requested SASL authentication but no password was configured',
              )
            }
            scramSession = new ScramClientSession({
              username: this.config.user,
              password: this.config.password,
              serverMechanisms: msg.mechanisms,
              tlsActive: transport.tlsActive,
              tlsServerEndPoint: transport.tlsServerEndPoint,
              channelBinding: this.config.channelBinding,
            })
            const clientFirst = scramSession.clientFirstMessage()
            this.writeCursor.reset()
            this.writeCursor.writeSASLInitialResponse(scramSession.mechanism, clientFirst)
            await this.flushWriteCursor(sock)
            break
          }
          case 'AuthenticationSASLContinue': {
            if (scramSession === undefined) {
              throw pgConnectionError(
                PG_ERR_AUTH_FAILED,
                'Unexpected AuthenticationSASLContinue without active SCRAM session',
              )
            }
            const clientFinal = scramSession.processServerFirst(msg.data)
            this.writeCursor.reset()
            this.writeCursor.writeSASLResponse(clientFinal)
            await this.flushWriteCursor(sock)
            break
          }
          case 'AuthenticationSASLFinal': {
            if (scramSession === undefined) {
              throw pgConnectionError(
                PG_ERR_AUTH_FAILED,
                'Unexpected AuthenticationSASLFinal without active SCRAM session',
              )
            }
            scramSession.verifyServerFinal(msg.data)
            break
          }
          case 'AuthenticationUnsupported': {
            throw pgConnectionError(
              PG_ERR_AUTH_FAILED,
              `Unsupported PostgreSQL authentication method: ${msg.authType}`,
            )
          }
          case 'NegotiateProtocolVersion': {
            // Continue startup; server follows with ErrorResponse if fatal or proceeds normally.
            break
          }
          case 'BackendKeyData': {
            this._backendPid = msg.processId
            this._backendSecretKey = msg.secretKey
            break
          }
          case 'ErrorResponse': {
            throw pgDatabaseError(msg.fields)
          }
          case 'ReadyForQuery': {
            this._txStatus = msg.txStatus
            this.connected = true
            return
          }
          default: {
            throw pgProtocolError(
              PG_ERR_UNEXPECTED_STATE,
              `Unexpected backend message during startup: ${msg.kind}`,
            )
          }
        }
      }
    } catch (err) {
      const finalErr =
        startupError !== undefined
          ? startupError
          : err instanceof PgError
            ? err
            : toPgError(err, PG_ERR_CONNECTION_DROPPED, 'PostgreSQL startup failed')
      this.destroy(finalErr)
      throw finalErr
    } finally {
      if (startupTimer !== undefined) {
        clearTimeout(startupTimer)
      }
      if (signal !== undefined && startupAbortListener !== undefined) {
        signal.removeEventListener('abort', startupAbortListener)
      }
    }
  }

  query(
    sql: string,
    params?: readonly PgParam[],
    opts?: QueryOptions,
  ): Promise<QueryResult> {
    if (opts?.signal !== undefined && opts.signal.aborted) {
      return Promise.reject(
        pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Query was canceled by AbortSignal', 0),
      )
    }
    if (this.closed || this.closing) {
      return Promise.reject(pgConnectionError(PG_ERR_CLOSED, 'Client is closed'))
    }
    const fastTicket = this.tryAcquireQueueTurnSync()
    if (fastTicket !== 0) {
      if (!this.needsCancellation(opts)) {
        return this.executeExtendedOnce(sql, params ?? [], opts, false, fastTicket)
      }
      return this.runCanceledQuery(fastTicket, sql, params ?? [], opts)
    }
    return this.runQueuedQuery(sql, params ?? [], opts)
  }

  /**
   * Executes a query and invokes `onRow` synchronously for each decoded row without
   * allocating a `PgValue[][]` result array.
   *
   * The `row` array passed to `onRow` is reused across rows within this query and
   * must not be retained after `onRow` returns. `onRow` is never awaited.
   *
   * If `onRow` throws, further `onRow` calls are skipped while remaining backend
   * messages drain through `ReadyForQuery`, and the returned promise rejects with
   * the first error while keeping the connection synchronized and reusable.
   * Queries issued inside `onRow` queue in FIFO order behind this query.
   */
  forEachRow(
    sql: string,
    params: readonly PgParam[] | undefined,
    onRow: (row: readonly PgValue[]) => void,
    opts?: QueryOptions,
  ): Promise<void> {
    if (opts?.signal !== undefined && opts.signal.aborted) {
      return Promise.reject(
        pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Query was canceled by AbortSignal', 0),
      )
    }
    if (this.closed || this.closing) {
      return Promise.reject(pgConnectionError(PG_ERR_CLOSED, 'Client is closed'))
    }
    const fastTicket = this.tryAcquireQueueTurnSync()
    if (fastTicket !== 0) {
      if (!this.needsCancellation(opts)) {
        return this.executeForEachRowOnce(sql, params ?? [], onRow, opts, false, fastTicket)
      }
      return this.runCanceledForEachRow(fastTicket, sql, params ?? [], onRow, opts)
    }
    return this.runQueuedForEachRow(sql, params ?? [], onRow, opts)
  }

  async simple(sql: string, opts?: QueryOptions): Promise<readonly SimpleQueryResult[]> {
    if (opts?.signal !== undefined && opts.signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Query was canceled by AbortSignal', 0)
    }
    if (this.closed || this.closing) {
      throw pgConnectionError(PG_ERR_CLOSED, 'Client is closed')
    }
    const turn = this.acquireQueueTurn()
    const ticket = typeof turn === 'number' ? turn : await turn
    try {
      return await this.executeSimpleDirect(sql, opts)
    } finally {
      this.releaseQueueTurn(ticket)
    }
  }

  async pipeline(
    items: readonly PipelineItem[],
    opts?: QueryOptions,
  ): Promise<readonly PipelineItemResult[]> {
    if (opts?.signal !== undefined && opts.signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Pipeline was canceled by AbortSignal', 0)
    }
    if (this.closed || this.closing) {
      throw pgConnectionError(PG_ERR_CLOSED, 'Client is closed')
    }
    if (items.length === 0) {
      return []
    }
    const turn = this.acquireQueueTurn()
    const ticket = typeof turn === 'number' ? turn : await turn
    try {
      return await this.executePipelineDirect(items, opts)
    } finally {
      this.releaseQueueTurn(ticket)
    }
  }

  async prepare(
    sql: string,
    paramOids?: readonly number[],
    opts?: QueryOptions,
  ): Promise<PreparedStatement> {
    if (opts?.signal !== undefined && opts.signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Prepare was canceled by AbortSignal', 0)
    }
    if (this.closed || this.closing) {
      throw pgConnectionError(PG_ERR_CLOSED, 'Client is closed')
    }
    const turn = this.acquireQueueTurn()
    const ticket = typeof turn === 'number' ? turn : await turn
    try {
      return await this.executePrepareDirect(sql, paramOids ?? [], opts)
    } finally {
      this.releaseQueueTurn(ticket)
    }
  }

  async registerTypes(typeNames: readonly string[]): Promise<void> {
    const turn = this.acquireQueueTurn()
    const ticket = typeof turn === 'number' ? turn : await turn
    try {
      this.ensureReady()
      if (this._txStatus !== 'I') {
        throw pgProtocolError(
          PG_ERR_UNEXPECTED_STATE,
          `registerTypes() requires an idle connection outside a transaction (txStatus='${this._txStatus}')`,
        )
      }
      if (typeNames.length === 0) {
        return
      }
      const res = await this.executeQueryDirect(
        'SELECT typname, oid FROM pg_type WHERE typname = ANY($1::text[])',
        [pgArray(OID_TEXT_ARRAY, typeNames)],
        { rowMode: 'array' },
      )
      for (let i = 0; i < res.rawRows.length; i++) {
        const row = res.rawRows[i]
        if (row === undefined) continue
        const nameVal = row[0]
        const oidVal = row[1]
        if (typeof nameVal === 'string' && typeof oidVal === 'number') {
          this.registry.registerNamedOid(nameVal, oidVal)
        }
      }
    } finally {
      this.releaseQueueTurn(ticket)
    }
  }

  async acquireExclusiveSession(): Promise<AcquiredExclusiveSession> {
    if (this.closed || this.closing) {
      throw pgConnectionError(PG_ERR_CLOSED, 'Client is closed')
    }
    const turn = this.acquireQueueTurn()
    const ticket = typeof turn === 'number' ? turn : await turn
    try {
      this.ensureReady()
      const session: PgExclusiveSession = new ClientExclusiveSession(
        () => this._txStatus,
        this.registry,
        this.config,
        (sql, params, opts) => this.executeQueryDirect(sql, params ?? [], opts),
        (sql, opts) => this.executeSimpleDirect(sql, opts),
        (items, opts) => this.executePipelineDirect(items, opts),
        (chunks) => this.writeFrames(chunks),
        (signal) => this.readNextMessage(signal),
        () => this.pauseReading(),
        () => this.resumeReading(),
        () => this.nextPortalName(),
        () => this.nextSavepointName(),
        () => this.sendCancelRequest(),
        (err) => this.destroy(err),
      )
      return { session, release: () => this.releaseQueueTurn(ticket) }
    } catch (err) {
      this.releaseQueueTurn(ticket)
      throw err
    }
  }

  clearPreparedCache(): void {
    this.preparedCache.clear()
    this.pendingCloseStatements.length = 0
  }

  async withExclusiveSession<T>(fn: (session: PgExclusiveSession) => Promise<T>): Promise<T> {
    const acquired = await this.acquireExclusiveSession()
    try {
      return await fn(acquired.session)
    } finally {
      acquired.release()
    }
  }

  async sendCancelRequest(): Promise<void> {
    const pid = this._backendPid
    const secret = this._backendSecretKey
    const target = this.cancelTarget
    if (pid === undefined || secret === undefined || target === undefined) {
      return
    }
    await sendCancelRequest(target, pid, secret, this.config.cancelGraceMs)
  }

  close(): Promise<void> {
    if (this.closed) {
      return Promise.resolve()
    }
    if (this.closePromise !== undefined) {
      return this.closePromise
    }
    this.closing = true
    this.closePromise = (async (): Promise<void> => {
      // Wait for any already-queued or in-flight operations to settle before terminating
      const drain = this.waitForQueueDrain()
      if (drain !== undefined) {
        try {
          await drain
        } catch {
          // Individual operation callers already received their errors
        }
      }
      if (this.closed) {
        return
      }
      this.closed = true
      const closedErr = pgConnectionError(PG_ERR_CLOSED, 'Client is closed')
      if (this.fatalError === undefined) {
        this.fatalError = closedErr
      }
      this.rejectPendingWaiter(closedErr)

      const sock = this.socket
      if (sock === undefined) {
        return
      }

      this.detachSocketListeners(sock)
      this.socket = undefined

      if (sock.destroyed) {
        return
      }

      await new Promise<void>((resolve) => {
        let settled = false
        const finish = (): void => {
          if (settled) return
          settled = true
          clearTimeout(timer)
          sock.off('close', onDone)
          sock.off('error', onDone)
          sock.destroy()
          resolve()
        }
        const onDone = (): void => {
          finish()
        }
        const timer = setTimeout(finish, CLOSE_DRAIN_TIMEOUT_MS)
        sock.once('close', onDone)
        sock.once('error', onDone)

        try {
          this.writeCursor.reset()
          this.writeCursor.writeTerminate()
          const termFrame = this.writeCursor.toUint8Array()
          this.writeCursor.reset()
          sock.cork()
          sock.write(termFrame, undefined, () => {
            sock.once('finish', onDone)
            sock.end()
          })
        } catch {
          finish()
        } finally {
          sock.uncork()
        }
      })
    })()
    return this.closePromise
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close()
  }

  destroy(err?: Error): void {
    const reason =
      err instanceof PgError
        ? err
        : pgConnectionError(
            PG_ERR_CLOSED,
            err !== undefined ? err.message : 'Client destroyed',
            undefined,
            err !== undefined ? { cause: err } : undefined,
          )
    this.closed = true
    if (this.fatalError === undefined) {
      this.fatalError = reason
    }
    this.rejectPendingWaiter(this.fatalError)

    const sock = this.socket
    if (sock !== undefined) {
      this.detachSocketListeners(sock)
      this.socket = undefined
      if (!sock.destroyed) {
        sock.destroy()
      }
    }
  }

  private nextPortalName(): string {
    this.portalSeq += 1
    return `_hpg_p_${this.portalSeq}`
  }

  private nextSavepointName(): string {
    this.savepointSeq += 1
    return `_hpg_sp_${this.savepointSeq}`
  }

  private pauseReading(): void {
    if (this.socket !== undefined && !this.socket.destroyed) {
      this.socket.pause()
    }
  }

  private resumeReading(): void {
    if (this.socket !== undefined && !this.socket.destroyed) {
      this.socket.resume()
    }
  }

  private ensureReady(): Socket {
    if (this.fatalError !== undefined) {
      throw this.fatalError
    }
    if (this.closed || this.closing) {
      throw pgConnectionError(PG_ERR_CLOSED, 'Client is closed')
    }
    if (!this.connected || this.socket === undefined) {
      throw pgProtocolError(PG_ERR_UNEXPECTED_STATE, 'PgClient is not connected')
    }
    return this.socket
  }

  private tryAcquireQueueTurnSync(): number {
    if (this.queueInFlight || this.queueWaiterHead < this.queueWaiters.length) {
      return 0
    }
    this.queueInFlight = true
    const ticket = ++this.queueTicketSeq
    this.activeQueueTicket = ticket
    return ticket
  }

  private acquireQueueTurn(): number | Promise<number> {
    const fast = this.tryAcquireQueueTurnSync()
    if (fast !== 0) {
      return fast
    }
    return new Promise<number>((resolve) => {
      this.queueWaiters.push(() => {
        const ticket = ++this.queueTicketSeq
        this.activeQueueTicket = ticket
        resolve(ticket)
      })
    })
  }

  private releaseQueueTurn(ticket: number): void {
    if (this.activeQueueTicket !== ticket) return
    this.activeQueueTicket = 0
    if (this.queueWaiterHead < this.queueWaiters.length) {
      const wake = this.queueWaiters[this.queueWaiterHead]
      this.queueWaiterHead += 1
      if (this.queueWaiterHead >= this.queueWaiters.length) {
        this.queueWaiters = []
        this.queueWaiterHead = 0
      } else if (
        this.queueWaiterHead >= 64 &&
        this.queueWaiterHead * 2 >= this.queueWaiters.length
      ) {
        this.queueWaiters = this.queueWaiters.slice(this.queueWaiterHead)
        this.queueWaiterHead = 0
      }
      if (wake !== undefined) {
        wake()
        return
      }
    }
    this.queueInFlight = false
    const drainResolve = this.queueDrainResolve
    if (drainResolve !== undefined) {
      this.queueDrainResolve = undefined
      this.queueDrainPromise = undefined
      drainResolve()
    }
  }

  private waitForQueueDrain(): Promise<void> | undefined {
    if (!this.queueInFlight && this.queueWaiterHead >= this.queueWaiters.length) {
      return undefined
    }
    if (this.queueDrainPromise === undefined) {
      this.queueDrainPromise = new Promise<void>((resolve) => {
        this.queueDrainResolve = resolve
      })
    }
    return this.queueDrainPromise
  }

  private needsCancellation(opts: QueryOptions | undefined): boolean {
    if (opts?.signal !== undefined) {
      return true
    }
    const effectiveTimeoutMs =
      opts?.timeoutMs !== undefined ? opts.timeoutMs : this.config.queryTimeoutMs
    return effectiveTimeoutMs > 0
  }

  private beginCancellation(opts: QueryOptions | undefined): {
    readonly rethrow: (err: unknown) => never
    readonly cleanup: () => void
  } {
    const signal = opts?.signal
    if (signal !== undefined && signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Query was canceled by AbortSignal', 0)
    }

    const effectiveTimeoutMs =
      opts?.timeoutMs !== undefined ? opts.timeoutMs : this.config.queryTimeoutMs

    let queryTimer: ReturnType<typeof setTimeout> | undefined = undefined
    let graceTimer: ReturnType<typeof setTimeout> | undefined = undefined
    let abortListener: (() => void) | undefined = undefined
    const cancelState: { reason: CancelReason | undefined } = { reason: undefined }
    let settled = false

    const triggerCancel = (reason: CancelReason): void => {
      if (settled || cancelState.reason !== undefined) {
        return
      }
      cancelState.reason = reason
      const pid = this._backendPid
      const secret = this._backendSecretKey
      const target = this.cancelTarget
      if (pid !== undefined && secret !== undefined && target !== undefined) {
        void sendCancelRequest(target, pid, secret, this.config.cancelGraceMs)
        graceTimer = setTimeout(() => {
          if (!settled) {
            this.destroy(pgTimeoutError(reason.code, reason.message, reason.timeoutMs))
          }
        }, this.config.cancelGraceMs)
      } else {
        this.destroy(pgTimeoutError(reason.code, reason.message, reason.timeoutMs))
      }
    }

    if (effectiveTimeoutMs > 0) {
      queryTimer = setTimeout(() => {
        triggerCancel({
          code: PG_ERR_QUERY_TIMEOUT,
          message: `Query timed out after ${effectiveTimeoutMs}ms`,
          timeoutMs: effectiveTimeoutMs,
        })
      }, effectiveTimeoutMs)
    }

    if (signal !== undefined) {
      abortListener = (): void => {
        triggerCancel({
          code: PG_ERR_QUERY_CANCELED,
          message: 'Query was canceled by AbortSignal',
          timeoutMs: 0,
        })
      }
      signal.addEventListener('abort', abortListener, { once: true })
    }

    return {
      rethrow(err: unknown): never {
        const activeCancel = cancelState.reason
        if (activeCancel !== undefined) {
          if (err instanceof PgDatabaseError && err.sqlState === '57014') {
            throw pgTimeoutError(
              activeCancel.code,
              activeCancel.message,
              activeCancel.timeoutMs,
              { cause: err },
            )
          }
          if (err instanceof PgTimeoutError || err instanceof PgConnectionError) {
            throw pgTimeoutError(
              activeCancel.code,
              activeCancel.message,
              activeCancel.timeoutMs,
              { cause: err },
            )
          }
        }
        throw err
      },
      cleanup(): void {
        settled = true
        if (queryTimer !== undefined) {
          clearTimeout(queryTimer)
        }
        if (graceTimer !== undefined) {
          clearTimeout(graceTimer)
        }
        if (signal !== undefined && abortListener !== undefined) {
          signal.removeEventListener('abort', abortListener)
        }
      },
    }
  }

  private writePendingCloses(cursor: WireWriteCursor): void {
    if (this.pendingCloseStatements.length === 0) {
      return
    }
    for (let i = 0; i < this.pendingCloseStatements.length; i++) {
      const stmtName = this.pendingCloseStatements[i]
      if (stmtName !== undefined) {
        cursor.writeClose('S', stmtName)
      }
    }
    this.pendingCloseStatements = []
  }

  private flushWriteCursor(sock: Socket, copy = false): Promise<void> | undefined {
    return flushCursorToBuffer(
      this.writeCursor,
      sock,
      (bytes) => this.writeBuffer(sock, bytes),
      (next) => {
        this.writeCursor = next
      },
      copy,
    )
  }

  private async runCanceledQuery(
    ticket: number,
    sql: string,
    params: readonly PgParam[],
    opts: QueryOptions | undefined,
  ): Promise<QueryResult> {
    try {
      const cancel = this.beginCancellation(opts)
      try {
        return await this.executeExtendedOnce(sql, params, opts, false, 0)
      } catch (err) {
        return cancel.rethrow(err)
      } finally {
        cancel.cleanup()
      }
    } finally {
      this.releaseQueueTurn(ticket)
    }
  }

  private async runQueuedQuery(
    sql: string,
    params: readonly PgParam[],
    opts: QueryOptions | undefined,
  ): Promise<QueryResult> {
    const turn = this.acquireQueueTurn()
    const ticket = typeof turn === 'number' ? turn : await turn
    try {
      return await this.executeQueryDirect(sql, params, opts)
    } finally {
      this.releaseQueueTurn(ticket)
    }
  }

  private executeQueryDirect(
    sql: string,
    params: readonly PgParam[],
    opts: QueryOptions | undefined,
  ): Promise<QueryResult> {
    if (!this.needsCancellation(opts)) {
      return this.executeExtendedOnce(sql, params, opts, false, 0)
    }
    return this.executeQueryDirectCanceled(sql, params, opts)
  }

  private async executeQueryDirectCanceled(
    sql: string,
    params: readonly PgParam[],
    opts: QueryOptions | undefined,
  ): Promise<QueryResult> {
    const cancel = this.beginCancellation(opts)
    try {
      return await this.executeExtendedOnce(sql, params, opts, false, 0)
    } catch (err) {
      return cancel.rethrow(err)
    } finally {
      cancel.cleanup()
    }
  }

  private async executeExtendedOnce(
    sql: string,
    params: readonly PgParam[],
    opts: QueryOptions | undefined,
    isRetry: boolean,
    releaseTicket: number,
  ): Promise<QueryResult> {
    try {
    const sock = this.ensureReady()
    const rowMode: PgRowMode = opts?.rowMode ?? 'both'

    const inferredOids: number[] = []
    for (let i = 0; i < params.length; i++) {
      const p = params[i]
      inferredOids.push(this.registry.inferParamOid(p === undefined ? null : p))
    }

    const cacheEnabled = this.preparedCache.enabled
    const cacheKey = cacheEnabled ? buildStatementCacheKey(sql, inferredOids) : ''
    const cached = cacheEnabled ? this.preparedCache.get(cacheKey) : undefined

    if (cached !== undefined) {
      // Cache hit: refresh formats/codecs if custom codecs were registered since cache warmup
      refreshCachedStatementCodecs(cached, this.registry)
      const cachedFields = cached.fields
      const cachedFormats = cached.resultFormats
      const cachedCodecs = cached.columnCodecs

      const paramFormats: PgFormatCode[] = []
      const paramBytes: (Uint8Array | null)[] = []
      for (let i = 0; i < params.length; i++) {
        const p = params[i]
        const targetOid = cached.paramOids[i] ?? 0
        const encoded = this.registry.encodeParam(p === undefined ? null : p, targetOid, true)
        paramFormats.push(encoded.format)
        paramBytes.push(encoded.bytes)
      }

      this.writeCursor.reset()
      this.writePendingCloses(this.writeCursor)
      this.writeCursor.writeBind('', cached.name, paramFormats, paramBytes, cachedFormats)
      this.writeCursor.writeExecute('', 0)
      this.writeCursor.writeSync()
      const pending = this.flushWriteCursor(sock)
      if (pending !== undefined) await pending

      const rows: PgRow[] = []
      const rawRows: (readonly PgValue[])[] = []
      const errorBox: DecodeErrorBox = { error: undefined }
      let command = ''
      let rowCount: number | null = null
      let dbError: PgDatabaseError | undefined = undefined

      const rowHandler: RawDataRowHandler = (buf, payloadStart, payloadEnd): void => {
        decodeDataRowBufferInPlace(
          buf,
          payloadStart,
          payloadEnd,
          this.registry,
          cachedFields,
          cachedFormats,
          cachedCodecs,
          rowMode,
          rows,
          rawRows,
          errorBox,
        )
      }

      try {
        return await this.runQueryConsumer(rowHandler, (msg, setRowHandler, resolve, reject) => {
          switch (msg.kind) {
            case 'CloseComplete':
            case 'BindComplete':
              return false
            case 'DataRow':
              if (errorBox.error === undefined && dbError === undefined) {
                try {
                  decodeDataRowColumns(
                    msg.columns,
                    this.registry,
                    cachedFields,
                    cachedFormats,
                    cachedCodecs,
                    rowMode,
                    rows,
                    rawRows,
                  )
                } catch (err) {
                  errorBox.error = err
                }
              }
              return false
            case 'CommandComplete': {
              setRowHandler(undefined)
              const parsed = parseCommandCompleteTag(msg.tag)
              command = parsed.command
              rowCount = parsed.rowCount
              return false
            }
            case 'EmptyQueryResponse':
              setRowHandler(undefined)
              command = ''
              rowCount = null
              return false
            case 'ErrorResponse':
              setRowHandler(undefined)
              if (dbError === undefined) {
                dbError = pgDatabaseError(msg.fields)
              }
              return false
            case 'ReadyForQuery':
              setRowHandler(undefined)
              if (dbError !== undefined) {
                reject(dbError)
                return true
              }
              if (errorBox.error !== undefined) {
                reject(errorBox.error)
                return true
              }
              resolve({
                command,
                rowCount,
                fields: cachedFields,
                rows,
                rawRows,
              })
              return true
            default:
              setRowHandler(undefined)
              reject(
                pgProtocolError(
                  PG_ERR_UNEXPECTED_STATE,
                  `Unexpected message during cached query execution: ${msg.kind}`,
                ),
              )
              return true
          }
        })
      } catch (err) {
        if (err instanceof PgDatabaseError && err.code === PG_ERR_CACHED_PLAN_INVALIDATED) {
          this.preparedCache.deleteByKey(cacheKey)
          this.pendingCloseStatements.push(cached.name)
          if (this._txStatus === 'I' && !isRetry) {
            return await this.executeExtendedOnce(sql, params, opts, true, 0)
          }
        }
        throw err
      }
    }

    // Cache miss (or unnamed mode): 1-RTT safe text execution
    const paramFormats: PgFormatCode[] = []
    const paramBytes: (Uint8Array | null)[] = []
    for (let i = 0; i < params.length; i++) {
      const p = params[i]
      const targetOid = inferredOids[i] ?? 0
      const encoded = this.registry.encodeParam(p === undefined ? null : p, targetOid, false)
      paramFormats.push(encoded.format)
      paramBytes.push(encoded.bytes)
    }

    const stmtName = cacheEnabled ? this.preparedCache.nextStatementName() : ''
    this.writeCursor.reset()
    this.writePendingCloses(this.writeCursor)
    this.writeCursor.writeParse(stmtName, sql, inferredOids)
    this.writeCursor.writeDescribe('S', stmtName)
    this.writeCursor.writeBind('', stmtName, paramFormats, paramBytes, [0])
    this.writeCursor.writeExecute('', 0)
    this.writeCursor.writeSync()
    const pending = this.flushWriteCursor(sock)
    if (pending !== undefined) await pending

    let parseCompleted = false
    let describedParamOids: readonly number[] = inferredOids
    let fields: readonly PgFieldDescription[] = []
    let textFormats: readonly PgFormatCode[] = []
    let columnCodecs: readonly (TypeCodec | undefined)[] = []
    const rows: PgRow[] = []
    const rawRows: (readonly PgValue[])[] = []
    const errorBox: DecodeErrorBox = { error: undefined }
    let command = ''
    let rowCount: number | null = null
    let dbError: PgDatabaseError | undefined = undefined

    return await this.runQueryConsumer(undefined, (msg, setRowHandler, resolve, reject) => {
      switch (msg.kind) {
        case 'CloseComplete':
        case 'BindComplete':
          return false
        case 'ParseComplete':
          parseCompleted = true
          return false
        case 'ParameterDescription':
          describedParamOids = msg.oids
          return false
        case 'RowDescription': {
          fields = msg.fields
          const fmts: PgFormatCode[] = []
          for (let i = 0; i < msg.fields.length; i++) {
            fmts.push(0)
          }
          textFormats = fmts
          columnCodecs = this.registry.resolveColumnCodecs(fields)
          if (dbError === undefined) {
            const snapFields = fields
            const snapFormats = textFormats
            const snapCodecs = columnCodecs
            setRowHandler((buf, payloadStart, payloadEnd) => {
              decodeDataRowBufferInPlace(
                buf,
                payloadStart,
                payloadEnd,
                this.registry,
                snapFields,
                snapFormats,
                snapCodecs,
                rowMode,
                rows,
                rawRows,
                errorBox,
              )
            })
          }
          return false
        }
        case 'NoData':
          setRowHandler(undefined)
          fields = []
          textFormats = []
          columnCodecs = []
          return false
        case 'DataRow':
          if (errorBox.error === undefined && dbError === undefined) {
            try {
              decodeDataRowColumns(
                msg.columns,
                this.registry,
                fields,
                textFormats,
                columnCodecs,
                rowMode,
                rows,
                rawRows,
              )
            } catch (err) {
              errorBox.error = err
            }
          }
          return false
        case 'CommandComplete': {
          setRowHandler(undefined)
          const parsed = parseCommandCompleteTag(msg.tag)
          command = parsed.command
          rowCount = parsed.rowCount
          return false
        }
        case 'EmptyQueryResponse':
          setRowHandler(undefined)
          command = ''
          rowCount = null
          return false
        case 'ErrorResponse':
          setRowHandler(undefined)
          if (dbError === undefined) {
            dbError = pgDatabaseError(msg.fields)
          }
          return false
        case 'ReadyForQuery': {
          setRowHandler(undefined)
          if (cacheEnabled && parseCompleted) {
            if (dbError === undefined) {
              const entry: CachedStatement = {
                name: stmtName,
                sql,
                paramKey: cacheKey,
                paramOids: describedParamOids,
                fields,
                resultFormats: computeResultFormats(fields, this.registry),
                columnCodecs: this.registry.resolveColumnCodecs(fields),
                registryVersion: this.registry.version,
              }
              const evicted = this.preparedCache.put(entry)
              if (evicted !== undefined) {
                this.pendingCloseStatements.push(evicted.name)
              }
            } else {
              // Parse succeeded on server before Bind/Execute failed; close to prevent leak
              this.pendingCloseStatements.push(stmtName)
            }
          }
          if (dbError !== undefined) {
            reject(dbError)
            return true
          }
          if (errorBox.error !== undefined) {
            reject(errorBox.error)
            return true
          }
          resolve({
            command,
            rowCount,
            fields,
            rows,
            rawRows,
          })
          return true
        }
        default:
          setRowHandler(undefined)
          reject(
            pgProtocolError(
              PG_ERR_UNEXPECTED_STATE,
              `Unexpected message during extended query execution: ${msg.kind}`,
            ),
          )
          return true
      }
    })
    } finally {
      if (releaseTicket !== 0) {
        this.releaseQueueTurn(releaseTicket)
      }
    }
  }

  private async runCanceledForEachRow(
    ticket: number,
    sql: string,
    params: readonly PgParam[],
    onRow: (row: readonly PgValue[]) => void,
    opts: QueryOptions | undefined,
  ): Promise<void> {
    try {
      const cancel = this.beginCancellation(opts)
      try {
        await this.executeForEachRowOnce(sql, params, onRow, opts, false, 0)
      } catch (err) {
        return cancel.rethrow(err)
      } finally {
        cancel.cleanup()
      }
    } finally {
      this.releaseQueueTurn(ticket)
    }
  }

  private async runQueuedForEachRow(
    sql: string,
    params: readonly PgParam[],
    onRow: (row: readonly PgValue[]) => void,
    opts: QueryOptions | undefined,
  ): Promise<void> {
    const turn = this.acquireQueueTurn()
    const ticket = typeof turn === 'number' ? turn : await turn
    try {
      if (!this.needsCancellation(opts)) {
        await this.executeForEachRowOnce(sql, params, onRow, opts, false, 0)
        return
      }
      const cancel = this.beginCancellation(opts)
      try {
        await this.executeForEachRowOnce(sql, params, onRow, opts, false, 0)
      } catch (err) {
        return cancel.rethrow(err)
      } finally {
        cancel.cleanup()
      }
    } finally {
      this.releaseQueueTurn(ticket)
    }
  }

  private decodeDataRowForEachInPlace(
    buf: Uint8Array,
    start: number,
    end: number,
    fields: readonly PgFieldDescription[],
    formats: readonly PgFormatCode[],
    columnCodecs: readonly (TypeCodec | undefined)[],
    scratchRow: PgValue[],
    onRow: (row: readonly PgValue[]) => void,
    errorBox: DecodeErrorBox,
  ): void {
    if (errorBox.error !== undefined) {
      return
    }
    const colCount = fields.length
    scratchRow.length = colCount
    const scannedCount = scanDataRowInPlace(buf, start, end, (colIndex, cellBuf, offset, length) => {
      if (errorBox.error !== undefined || colIndex >= colCount) {
        return
      }
      const field = fields[colIndex]
      if (field === undefined) {
        return
      }
      if (length === -1) {
        scratchRow[colIndex] = null
        return
      }
      const fmt: PgFormatCode =
        colIndex < formats.length ? (formats[colIndex] ?? 0) : field.format
      const codec = colIndex < columnCodecs.length ? columnCodecs[colIndex] : undefined
      try {
        scratchRow[colIndex] = this.registry.decodeCellInPlace(
          field.typeOid,
          fmt,
          codec,
          cellBuf,
          offset,
          length,
        )
      } catch (err) {
        errorBox.error = err
      }
    })
    if (errorBox.error !== undefined) {
      return
    }
    for (let i = scannedCount; i < colCount; i++) {
      scratchRow[i] = null
    }
    try {
      onRow(scratchRow)
    } catch (err) {
      errorBox.error = err
    }
  }

  private decodeDataRowColumnsForEach(
    columns: readonly (Uint8Array | null)[],
    fields: readonly PgFieldDescription[],
    formats: readonly PgFormatCode[],
    columnCodecs: readonly (TypeCodec | undefined)[],
    scratchRow: PgValue[],
    onRow: (row: readonly PgValue[]) => void,
    errorBox: DecodeErrorBox,
  ): void {
    if (errorBox.error !== undefined) {
      return
    }
    const colCount = fields.length
    scratchRow.length = colCount
    for (let i = 0; i < colCount; i++) {
      const field = fields[i]
      if (field === undefined) continue
      const colBytes = i < columns.length ? (columns[i] ?? null) : null
      if (colBytes === null) {
        scratchRow[i] = null
      } else {
        const fmt: PgFormatCode = i < formats.length ? (formats[i] ?? 0) : field.format
        const codec = i < columnCodecs.length ? columnCodecs[i] : undefined
        try {
          scratchRow[i] = this.registry.decodeCellInPlace(
            field.typeOid,
            fmt,
            codec,
            colBytes,
            0,
            colBytes.length,
          )
        } catch (err) {
          errorBox.error = err
          return
        }
      }
    }
    try {
      onRow(scratchRow)
    } catch (err) {
      errorBox.error = err
    }
  }

  private async executeForEachRowOnce(
    sql: string,
    params: readonly PgParam[],
    onRow: (row: readonly PgValue[]) => void,
    opts: QueryOptions | undefined,
    isRetry: boolean,
    releaseTicket: number,
  ): Promise<void> {
    try {
      const sock = this.ensureReady()

      const inferredOids: number[] = []
      for (let i = 0; i < params.length; i++) {
        const p = params[i]
        inferredOids.push(this.registry.inferParamOid(p === undefined ? null : p))
      }

      const cacheEnabled = this.preparedCache.enabled
      const cacheKey = cacheEnabled ? buildStatementCacheKey(sql, inferredOids) : ''
      const cached = cacheEnabled ? this.preparedCache.get(cacheKey) : undefined

      if (cached !== undefined) {
        refreshCachedStatementCodecs(cached, this.registry)
        const cachedFields = cached.fields
        const cachedFormats = cached.resultFormats
        const cachedCodecs = cached.columnCodecs

        const paramFormats: PgFormatCode[] = []
        const paramBytes: (Uint8Array | null)[] = []
        for (let i = 0; i < params.length; i++) {
          const p = params[i]
          const targetOid = cached.paramOids[i] ?? 0
          const encoded = this.registry.encodeParam(p === undefined ? null : p, targetOid, true)
          paramFormats.push(encoded.format)
          paramBytes.push(encoded.bytes)
        }

        this.writeCursor.reset()
        this.writePendingCloses(this.writeCursor)
        this.writeCursor.writeBind('', cached.name, paramFormats, paramBytes, cachedFormats)
        this.writeCursor.writeExecute('', 0)
        this.writeCursor.writeSync()
        const pending = this.flushWriteCursor(sock)
        if (pending !== undefined) await pending

        const scratchRow: PgValue[] = []
        const errorBox: DecodeErrorBox = { error: undefined }
        let dbError: PgDatabaseError | undefined = undefined

        const rowHandler: RawDataRowHandler = (buf, payloadStart, payloadEnd): void => {
          if (errorBox.error !== undefined || dbError !== undefined) {
            return
          }
          this.decodeDataRowForEachInPlace(
            buf,
            payloadStart,
            payloadEnd,
            cachedFields,
            cachedFormats,
            cachedCodecs,
            scratchRow,
            onRow,
            errorBox,
          )
        }

        try {
          await this.runVoidConsumer(rowHandler, (msg, setRowHandler, resolve, reject) => {
            switch (msg.kind) {
              case 'CloseComplete':
              case 'BindComplete':
                return false
              case 'DataRow':
                if (errorBox.error === undefined && dbError === undefined) {
                  this.decodeDataRowColumnsForEach(
                    msg.columns,
                    cachedFields,
                    cachedFormats,
                    cachedCodecs,
                    scratchRow,
                    onRow,
                    errorBox,
                  )
                }
                return false
              case 'CommandComplete':
              case 'EmptyQueryResponse':
                setRowHandler(undefined)
                return false
              case 'ErrorResponse':
                setRowHandler(undefined)
                if (dbError === undefined) {
                  dbError = pgDatabaseError(msg.fields)
                }
                return false
              case 'ReadyForQuery':
                setRowHandler(undefined)
                if (dbError !== undefined) {
                  reject(dbError)
                  return true
                }
                if (errorBox.error !== undefined) {
                  reject(errorBox.error)
                  return true
                }
                resolve()
                return true
              default:
                setRowHandler(undefined)
                reject(
                  pgProtocolError(
                    PG_ERR_UNEXPECTED_STATE,
                    `Unexpected message during cached query execution: ${msg.kind}`,
                  ),
                )
                return true
            }
          })
          return
        } catch (err) {
          if (err instanceof PgDatabaseError && err.code === PG_ERR_CACHED_PLAN_INVALIDATED) {
            this.preparedCache.deleteByKey(cacheKey)
            this.pendingCloseStatements.push(cached.name)
            if (this._txStatus === 'I' && !isRetry) {
              await this.executeForEachRowOnce(sql, params, onRow, opts, true, 0)
              return
            }
          }
          throw err
        }
      }

      const paramFormats: PgFormatCode[] = []
      const paramBytes: (Uint8Array | null)[] = []
      for (let i = 0; i < params.length; i++) {
        const p = params[i]
        const targetOid = inferredOids[i] ?? 0
        const encoded = this.registry.encodeParam(p === undefined ? null : p, targetOid, false)
        paramFormats.push(encoded.format)
        paramBytes.push(encoded.bytes)
      }

      const stmtName = cacheEnabled ? this.preparedCache.nextStatementName() : ''
      this.writeCursor.reset()
      this.writePendingCloses(this.writeCursor)
      this.writeCursor.writeParse(stmtName, sql, inferredOids)
      this.writeCursor.writeDescribe('S', stmtName)
      this.writeCursor.writeBind('', stmtName, paramFormats, paramBytes, [0])
      this.writeCursor.writeExecute('', 0)
      this.writeCursor.writeSync()
      const pending = this.flushWriteCursor(sock)
      if (pending !== undefined) await pending

      let parseCompleted = false
      let describedParamOids: readonly number[] = inferredOids
      let fields: readonly PgFieldDescription[] = []
      let textFormats: readonly PgFormatCode[] = []
      let columnCodecs: readonly (TypeCodec | undefined)[] = []
      const scratchRow: PgValue[] = []
      const errorBox: DecodeErrorBox = { error: undefined }
      let dbError: PgDatabaseError | undefined = undefined

      await this.runVoidConsumer(undefined, (msg, setRowHandler, resolve, reject) => {
        switch (msg.kind) {
          case 'CloseComplete':
          case 'BindComplete':
            return false
          case 'ParseComplete':
            parseCompleted = true
            return false
          case 'ParameterDescription':
            describedParamOids = msg.oids
            return false
          case 'RowDescription': {
            fields = msg.fields
            const fmts: PgFormatCode[] = []
            for (let i = 0; i < msg.fields.length; i++) {
              fmts.push(0)
            }
            textFormats = fmts
            columnCodecs = this.registry.resolveColumnCodecs(fields)
            if (dbError === undefined) {
              const snapFields = fields
              const snapFormats = textFormats
              const snapCodecs = columnCodecs
              setRowHandler((buf, payloadStart, payloadEnd) => {
                if (errorBox.error !== undefined || dbError !== undefined) {
                  return
                }
                this.decodeDataRowForEachInPlace(
                  buf,
                  payloadStart,
                  payloadEnd,
                  snapFields,
                  snapFormats,
                  snapCodecs,
                  scratchRow,
                  onRow,
                  errorBox,
                )
              })
            }
            return false
          }
          case 'NoData':
            setRowHandler(undefined)
            fields = []
            textFormats = []
            columnCodecs = []
            return false
          case 'DataRow':
            if (errorBox.error === undefined && dbError === undefined) {
              this.decodeDataRowColumnsForEach(
                msg.columns,
                fields,
                textFormats,
                columnCodecs,
                scratchRow,
                onRow,
                errorBox,
              )
            }
            return false
          case 'CommandComplete':
          case 'EmptyQueryResponse':
            setRowHandler(undefined)
            return false
          case 'ErrorResponse':
            setRowHandler(undefined)
            if (dbError === undefined) {
              dbError = pgDatabaseError(msg.fields)
            }
            return false
          case 'ReadyForQuery': {
            setRowHandler(undefined)
            if (cacheEnabled && parseCompleted) {
              if (dbError === undefined) {
                const entry: CachedStatement = {
                  name: stmtName,
                  sql,
                  paramKey: cacheKey,
                  paramOids: describedParamOids,
                  fields,
                  resultFormats: computeResultFormats(fields, this.registry),
                  columnCodecs: this.registry.resolveColumnCodecs(fields),
                  registryVersion: this.registry.version,
                }
                const evicted = this.preparedCache.put(entry)
                if (evicted !== undefined) {
                  this.pendingCloseStatements.push(evicted.name)
                }
              } else {
                this.pendingCloseStatements.push(stmtName)
              }
            }
            if (dbError !== undefined) {
              reject(dbError)
              return true
            }
            if (errorBox.error !== undefined) {
              reject(errorBox.error)
              return true
            }
            resolve()
            return true
          }
          default:
            setRowHandler(undefined)
            reject(
              pgProtocolError(
                PG_ERR_UNEXPECTED_STATE,
                `Unexpected message during extended query execution: ${msg.kind}`,
              ),
            )
            return true
        }
      })
    } finally {
      if (releaseTicket !== 0) {
        this.releaseQueueTurn(releaseTicket)
      }
    }
  }

  private async executeSimpleDirect(
    sql: string,
    opts: QueryOptions | undefined,
  ): Promise<readonly SimpleQueryResult[]> {
    const cancel = this.needsCancellation(opts) ? this.beginCancellation(opts) : undefined
    try {
      const sock = this.ensureReady()
      const rowMode: PgRowMode = opts?.rowMode ?? 'both'
      this.writeCursor.reset()
      this.writeCursor.writeSimpleQuery(sql)
      const pending = this.flushWriteCursor(sock)
      if (pending !== undefined) await pending

      const results: SimpleQueryResult[] = []
      let currentFields: readonly PgFieldDescription[] = []
      let currentFormats: readonly PgFormatCode[] = []
      let currentCodecs: readonly (TypeCodec | undefined)[] = []
      let currentRows: PgRow[] = []
      let currentRawRows: (readonly PgValue[])[] = []
      const errorBox: DecodeErrorBox = { error: undefined }
      let dbError: PgDatabaseError | undefined = undefined

      return await this.runSimpleConsumer(undefined, (msg, setRowHandler, resolve, reject) => {
        switch (msg.kind) {
          case 'RowDescription': {
            currentFields = msg.fields
            const fmts: PgFormatCode[] = []
            for (let i = 0; i < msg.fields.length; i++) {
              fmts.push(0)
            }
            currentFormats = fmts
            currentCodecs = this.registry.resolveColumnCodecs(currentFields)
            currentRows = []
            currentRawRows = []
            if (dbError === undefined) {
              const snapFields = currentFields
              const snapFormats = currentFormats
              const snapCodecs = currentCodecs
              const snapRows = currentRows
              const snapRawRows = currentRawRows
              setRowHandler((buf, payloadStart, payloadEnd) => {
                decodeDataRowBufferInPlace(
                  buf,
                  payloadStart,
                  payloadEnd,
                  this.registry,
                  snapFields,
                  snapFormats,
                  snapCodecs,
                  rowMode,
                  snapRows,
                  snapRawRows,
                  errorBox,
                )
              })
            }
            return false
          }
          case 'DataRow':
            if (errorBox.error === undefined && dbError === undefined) {
              try {
                decodeDataRowColumns(
                  msg.columns,
                  this.registry,
                  currentFields,
                  currentFormats,
                  currentCodecs,
                  rowMode,
                  currentRows,
                  currentRawRows,
                )
              } catch (err) {
                errorBox.error = err
              }
            }
            return false
          case 'CommandComplete': {
            setRowHandler(undefined)
            const parsed = parseCommandCompleteTag(msg.tag)
            results.push({
              command: parsed.command,
              rowCount: parsed.rowCount,
              fields: currentFields,
              rows: currentRows,
              rawRows: currentRawRows,
            })
            currentFields = []
            currentFormats = []
            currentCodecs = []
            currentRows = []
            currentRawRows = []
            return false
          }
          case 'EmptyQueryResponse':
            setRowHandler(undefined)
            results.push({
              command: '',
              rowCount: null,
              fields: [],
              rows: [],
              rawRows: [],
            })
            currentFields = []
            currentFormats = []
            currentCodecs = []
            currentRows = []
            currentRawRows = []
            return false
          case 'ErrorResponse':
            setRowHandler(undefined)
            if (dbError === undefined) {
              dbError = pgDatabaseError(msg.fields)
            }
            return false
          case 'ReadyForQuery':
            setRowHandler(undefined)
            if (dbError !== undefined) {
              reject(dbError)
              return true
            }
            if (errorBox.error !== undefined) {
              reject(errorBox.error)
              return true
            }
            resolve(results)
            return true
          default:
            setRowHandler(undefined)
            reject(
              pgProtocolError(
                PG_ERR_UNEXPECTED_STATE,
                `Unexpected message during simple query: ${msg.kind}`,
              ),
            )
            return true
        }
      })
    } catch (err) {
      if (cancel !== undefined) return cancel.rethrow(err)
      throw err
    } finally {
      if (cancel !== undefined) cancel.cleanup()
    }
  }

  private async executePipelineDirect(
    items: readonly PipelineItem[],
    opts: QueryOptions | undefined,
  ): Promise<readonly PipelineItemResult[]> {
    const cancel = this.needsCancellation(opts) ? this.beginCancellation(opts) : undefined
    try {
      const sock = this.ensureReady()
      const rowMode: PgRowMode = opts?.rowMode ?? 'both'
      const cacheEnabled = this.preparedCache.enabled

      const plans: PipelineItemPlan[] = []
      const writeSpecs: (
        | {
            readonly cached: true
            readonly stmtName: string
            readonly paramFormats: readonly PgFormatCode[]
            readonly paramBytes: readonly (Uint8Array | null)[]
            readonly resultFormats: readonly PgFormatCode[]
          }
        | {
            readonly cached: false
            readonly sql: string
            readonly inferredOids: readonly number[]
            readonly paramFormats: readonly PgFormatCode[]
            readonly paramBytes: readonly (Uint8Array | null)[]
          }
      )[] = []

      for (let i = 0; i < items.length; i++) {
        const item = items[i]
        if (item === undefined) continue
        const params = item.params ?? []
        const inferredOids: number[] = []
        for (let j = 0; j < params.length; j++) {
          const p = params[j]
          inferredOids.push(this.registry.inferParamOid(p === undefined ? null : p))
        }

        const cached = cacheEnabled
          ? this.preparedCache.get(buildStatementCacheKey(item.sql, inferredOids))
          : undefined

        if (cached !== undefined) {
          refreshCachedStatementCodecs(cached, this.registry)
          const paramFormats: PgFormatCode[] = []
          const paramBytes: (Uint8Array | null)[] = []
          for (let j = 0; j < params.length; j++) {
            const p = params[j]
            const targetOid = cached.paramOids[j] ?? 0
            const encoded = this.registry.encodeParam(p === undefined ? null : p, targetOid, true)
            paramFormats.push(encoded.format)
            paramBytes.push(encoded.bytes)
          }
          plans.push({
            cached: true,
            fields: cached.fields,
            resultFormats: cached.resultFormats,
            columnCodecs: cached.columnCodecs,
          })
          writeSpecs.push({
            cached: true,
            stmtName: cached.name,
            paramFormats,
            paramBytes,
            resultFormats: cached.resultFormats,
          })
        } else {
          // Unnamed statement + safe text format so mid-pipeline failure never pollutes LRU
          const paramFormats: PgFormatCode[] = []
          const paramBytes: (Uint8Array | null)[] = []
          for (let j = 0; j < params.length; j++) {
            const p = params[j]
            const targetOid = inferredOids[j] ?? 0
            const encoded = this.registry.encodeParam(p === undefined ? null : p, targetOid, false)
            paramFormats.push(encoded.format)
            paramBytes.push(encoded.bytes)
          }
          plans.push({
            cached: false,
            fields: [],
            resultFormats: [0],
            columnCodecs: [],
          })
          writeSpecs.push({
            cached: false,
            sql: item.sql,
            inferredOids,
            paramFormats,
            paramBytes,
          })
        }
      }

      // Start reading backend responses CONCURRENTLY before writing to prevent TCP deadlock
      const readPromise = this.readPipelineResponses(plans, rowMode)

      this.writeCursor.reset()
      this.writePendingCloses(this.writeCursor)
      let itemsInBatch = 0

      let writeErr: unknown = undefined
      try {
        for (let i = 0; i < writeSpecs.length; i++) {
          const spec = writeSpecs[i]
          if (spec === undefined) continue
          if (spec.cached) {
            this.writeCursor.writeBind(
              '',
              spec.stmtName,
              spec.paramFormats,
              spec.paramBytes,
              spec.resultFormats,
            )
            this.writeCursor.writeExecute('', 0)
          } else {
            this.writeCursor.writeParse('', spec.sql, spec.inferredOids)
            this.writeCursor.writeDescribe('S', '')
            this.writeCursor.writeBind('', '', spec.paramFormats, spec.paramBytes, [0])
            this.writeCursor.writeExecute('', 0)
          }
          itemsInBatch += 1

          const isLast = i === writeSpecs.length - 1
          if (isLast) {
            this.writeCursor.writeSync()
            const pending = this.flushWriteCursor(sock)
            if (pending !== undefined) await pending
            itemsInBatch = 0
          } else if (
            itemsInBatch >= PIPELINE_FLUSH_BATCH_ITEMS ||
            this.writeCursor.length >= PIPELINE_FLUSH_BATCH_BYTES
          ) {
            this.writeCursor.writeFlush()
            const pending = this.flushWriteCursor(sock, true)
            if (pending !== undefined) await pending
            itemsInBatch = 0
          }
        }
      } catch (err) {
        this.writeCursor.reset()
        this.writeCursor.shrinkIfOversized()
        writeErr = err
      }

      if (writeErr !== undefined) {
        try {
          await readPromise
        } catch {
          // Prefer the originating write error
        }
        throw writeErr
      }

      return await readPromise
    } catch (err) {
      if (cancel !== undefined) return cancel.rethrow(err)
      throw err
    } finally {
      if (cancel !== undefined) cancel.cleanup()
    }
  }

  private readPipelineResponses(
    plans: readonly PipelineItemPlan[],
    rowMode: PgRowMode,
  ): Promise<readonly PipelineItemResult[]> {
    const results: PipelineItemResult[] = []
    let itemIndex = 0
    let aborted = false

    const makeRowHandler = (
      fields: readonly PgFieldDescription[],
      formats: readonly PgFormatCode[],
      columnCodecs: readonly (TypeCodec | undefined)[],
      rows: PgRow[],
      rawRows: (readonly PgValue[])[],
      errorBox: DecodeErrorBox,
    ): RawDataRowHandler => {
      return (buf, payloadStart, payloadEnd): void => {
        decodeDataRowBufferInPlace(
          buf,
          payloadStart,
          payloadEnd,
          this.registry,
          fields,
          formats,
          columnCodecs,
          rowMode,
          rows,
          rawRows,
          errorBox,
        )
      }
    }

    const initItem = (
      idx: number,
    ): {
      fields: readonly PgFieldDescription[]
      formats: readonly PgFormatCode[]
      columnCodecs: readonly (TypeCodec | undefined)[]
      rows: PgRow[]
      rawRows: (readonly PgValue[])[]
      errorBox: DecodeErrorBox
      rowHandler: RawDataRowHandler | undefined
    } => {
      const plan = plans[idx]
      const rows: PgRow[] = []
      const rawRows: (readonly PgValue[])[] = []
      const errorBox: DecodeErrorBox = { error: undefined }
      if (plan !== undefined && plan.cached) {
        return {
          fields: plan.fields,
          formats: plan.resultFormats,
          columnCodecs: plan.columnCodecs,
          rows,
          rawRows,
          errorBox,
          rowHandler: makeRowHandler(
            plan.fields,
            plan.resultFormats,
            plan.columnCodecs,
            rows,
            rawRows,
            errorBox,
          ),
        }
      }
      return {
        fields: [],
        formats: [],
        columnCodecs: [],
        rows,
        rawRows,
        errorBox,
        rowHandler: undefined,
      }
    }

    let current = initItem(0)

    return this.runPipelineConsumer(current.rowHandler, (msg, setRowHandler, resolve, reject) => {
      if (msg.kind === 'ReadyForQuery') {
        setRowHandler(undefined)
        while (results.length < plans.length) {
          results.push({ kind: 'aborted' })
        }
        resolve(results)
        return true
      }

      if (aborted) {
        return false
      }

      switch (msg.kind) {
        case 'CloseComplete':
        case 'ParseComplete':
        case 'ParameterDescription':
        case 'BindComplete':
          return false
        case 'RowDescription': {
          const fmts: PgFormatCode[] = []
          for (let i = 0; i < msg.fields.length; i++) {
            const f = msg.fields[i]
            fmts.push(f !== undefined ? f.format : 0)
          }
          const codecs = this.registry.resolveColumnCodecs(msg.fields)
          const handler = makeRowHandler(
            msg.fields,
            fmts,
            codecs,
            current.rows,
            current.rawRows,
            current.errorBox,
          )
          current = {
            fields: msg.fields,
            formats: fmts,
            columnCodecs: codecs,
            rows: current.rows,
            rawRows: current.rawRows,
            errorBox: current.errorBox,
            rowHandler: handler,
          }
          setRowHandler(handler)
          return false
        }
        case 'NoData':
          current = {
            fields: [],
            formats: [],
            columnCodecs: [],
            rows: current.rows,
            rawRows: current.rawRows,
            errorBox: current.errorBox,
            rowHandler: undefined,
          }
          setRowHandler(undefined)
          return false
        case 'DataRow':
          if (current.errorBox.error === undefined) {
            try {
              decodeDataRowColumns(
                msg.columns,
                this.registry,
                current.fields,
                current.formats,
                current.columnCodecs,
                rowMode,
                current.rows,
                current.rawRows,
              )
            } catch (err) {
              current.errorBox.error = err
            }
          }
          return false
        case 'CommandComplete': {
          if (current.errorBox.error !== undefined) {
            results.push({
              kind: 'err',
              error: toPgError(current.errorBox.error, PG_ERR_MALFORMED_VALUE, 'Row decode failed'),
            })
          } else {
            const parsed = parseCommandCompleteTag(msg.tag)
            results.push({
              kind: 'ok',
              result: {
                command: parsed.command,
                rowCount: parsed.rowCount,
                fields: current.fields,
                rows: current.rows,
                rawRows: current.rawRows,
              },
            })
          }
          itemIndex += 1
          current = initItem(itemIndex)
          setRowHandler(current.rowHandler)
          return false
        }
        case 'EmptyQueryResponse':
          results.push({
            kind: 'ok',
            result: {
              command: '',
              rowCount: null,
              fields: [],
              rows: [],
              rawRows: [],
            },
          })
          itemIndex += 1
          current = initItem(itemIndex)
          setRowHandler(current.rowHandler)
          return false
        case 'ErrorResponse':
          setRowHandler(undefined)
          results.push({
            kind: 'err',
            error: pgDatabaseError(msg.fields),
          })
          aborted = true
          itemIndex += 1
          return false
        default:
          setRowHandler(undefined)
          reject(
            pgProtocolError(
              PG_ERR_UNEXPECTED_STATE,
              `Unexpected message during pipeline execution: ${msg.kind}`,
            ),
          )
          return true
      }
    })
  }

  private async executePrepareDirect(
    sql: string,
    paramOids: readonly number[],
    opts: QueryOptions | undefined,
  ): Promise<PreparedStatement> {
    const cancel = this.needsCancellation(opts) ? this.beginCancellation(opts) : undefined
    try {
      const sock = this.ensureReady()
      const stmtName = this.preparedCache.nextStatementName()
      this.writeCursor.reset()
      this.writePendingCloses(this.writeCursor)
      this.writeCursor.writeParse(stmtName, sql, paramOids)
      this.writeCursor.writeDescribe('S', stmtName)
      this.writeCursor.writeSync()
      const pending = this.flushWriteCursor(sock)
      if (pending !== undefined) await pending

      let describedParamOids: readonly number[] = paramOids
      let fields: readonly PgFieldDescription[] = []
      let dbError: PgDatabaseError | undefined = undefined

      while (true) {
        const msg = await this.readNextMessage()
        switch (msg.kind) {
          case 'CloseComplete':
          case 'ParseComplete':
            break
          case 'ParameterDescription':
            describedParamOids = msg.oids
            break
          case 'RowDescription':
            fields = msg.fields
            break
          case 'NoData':
            fields = []
            break
          case 'ErrorResponse':
            if (dbError === undefined) {
              dbError = pgDatabaseError(msg.fields)
            }
            break
          case 'ReadyForQuery': {
            this._txStatus = msg.txStatus
            if (dbError !== undefined) {
              throw dbError
            }
            let resultFormats = computeResultFormats(fields, this.registry)
            let columnCodecs = this.registry.resolveColumnCodecs(fields)
            let registryVersion = this.registry.version
            const owner: PgClient = this
            let closedStmt = false

            const handle: PreparedStatement = {
              name: stmtName,
              sql,
              paramOids: describedParamOids,
              fields,
              execute(
                execParams?: readonly PgParam[],
                execOpts?: QueryOptions,
              ): Promise<QueryResult> {
                if (closedStmt) {
                  return Promise.reject(
                    pgConnectionError(
                      PG_ERR_CLOSED,
                      `Prepared statement '${stmtName}' has been closed`,
                    ),
                  )
                }
                if (execOpts?.signal !== undefined && execOpts.signal.aborted) {
                  return Promise.reject(
                    pgTimeoutError(
                      PG_ERR_QUERY_CANCELED,
                      'Query was canceled by AbortSignal',
                      0,
                    ),
                  )
                }
                return (async (): Promise<QueryResult> => {
                  const turn = owner.acquireQueueTurn()
                  const ticket = typeof turn === 'number' ? turn : await turn
                  try {
                    const execCancel = owner.needsCancellation(execOpts)
                      ? owner.beginCancellation(execOpts)
                      : undefined
                    try {
                      if (closedStmt) {
                        throw pgConnectionError(
                          PG_ERR_CLOSED,
                          `Prepared statement '${stmtName}' has been closed`,
                        )
                      }
                      const activeSock = owner.ensureReady()
                      if (registryVersion !== owner.registry.version) {
                        resultFormats = computeResultFormats(fields, owner.registry)
                        columnCodecs = owner.registry.resolveColumnCodecs(fields)
                        registryVersion = owner.registry.version
                      }
                      const snapFormats = resultFormats
                      const snapCodecs = columnCodecs
                      const rowMode: PgRowMode = execOpts?.rowMode ?? 'both'
                      const pList = execParams ?? []
                      const paramFormats: PgFormatCode[] = []
                      const paramBytes: (Uint8Array | null)[] = []
                      for (let i = 0; i < pList.length; i++) {
                        const p = pList[i]
                        const targetOid = describedParamOids[i] ?? 0
                        const encoded = owner.registry.encodeParam(
                          p === undefined ? null : p,
                          targetOid,
                          true,
                        )
                        paramFormats.push(encoded.format)
                        paramBytes.push(encoded.bytes)
                      }

                      owner.writeCursor.reset()
                      owner.writePendingCloses(owner.writeCursor)
                      owner.writeCursor.writeBind('', stmtName, paramFormats, paramBytes, snapFormats)
                      owner.writeCursor.writeExecute('', 0)
                      owner.writeCursor.writeSync()
                      const pending = owner.flushWriteCursor(activeSock)
                      if (pending !== undefined) await pending

                      const rows: PgRow[] = []
                      const rawRows: (readonly PgValue[])[] = []
                      const errorBox: DecodeErrorBox = { error: undefined }
                      let command = ''
                      let rowCount: number | null = null
                      let execDbError: PgDatabaseError | undefined = undefined

                      const execRowHandler: RawDataRowHandler = (buf, payloadStart, payloadEnd): void => {
                        decodeDataRowBufferInPlace(
                          buf,
                          payloadStart,
                          payloadEnd,
                          owner.registry,
                          fields,
                          snapFormats,
                          snapCodecs,
                          rowMode,
                          rows,
                          rawRows,
                          errorBox,
                        )
                      }

                      return await owner.runQueryConsumer(
                        execRowHandler,
                        (reply, setRowHandler, resolve, reject) => {
                          switch (reply.kind) {
                            case 'CloseComplete':
                            case 'BindComplete':
                              return false
                            case 'DataRow':
                              if (errorBox.error === undefined && execDbError === undefined) {
                                try {
                                  decodeDataRowColumns(
                                    reply.columns,
                                    owner.registry,
                                    fields,
                                    snapFormats,
                                    snapCodecs,
                                    rowMode,
                                    rows,
                                    rawRows,
                                  )
                                } catch (err) {
                                  errorBox.error = err
                                }
                              }
                              return false
                            case 'CommandComplete': {
                              setRowHandler(undefined)
                              const parsed = parseCommandCompleteTag(reply.tag)
                              command = parsed.command
                              rowCount = parsed.rowCount
                              return false
                            }
                            case 'EmptyQueryResponse':
                              setRowHandler(undefined)
                              command = ''
                              rowCount = null
                              return false
                            case 'ErrorResponse':
                              setRowHandler(undefined)
                              if (execDbError === undefined) {
                                execDbError = pgDatabaseError(reply.fields)
                              }
                              return false
                            case 'ReadyForQuery':
                              setRowHandler(undefined)
                              if (execDbError !== undefined) {
                                reject(execDbError)
                                return true
                              }
                              if (errorBox.error !== undefined) {
                                reject(errorBox.error)
                                return true
                              }
                              resolve({
                                command,
                                rowCount,
                                fields,
                                rows,
                                rawRows,
                              })
                              return true
                            default:
                              setRowHandler(undefined)
                              reject(
                                pgProtocolError(
                                  PG_ERR_UNEXPECTED_STATE,
                                  `Unexpected message during prepared statement execute: ${reply.kind}`,
                                ),
                              )
                              return true
                          }
                        },
                      )
                    } catch (err) {
                      if (execCancel !== undefined) return execCancel.rethrow(err)
                      throw err
                    } finally {
                      if (execCancel !== undefined) execCancel.cleanup()
                    }
                  } finally {
                    owner.releaseQueueTurn(ticket)
                  }
                })()
              },
              close(): Promise<void> {
                if (closedStmt) {
                  return Promise.resolve()
                }
                closedStmt = true
                return (async (): Promise<void> => {
                  const turn = owner.acquireQueueTurn()
                  const ticket = typeof turn === 'number' ? turn : await turn
                  try {
                    if (owner.closed || owner.fatalError !== undefined || owner.socket === undefined) {
                      return
                    }
                    const activeSock = owner.ensureReady()
                    owner.writeCursor.reset()
                    owner.writeCursor.writeClose('S', stmtName)
                    owner.writeCursor.writeSync()
                    const pending = owner.flushWriteCursor(activeSock)
                    if (pending !== undefined) await pending
                    let closeErr: PgDatabaseError | undefined = undefined
                    while (true) {
                      const reply = await owner.readNextMessage()
                      if (reply.kind === 'CloseComplete') {
                        continue
                      }
                      if (reply.kind === 'ErrorResponse') {
                        if (closeErr === undefined) {
                          closeErr = pgDatabaseError(reply.fields)
                        }
                        continue
                      }
                      if (reply.kind === 'ReadyForQuery') {
                        owner._txStatus = reply.txStatus
                        if (closeErr !== undefined) {
                          throw closeErr
                        }
                        return
                      }
                      throw pgProtocolError(
                        PG_ERR_UNEXPECTED_STATE,
                        `Unexpected message while closing prepared statement: ${reply.kind}`,
                      )
                    }
                  } finally {
                    owner.releaseQueueTurn(ticket)
                  }
                })()
              },
            }

            return handle
          }
          default:
            throw pgProtocolError(
              PG_ERR_UNEXPECTED_STATE,
              `Unexpected message during prepare(): ${msg.kind}`,
            )
        }
      }
    } catch (err) {
      if (cancel !== undefined) return cancel.rethrow(err)
      throw err
    } finally {
      if (cancel !== undefined) cancel.cleanup()
    }
  }

  private writeFrames(chunks: readonly Uint8Array[]): Promise<void> {
    const sock = this.ensureReady()
    const pending = this.writeBuffer(sock, concatChunks(chunks))
    return pending !== undefined ? pending : Promise.resolve()
  }

  private writeBuffer(sock: Socket, buf: Uint8Array): Promise<void> | undefined {
    if (buf.length === 0) {
      return undefined
    }
    if (sock.destroyed) {
      throw pgConnectionError(PG_ERR_CONNECTION_DROPPED, 'Socket write failed: socket is destroyed')
    }
    let ok: boolean
    try {
      ok = sock.write(buf)
    } catch (err) {
      throw toPgError(err, PG_ERR_CONNECTION_DROPPED, 'Socket write failed')
    }
    if (ok) {
      return undefined
    }
    if (sock.destroyed) {
      throw pgConnectionError(PG_ERR_CONNECTION_DROPPED, 'Socket closed while draining write')
    }
    return new Promise<void>((resolve, reject) => {
      let settled = false
      const cleanup = (): void => {
        sock.off('drain', onDrain)
        sock.off('error', onError)
        sock.off('close', onClose)
      }
      const onDrain = (): void => {
        if (settled) return
        settled = true
        cleanup()
        resolve()
      }
      const onError = (err: Error): void => {
        if (settled) return
        settled = true
        cleanup()
        reject(toPgError(err, PG_ERR_CONNECTION_DROPPED, 'Socket write failed'))
      }
      const onClose = (): void => {
        if (settled) return
        settled = true
        cleanup()
        reject(
          pgConnectionError(PG_ERR_CONNECTION_DROPPED, 'Socket closed while draining write'),
        )
      }
      sock.once('drain', onDrain)
      sock.once('error', onError)
      sock.once('close', onClose)
    })
  }

  private observeMessage(msg: BackendMessage): BackendMessage {
    if (msg.kind === 'ReadyForQuery') {
      this._txStatus = msg.txStatus
    }
    return msg
  }

  private tryReadNextMessageSync(): BackendMessage | undefined {
    if (this.messageQueueHead >= this.messageQueue.length) {
      return undefined
    }
    const msg = this.messageQueue[this.messageQueueHead]
    this.messageQueueHead += 1
    if (this.messageQueueHead >= this.messageQueue.length) {
      this.messageQueue = []
      this.messageQueueHead = 0
    } else if (
      this.messageQueueHead >= 64 &&
      this.messageQueueHead * 2 >= this.messageQueue.length
    ) {
      this.messageQueue = this.messageQueue.slice(this.messageQueueHead)
      this.messageQueueHead = 0
    }
    return msg !== undefined ? this.observeMessage(msg) : undefined
  }

  private runVoidConsumer(
    initialRowHandler: RawDataRowHandler | undefined,
    onMessage: (
      msg: BackendMessage,
      setRowHandler: (handler: RawDataRowHandler | undefined) => void,
      resolve: () => void,
      reject: (err: unknown) => void,
    ) => boolean,
  ): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      let settled = false
      let pendingRowHandler: RawDataRowHandler | undefined = initialRowHandler

      const setRowHandler = (handler: RawDataRowHandler | undefined): void => {
        pendingRowHandler = handler
        if (this.activeConsumer !== undefined) {
          this.activeRowHandler = handler
        }
      }

      const finishResolve = (): void => {
        if (settled) return
        settled = true
        this.activeConsumer = undefined
        this.activeRowHandler = undefined
        this.activeReject = undefined
        resolve()
      }

      const finishReject = (err: unknown): void => {
        if (settled) return
        settled = true
        this.activeConsumer = undefined
        this.activeRowHandler = undefined
        this.activeReject = undefined
        reject(err)
      }

      while (!settled) {
        const queued = this.tryReadNextMessageSync()
        if (queued === undefined) {
          break
        }
        if (onMessage(queued, setRowHandler, finishResolve, finishReject)) {
          return
        }
      }
      if (settled) {
        return
      }
      if (this.fatalError !== undefined) {
        finishReject(this.fatalError)
        return
      }
      if (this.closed) {
        finishReject(pgConnectionError(PG_ERR_CLOSED, 'Client is closed'))
        return
      }
      if (this.pendingWaiter !== undefined || this.activeConsumer !== undefined) {
        finishReject(
          pgProtocolError(PG_ERR_UNEXPECTED_STATE, 'Concurrent protocol consumer detected'),
        )
        return
      }

      this.activeRowHandler = pendingRowHandler
      this.activeReject = (err: Error): void => {
        finishReject(err)
      }
      this.activeConsumer = (msg: BackendMessage): boolean => {
        return onMessage(msg, setRowHandler, finishResolve, finishReject)
      }
    })
  }

  private runQueryConsumer(
    initialRowHandler: RawDataRowHandler | undefined,
    onMessage: (
      msg: BackendMessage,
      setRowHandler: (handler: RawDataRowHandler | undefined) => void,
      resolve: (res: QueryResult) => void,
      reject: (err: unknown) => void,
    ) => boolean,
  ): Promise<QueryResult> {
    return new Promise<QueryResult>((resolve, reject) => {
      let settled = false
      let pendingRowHandler: RawDataRowHandler | undefined = initialRowHandler

      const setRowHandler = (handler: RawDataRowHandler | undefined): void => {
        pendingRowHandler = handler
        if (this.activeConsumer !== undefined) {
          this.activeRowHandler = handler
        }
      }

      const finishResolve = (res: QueryResult): void => {
        if (settled) return
        settled = true
        this.activeConsumer = undefined
        this.activeRowHandler = undefined
        this.activeReject = undefined
        resolve(res)
      }

      const finishReject = (err: unknown): void => {
        if (settled) return
        settled = true
        this.activeConsumer = undefined
        this.activeRowHandler = undefined
        this.activeReject = undefined
        reject(err)
      }

      while (!settled) {
        const queued = this.tryReadNextMessageSync()
        if (queued === undefined) {
          break
        }
        if (onMessage(queued, setRowHandler, finishResolve, finishReject)) {
          return
        }
      }
      if (settled) {
        return
      }
      if (this.fatalError !== undefined) {
        finishReject(this.fatalError)
        return
      }
      if (this.closed) {
        finishReject(pgConnectionError(PG_ERR_CLOSED, 'Client is closed'))
        return
      }
      if (this.pendingWaiter !== undefined || this.activeConsumer !== undefined) {
        finishReject(
          pgProtocolError(PG_ERR_UNEXPECTED_STATE, 'Concurrent protocol consumer detected'),
        )
        return
      }

      this.activeRowHandler = pendingRowHandler
      this.activeReject = (err: Error): void => {
        finishReject(err)
      }
      this.activeConsumer = (msg: BackendMessage): boolean => {
        return onMessage(msg, setRowHandler, finishResolve, finishReject)
      }
    })
  }

  private runSimpleConsumer(
    initialRowHandler: RawDataRowHandler | undefined,
    onMessage: (
      msg: BackendMessage,
      setRowHandler: (handler: RawDataRowHandler | undefined) => void,
      resolve: (res: readonly SimpleQueryResult[]) => void,
      reject: (err: unknown) => void,
    ) => boolean,
  ): Promise<readonly SimpleQueryResult[]> {
    return new Promise<readonly SimpleQueryResult[]>((resolve, reject) => {
      let settled = false
      let pendingRowHandler: RawDataRowHandler | undefined = initialRowHandler

      const setRowHandler = (handler: RawDataRowHandler | undefined): void => {
        pendingRowHandler = handler
        if (this.activeConsumer !== undefined) {
          this.activeRowHandler = handler
        }
      }

      const finishResolve = (res: readonly SimpleQueryResult[]): void => {
        if (settled) return
        settled = true
        this.activeConsumer = undefined
        this.activeRowHandler = undefined
        this.activeReject = undefined
        resolve(res)
      }

      const finishReject = (err: unknown): void => {
        if (settled) return
        settled = true
        this.activeConsumer = undefined
        this.activeRowHandler = undefined
        this.activeReject = undefined
        reject(err)
      }

      while (!settled) {
        const queued = this.tryReadNextMessageSync()
        if (queued === undefined) {
          break
        }
        if (onMessage(queued, setRowHandler, finishResolve, finishReject)) {
          return
        }
      }
      if (settled) {
        return
      }
      if (this.fatalError !== undefined) {
        finishReject(this.fatalError)
        return
      }
      if (this.closed) {
        finishReject(pgConnectionError(PG_ERR_CLOSED, 'Client is closed'))
        return
      }
      if (this.pendingWaiter !== undefined || this.activeConsumer !== undefined) {
        finishReject(
          pgProtocolError(PG_ERR_UNEXPECTED_STATE, 'Concurrent protocol consumer detected'),
        )
        return
      }

      this.activeRowHandler = pendingRowHandler
      this.activeReject = (err: Error): void => {
        finishReject(err)
      }
      this.activeConsumer = (msg: BackendMessage): boolean => {
        return onMessage(msg, setRowHandler, finishResolve, finishReject)
      }
    })
  }

  private runPipelineConsumer(
    initialRowHandler: RawDataRowHandler | undefined,
    onMessage: (
      msg: BackendMessage,
      setRowHandler: (handler: RawDataRowHandler | undefined) => void,
      resolve: (res: readonly PipelineItemResult[]) => void,
      reject: (err: unknown) => void,
    ) => boolean,
  ): Promise<readonly PipelineItemResult[]> {
    return new Promise<readonly PipelineItemResult[]>((resolve, reject) => {
      let settled = false
      let pendingRowHandler: RawDataRowHandler | undefined = initialRowHandler

      const setRowHandler = (handler: RawDataRowHandler | undefined): void => {
        pendingRowHandler = handler
        if (this.activeConsumer !== undefined) {
          this.activeRowHandler = handler
        }
      }

      const finishResolve = (res: readonly PipelineItemResult[]): void => {
        if (settled) return
        settled = true
        this.activeConsumer = undefined
        this.activeRowHandler = undefined
        this.activeReject = undefined
        resolve(res)
      }

      const finishReject = (err: unknown): void => {
        if (settled) return
        settled = true
        this.activeConsumer = undefined
        this.activeRowHandler = undefined
        this.activeReject = undefined
        reject(err)
      }

      while (!settled) {
        const queued = this.tryReadNextMessageSync()
        if (queued === undefined) {
          break
        }
        if (onMessage(queued, setRowHandler, finishResolve, finishReject)) {
          return
        }
      }
      if (settled) {
        return
      }
      if (this.fatalError !== undefined) {
        finishReject(this.fatalError)
        return
      }
      if (this.closed) {
        finishReject(pgConnectionError(PG_ERR_CLOSED, 'Client is closed'))
        return
      }
      if (this.pendingWaiter !== undefined || this.activeConsumer !== undefined) {
        finishReject(
          pgProtocolError(PG_ERR_UNEXPECTED_STATE, 'Concurrent protocol consumer detected'),
        )
        return
      }

      this.activeRowHandler = pendingRowHandler
      this.activeReject = (err: Error): void => {
        finishReject(err)
      }
      this.activeConsumer = (msg: BackendMessage): boolean => {
        return onMessage(msg, setRowHandler, finishResolve, finishReject)
      }
    })
  }

  private readNextMessage(signal?: AbortSignal): Promise<BackendMessage> {
    const queued = this.tryReadNextMessageSync()
    if (queued !== undefined) {
      return Promise.resolve(queued)
    }

    if (this.fatalError !== undefined) {
      return Promise.reject(this.fatalError)
    }
    if (this.closed) {
      return Promise.reject(pgConnectionError(PG_ERR_CLOSED, 'Client is closed'))
    }
    if (signal !== undefined && signal.aborted) {
      return Promise.reject(
        pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Read was canceled by AbortSignal', 0),
      )
    }
    if (this.pendingWaiter !== undefined || this.activeConsumer !== undefined) {
      return Promise.reject(
        pgProtocolError(PG_ERR_UNEXPECTED_STATE, 'Concurrent readNextMessage() call detected'),
      )
    }

    return new Promise<BackendMessage>((resolve, reject) => {
      let abortListener: (() => void) | undefined = undefined
      const cleanup = (): void => {
        if (signal !== undefined && abortListener !== undefined) {
          signal.removeEventListener('abort', abortListener)
          abortListener = undefined
        }
      }

      const waiter: MessageWaiter = {
        resolve: (msg: BackendMessage): void => {
          cleanup()
          resolve(this.observeMessage(msg))
        },
        reject: (err: Error): void => {
          cleanup()
          reject(err)
        },
        cleanup,
      }

      if (signal !== undefined) {
        abortListener = (): void => {
          if (this.pendingWaiter === waiter) {
            this.pendingWaiter = undefined
          }
          cleanup()
          reject(pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Read was canceled by AbortSignal', 0))
        }
        signal.addEventListener('abort', abortListener, { once: true })
      }

      this.pendingWaiter = waiter
    })
  }

  private onSocketData(chunk: Buffer | string): void {
    try {
      const bytes = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk
      this.decoder.push(bytes)
      while (true) {
        const rowHandler =
          this.activeConsumer !== undefined ? this.activeRowHandler : undefined
        const decoded =
          rowHandler !== undefined
            ? this.decoder.nextMessageWithRowHandler(rowHandler)
            : this.decoder.nextMessage()
        if (decoded === null) {
          break
        }
        if (decoded === 'handled') {
          continue
        }
        const msg = decoded
        if (msg.kind === 'NoticeResponse') {
          for (const listener of this.noticeListeners) {
            try {
              listener(msg.fields)
            } catch {
              // Listener errors must not corrupt wire framing
            }
          }
          continue
        }
        if (msg.kind === 'NotificationResponse') {
          const event = {
            processId: msg.processId,
            channel: msg.channel,
            payload: msg.payload,
          }
          for (const listener of this.notificationListeners) {
            try {
              listener(event)
            } catch {
              // Listener errors must not corrupt wire framing
            }
          }
          continue
        }
        if (msg.kind === 'ParameterStatus') {
          this._parameterStatuses.set(msg.name, msg.value)
          continue
        }

        const consumer = this.activeConsumer
        if (consumer !== undefined) {
          const observed = this.observeMessage(msg)
          const done = consumer(observed)
          if (done && this.activeConsumer === consumer) {
            this.activeConsumer = undefined
            this.activeRowHandler = undefined
            this.activeReject = undefined
          }
          continue
        }

        const waiter = this.pendingWaiter
        if (waiter !== undefined) {
          this.pendingWaiter = undefined
          waiter.resolve(msg)
        } else {
          this.messageQueue.push(msg)
        }
      }
    } catch (err) {
      const pgErr = toPgError(err, PG_ERR_CONNECTION_DROPPED, 'Wire decode failure')
      this.failConnection(pgErr)
    }
  }

  private onSocketError(err: Error): void {
    if (this.closed) {
      return
    }
    const pgErr = toPgError(err, PG_ERR_CONNECTION_DROPPED, 'PostgreSQL connection error')
    this.failConnection(pgErr)
  }

  private onSocketClose(): void {
    if (this.closed) {
      return
    }
    const pgErr = pgConnectionError(
      PG_ERR_CONNECTION_DROPPED,
      'PostgreSQL connection closed unexpectedly',
    )
    this.failConnection(pgErr)
  }

  private failConnection(err: PgError): void {
    if (this.fatalError === undefined) {
      this.fatalError = err
    }
    this.closed = true
    let delivered = false
    const waiter = this.pendingWaiter
    if (waiter !== undefined) {
      this.pendingWaiter = undefined
      delivered = true
      waiter.reject(this.fatalError)
    }
    const rejectActive = this.activeReject
    if (rejectActive !== undefined) {
      this.activeConsumer = undefined
      this.activeRowHandler = undefined
      this.activeReject = undefined
      delivered = true
      rejectActive(this.fatalError)
    }
    if (!delivered) {
      for (const listener of this.errorListeners) {
        try {
          listener(this.fatalError)
        } catch {
          // Ignore listener exceptions
        }
      }
    }

    const sock = this.socket
    if (sock !== undefined) {
      this.detachSocketListeners(sock)
      this.socket = undefined
      if (!sock.destroyed) {
        sock.destroy()
      }
    }
  }

  private rejectPendingWaiter(err: Error): void {
    const waiter = this.pendingWaiter
    if (waiter !== undefined) {
      this.pendingWaiter = undefined
      waiter.reject(err)
    }
    const rejectActive = this.activeReject
    if (rejectActive !== undefined) {
      this.activeConsumer = undefined
      this.activeRowHandler = undefined
      this.activeReject = undefined
      rejectActive(err)
    }
  }

  private detachSocketListeners(sock: Socket): void {
    sock.off('data', this.handleSocketData)
    sock.off('error', this.handleSocketError)
    sock.off('close', this.handleSocketClose)
  }
}
