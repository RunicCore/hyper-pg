// Dedicated PostgreSQL LISTEN / NOTIFY client (PgListener) with automatic reconnect,
// safe 63-byte quoted identifiers, and separate zero-allocation callback vs. bounded iterator delivery.
// Zero module-level heap state; strict HyperTS & Node 24+ compatible.

import { PgClient } from '../client/client.ts'
import type {
  ErrorListener,
  NotificationEvent,
  NotificationListener,
} from '../client/types.ts'
import {
  resolveClientConfig,
  type PgClientConfig,
  type ResolvedClientConfig,
} from '../config.ts'
import {
  PG_ERR_CLOSED,
  PG_ERR_CONNECTION_DROPPED,
  PG_ERR_INVALID_CONFIG,
  PG_ERR_UNEXPECTED_STATE,
  PgError,
  pgConnectionError,
  pgProtocolError,
} from '../errors.ts'
import { quoteIdentifier } from '../ident.ts'

const DEFAULT_LISTENER_MAX_BUFFER = 1024
const DEFAULT_RECONNECT_BASE_DELAY_MS = 100
const DEFAULT_RECONNECT_MAX_DELAY_MS = 10_000

export type ListenerOverflowPolicy = 'drop-oldest' | 'error'

export type ListenerEvent =
  | {
      readonly kind: 'notification'
      readonly processId: number
      readonly channel: string
      readonly payload: string
    }
  | {
      readonly kind: 'reconnected'
      readonly channels: readonly string[]
    }

export type ReconnectedListener = (channels: readonly string[]) => void

export interface PgListenerConfig extends PgClientConfig {
  readonly pgbouncerMode?: boolean | undefined
  readonly maxBuffer?: number | undefined
  readonly onOverflow?: ListenerOverflowPolicy | undefined
  readonly reconnect?: boolean | undefined
  readonly reconnectBaseDelayMs?: number | undefined
  readonly reconnectMaxDelayMs?: number | undefined
}

interface ListenerIterWaiter {
  readonly resolve: (res: IteratorResult<ListenerEvent>) => void
  readonly reject: (err: Error) => void
}

class ListenerEventIterator implements AsyncIterableIterator<ListenerEvent> {
  private readonly owner: PgListener
  private closed = false

  constructor(owner: PgListener) {
    this.owner = owner
    this.owner._registerIterator()
  }

  [Symbol.asyncIterator](): AsyncIterableIterator<ListenerEvent> {
    return this
  }

  next(): Promise<IteratorResult<ListenerEvent>> {
    if (this.closed) {
      return Promise.resolve({ value: undefined, done: true })
    }
    return this.owner._nextIteratorEvent()
  }

  return(): Promise<IteratorResult<ListenerEvent>> {
    if (!this.closed) {
      this.closed = true
      this.owner._unregisterIterator()
    }
    return Promise.resolve({ value: undefined, done: true })
  }

  throw(err?: unknown): Promise<IteratorResult<ListenerEvent>> {
    if (!this.closed) {
      this.closed = true
      this.owner._unregisterIterator()
    }
    return Promise.reject(err)
  }
}

class ListenerEventIterable implements AsyncIterable<ListenerEvent> {
  private readonly owner: PgListener

  constructor(owner: PgListener) {
    this.owner = owner
  }

  [Symbol.asyncIterator](): AsyncIterableIterator<ListenerEvent> {
    return new ListenerEventIterator(this.owner)
  }
}

function toPgConnectionError(err: unknown, fallbackMessage: string): PgError {
  if (err instanceof PgError) {
    return err
  }
  const cause = err instanceof Error ? err : new Error(String(err))
  return pgConnectionError(
    PG_ERR_CONNECTION_DROPPED,
    `${fallbackMessage}: ${cause.message}`,
    undefined,
    { cause },
  )
}

export class PgListener {
  private readonly clientConfig: ResolvedClientConfig
  private readonly maxBuffer: number
  private readonly onOverflow: ListenerOverflowPolicy
  private readonly shouldReconnect: boolean
  private readonly reconnectBaseDelayMs: number
  private readonly reconnectMaxDelayMs: number

  private readonly channels = new Set<string>()
  private readonly notificationHandlers = new Set<NotificationListener>()
  private readonly reconnectedHandlers = new Set<ReconnectedListener>()
  private readonly errorHandlers = new Set<ErrorListener>()

  private client: PgClient | undefined = undefined
  private unsubNotification: (() => void) | undefined = undefined
  private unsubError: (() => void) | undefined = undefined
  private closed = false
  private reconnecting = false
  private reconnectTimer: ReturnType<typeof setTimeout> | undefined = undefined
  private reconnectWake: (() => void) | undefined = undefined

  // Bounded ring queue allocated ONLY while activeIterators > 0
  private activeIterators = 0
  private eventBuffer: (ListenerEvent | undefined)[] | undefined = undefined
  private bufHead = 0
  private bufSize = 0
  private pendingIterWaiters: ListenerIterWaiter[] = []
  private iteratorError: PgError | undefined = undefined

  constructor(config: PgListenerConfig) {
    if (config.pgbouncerMode === true) {
      throw pgConnectionError(
        PG_ERR_INVALID_CONFIG,
        'PgListener requires a dedicated connection and cannot run in PgBouncer transaction pooling mode',
      )
    }

    const maxBuffer =
      config.maxBuffer !== undefined ? config.maxBuffer : DEFAULT_LISTENER_MAX_BUFFER
    if (!Number.isInteger(maxBuffer) || maxBuffer < 1) {
      throw pgConnectionError(
        PG_ERR_INVALID_CONFIG,
        `PgListener maxBuffer must be an integer >= 1 (got ${maxBuffer})`,
      )
    }

    const reconnectBaseDelayMs =
      config.reconnectBaseDelayMs !== undefined
        ? config.reconnectBaseDelayMs
        : DEFAULT_RECONNECT_BASE_DELAY_MS
    const reconnectMaxDelayMs =
      config.reconnectMaxDelayMs !== undefined
        ? config.reconnectMaxDelayMs
        : DEFAULT_RECONNECT_MAX_DELAY_MS
    if (!Number.isFinite(reconnectBaseDelayMs) || reconnectBaseDelayMs < 0) {
      throw pgConnectionError(
        PG_ERR_INVALID_CONFIG,
        `PgListener reconnectBaseDelayMs must be a non-negative finite number (got ${reconnectBaseDelayMs})`,
      )
    }
    if (!Number.isFinite(reconnectMaxDelayMs) || reconnectMaxDelayMs < 0) {
      throw pgConnectionError(
        PG_ERR_INVALID_CONFIG,
        `PgListener reconnectMaxDelayMs must be a non-negative finite number (got ${reconnectMaxDelayMs})`,
      )
    }

    this.clientConfig = resolveClientConfig(config)
    this.maxBuffer = maxBuffer
    this.onOverflow = config.onOverflow ?? 'drop-oldest'
    this.shouldReconnect = config.reconnect !== undefined ? config.reconnect : true
    this.reconnectBaseDelayMs = reconnectBaseDelayMs
    this.reconnectMaxDelayMs = reconnectMaxDelayMs
  }

  get isConnected(): boolean {
    return this.client !== undefined && this.client.isConnected && !this.closed
  }

  get isClosed(): boolean {
    return this.closed
  }

  get activeChannels(): readonly string[] {
    const out: string[] = []
    for (const ch of this.channels) {
      out.push(ch)
    }
    return out
  }

  get hasAllocatedBuffer(): boolean {
    return this.eventBuffer !== undefined
  }

  get bufferedEventCount(): number {
    return this.bufSize
  }

  onNotification(listener: NotificationListener): () => void {
    this.notificationHandlers.add(listener)
    return () => {
      this.notificationHandlers.delete(listener)
    }
  }

  onReconnected(listener: ReconnectedListener): () => void {
    this.reconnectedHandlers.add(listener)
    return () => {
      this.reconnectedHandlers.delete(listener)
    }
  }

  onError(listener: ErrorListener): () => void {
    this.errorHandlers.add(listener)
    return () => {
      this.errorHandlers.delete(listener)
    }
  }

  async connect(signal?: AbortSignal): Promise<void> {
    if (this.closed) {
      throw pgConnectionError(PG_ERR_CLOSED, 'Cannot connect a closed PgListener')
    }
    if (this.client !== undefined && this.client.isConnected) {
      return
    }
    const fresh = new PgClient(this.clientConfig)
    await fresh.connect(0, signal)
    this.attachClient(fresh)
  }

  async listen(channel: string): Promise<void> {
    const quoted = quoteIdentifier(channel)
    const active = this.requireClient()
    await active.simple(`LISTEN ${quoted}`)
    this.channels.add(channel)
  }

  async unlisten(channel: string): Promise<void> {
    const quoted = quoteIdentifier(channel)
    const active = this.requireClient()
    await active.simple(`UNLISTEN ${quoted}`)
    this.channels.delete(channel)
  }

  async notify(channel: string, payload = ''): Promise<void> {
    quoteIdentifier(channel)
    const active = this.requireClient()
    await active.query('SELECT pg_notify($1, $2)', [channel, payload])
  }

  events(): AsyncIterable<ListenerEvent> {
    return new ListenerEventIterable(this)
  }

  async close(): Promise<void> {
    if (this.closed) {
      return
    }
    this.closed = true
    if (this.reconnectTimer !== undefined) {
      clearTimeout(this.reconnectTimer)
      this.reconnectTimer = undefined
    }
    if (this.reconnectWake !== undefined) {
      const wake = this.reconnectWake
      this.reconnectWake = undefined
      wake()
    }

    this.resolveAllIterWaitersDone()
    this.clearEventBuffer()
    this.detachClientListeners()

    const active = this.client
    this.client = undefined
    if (active !== undefined) {
      await active.close()
    }
  }

  /** @internal */
  _registerIterator(): void {
    this.activeIterators += 1
  }

  /** @internal */
  _unregisterIterator(): void {
    if (this.activeIterators > 0) {
      this.activeIterators -= 1
    }
    if (this.activeIterators === 0) {
      this.clearEventBuffer()
      this.iteratorError = undefined
    }
  }

  /** @internal */
  _nextIteratorEvent(): Promise<IteratorResult<ListenerEvent>> {
    if (this.iteratorError !== undefined) {
      const err = this.iteratorError
      this.iteratorError = undefined
      return Promise.reject(err)
    }

    if (this.bufSize > 0 && this.eventBuffer !== undefined) {
      const ev = this.eventBuffer[this.bufHead]
      this.eventBuffer[this.bufHead] = undefined
      this.bufHead = (this.bufHead + 1) % this.maxBuffer
      this.bufSize -= 1
      if (ev !== undefined) {
        return Promise.resolve({ value: ev, done: false })
      }
    }

    if (this.closed) {
      return Promise.resolve({ value: undefined, done: true })
    }

    return new Promise<IteratorResult<ListenerEvent>>((resolve, reject) => {
      this.pendingIterWaiters.push({ resolve, reject })
    })
  }

  private requireClient(): PgClient {
    if (this.closed) {
      throw pgConnectionError(PG_ERR_CLOSED, 'PgListener is closed')
    }
    if (this.client === undefined || !this.client.isConnected) {
      throw pgConnectionError(PG_ERR_CONNECTION_DROPPED, 'PgListener is not connected')
    }
    return this.client
  }

  private attachClient(nextClient: PgClient): void {
    this.detachClientListeners()
    this.client = nextClient
    this.unsubNotification = nextClient.onNotification((n) => {
      this.handleIncomingNotification(n)
    })
    this.unsubError = nextClient.onError((err) => {
      this.handleClientDisconnect(nextClient, err)
    })
  }

  private detachClientListeners(): void {
    if (this.unsubNotification !== undefined) {
      this.unsubNotification()
      this.unsubNotification = undefined
    }
    if (this.unsubError !== undefined) {
      this.unsubError()
      this.unsubError = undefined
    }
  }

  private handleIncomingNotification(n: NotificationEvent): void {
    for (const handler of this.notificationHandlers) {
      try {
        handler(n)
      } catch {
        // Callback exceptions must not disrupt delivery
      }
    }

    if (this.activeIterators > 0) {
      this.pushIteratorEvent({
        kind: 'notification',
        processId: n.processId,
        channel: n.channel,
        payload: n.payload,
      })
    }
  }

  private pushIteratorEvent(ev: ListenerEvent): void {
    if (this.activeIterators === 0 || this.closed) {
      return
    }
    if (this.pendingIterWaiters.length > 0) {
      const waiter = this.pendingIterWaiters.shift()
      if (waiter !== undefined) {
        waiter.resolve({ value: ev, done: false })
        return
      }
    }

    if (this.eventBuffer === undefined) {
      this.eventBuffer = new Array<ListenerEvent | undefined>(this.maxBuffer)
      this.bufHead = 0
      this.bufSize = 0
    }

    if (this.bufSize >= this.maxBuffer) {
      if (this.onOverflow === 'error') {
        const overflowErr = pgProtocolError(
          PG_ERR_UNEXPECTED_STATE,
          `PgListener event buffer overflowed (maxBuffer=${this.maxBuffer})`,
        )
        this.iteratorError = overflowErr
        this.rejectAllIterWaiters(overflowErr)
        return
      }
      // drop-oldest
      this.eventBuffer[this.bufHead] = undefined
      this.bufHead = (this.bufHead + 1) % this.maxBuffer
      this.bufSize -= 1
    }

    const idx = (this.bufHead + this.bufSize) % this.maxBuffer
    this.eventBuffer[idx] = ev
    this.bufSize += 1
  }

  private handleClientDisconnect(disconnectedClient: PgClient, err: PgError): void {
    if (this.closed || this.client !== disconnectedClient) {
      return
    }
    this.emitError(err)

    if (!this.shouldReconnect) {
      this.iteratorError = err
      this.rejectAllIterWaiters(err)
      return
    }

    if (!this.reconnecting) {
      void this.runReconnectLoop()
    }
  }

  private async runReconnectLoop(): Promise<void> {
    if (this.reconnecting || this.closed) {
      return
    }
    this.reconnecting = true
    let attempt = 0
    try {
      while (!this.closed) {
        const delay = Math.min(
          this.reconnectMaxDelayMs,
          this.reconnectBaseDelayMs * Math.pow(2, attempt),
        )
        attempt += 1
        await this.sleepReconnect(delay)
        if (this.closed) {
          return
        }

        const fresh = new PgClient(this.clientConfig)
        try {
          await fresh.connect(0)
          if (this.closed) {
            fresh.destroy()
            return
          }
          const restoredChannels: string[] = []
          for (const ch of this.channels) {
            await fresh.simple(`LISTEN ${quoteIdentifier(ch)}`)
            restoredChannels.push(ch)
          }
          if (this.closed) {
            fresh.destroy()
            return
          }
          this.attachClient(fresh)
          for (const handler of this.reconnectedHandlers) {
            try {
              handler(restoredChannels)
            } catch {
              // Ignore handler exceptions
            }
          }
          if (this.activeIterators > 0) {
            this.pushIteratorEvent({
              kind: 'reconnected',
              channels: restoredChannels,
            })
          }
          return
        } catch (err) {
          fresh.destroy()
          if (!this.closed) {
            this.emitError(toPgConnectionError(err, 'PgListener reconnect attempt failed'))
          }
        }
      }
    } finally {
      this.reconnecting = false
    }
  }

  private sleepReconnect(ms: number): Promise<void> {
    if (ms <= 0 || this.closed) {
      return Promise.resolve()
    }
    return new Promise<void>((resolve) => {
      let settled = false
      const done = (): void => {
        if (settled) return
        settled = true
        this.reconnectTimer = undefined
        this.reconnectWake = undefined
        resolve()
      }
      this.reconnectWake = done
      this.reconnectTimer = setTimeout(done, ms)
    })
  }

  private emitError(err: PgError): void {
    for (const handler of this.errorHandlers) {
      try {
        handler(err)
      } catch {
        // Ignore handler exceptions
      }
    }
  }

  private clearEventBuffer(): void {
    this.eventBuffer = undefined
    this.bufHead = 0
    this.bufSize = 0
  }

  private resolveAllIterWaitersDone(): void {
    const waiters = this.pendingIterWaiters
    this.pendingIterWaiters = []
    for (let i = 0; i < waiters.length; i++) {
      const w = waiters[i]
      if (w !== undefined) {
        w.resolve({ value: undefined, done: true })
      }
    }
  }

  private rejectAllIterWaiters(err: Error): void {
    const waiters = this.pendingIterWaiters
    this.pendingIterWaiters = []
    for (let i = 0; i < waiters.length; i++) {
      const w = waiters[i]
      if (w !== undefined) {
        w.reject(err)
      }
    }
  }
}
