// Single-realm PostgreSQL connection pool (PgPool) with idle shrinking, maxLifetimeMs
// jitter + replenishment, release hygiene, PgBouncer mode, and 6-mode Multi-Host HA.
// Zero module-level heap state; strict TypeScript compatible with HyperTS and Node 24+.

import type { PgClient } from '../client/client.ts'
import type {
  PipelineItem,
  PipelineItemResult,
  QueryOptions,
  QueryResult,
  SimpleQueryResult,
} from '../client/types.ts'
import {
  resolvePoolConfig,
  type PgPoolConfig,
  type ResetOnRelease,
  type ResolvedPoolConfig,
} from '../config.ts'
import {
  PG_ERR_ACQUIRE_TIMEOUT,
  PG_ERR_CLOSED,
  PG_ERR_QUERY_CANCELED,
  pgConnectionError,
  pgTimeoutError,
} from '../errors.ts'
import {
  runTransaction,
  runTransactionWithRetry,
  type PgTransaction,
  type TransactionOptions,
  type TransactionRetryOptions,
} from '../features/transaction.ts'
import type { PgParam } from '../types/values.ts'
import { connectWithHa, type HostConnector } from './ha.ts'

export interface AcquireOptions {
  readonly signal?: AbortSignal | undefined
  readonly timeoutMs?: number | undefined
}

export interface PoolStats {
  readonly total: number
  readonly idle: number
  readonly active: number
  readonly waiting: number
  readonly closed: boolean
}

export interface PooledClient {
  readonly client: PgClient
  release(destroy?: boolean): void
}

export interface PgPoolInternalHooks {
  readonly connector?: HostConnector | undefined
  readonly nowMs?: (() => number) | undefined
  readonly random?: (() => number) | undefined
}

interface PoolEntry {
  readonly client: PgClient
  readonly createdAtMs: number
  readonly maxLifetimeAtMs: number
  lastUsedAtMs: number
  idleTimer: ReturnType<typeof setTimeout> | undefined
  lifetimeTimer: ReturnType<typeof setTimeout> | undefined
  inUse: boolean
  retired: boolean
}

interface PoolWaiter {
  readonly resolve: (borrowed: PooledClient) => void
  readonly reject: (err: Error) => void
  readonly signal: AbortSignal | undefined
  timeoutTimer: ReturnType<typeof setTimeout> | undefined
  abortListener: (() => void) | undefined
  settled: boolean
}

class PooledClientHandle implements PooledClient {
  readonly client: PgClient
  private readonly pool: PgPool
  private readonly entry: PoolEntry
  private released = false

  constructor(pool: PgPool, entry: PoolEntry) {
    this.pool = pool
    this.entry = entry
    this.client = entry.client
  }

  release(destroy?: boolean): void {
    if (this.released) {
      return
    }
    this.released = true
    this.pool.releaseEntry(this.entry, destroy === true)
  }
}

async function safeCloseClient(client: PgClient): Promise<void> {
  try {
    await client.close()
  } catch {
    client.destroy()
  }
}

export class PgPool {
  readonly config: ResolvedPoolConfig

  private readonly connector: HostConnector | undefined
  private readonly nowMs: () => number
  private readonly random: () => number

  private readonly allEntries = new Set<PoolEntry>()
  private readonly entryDetachFns = new Map<PoolEntry, () => void>()
  private readonly idleEntries: PoolEntry[] = []
  private readonly waiters: PoolWaiter[] = []
  private readonly registeredNamedOids = new Map<string, number>()
  private readonly closingPromises = new Set<Promise<void>>()

  private connectingCount = 0
  private closed = false
  private closePromise: Promise<void> | undefined = undefined
  private drainNotify: (() => void) | undefined = undefined

  constructor(config: PgPoolConfig, hooks?: PgPoolInternalHooks) {
    this.config = resolvePoolConfig(config)
    this.connector = hooks?.connector
    this.nowMs = hooks?.nowMs !== undefined ? hooks.nowMs : () => Date.now()
    this.random = hooks?.random !== undefined ? hooks.random : () => Math.random()
  }

  get stats(): PoolStats {
    const total = this.allEntries.size
    const idle = this.idleEntries.length
    return {
      total,
      idle,
      active: total - idle,
      waiting: this.waiters.length,
      closed: this.closed,
    }
  }

  get isClosed(): boolean {
    return this.closed
  }

  async warmup(): Promise<void> {
    if (this.closed) {
      throw pgConnectionError(PG_ERR_CLOSED, 'Pool is closed')
    }
    const needed = this.config.min - (this.allEntries.size + this.connectingCount)
    if (needed <= 0) {
      return
    }
    const tasks: Promise<void>[] = []
    for (let i = 0; i < needed; i++) {
      tasks.push(this.connectIntoIdle())
    }
    await Promise.all(tasks)
  }

  async acquire(opts?: AcquireOptions): Promise<PooledClient> {
    if (this.closed) {
      throw pgConnectionError(PG_ERR_CLOSED, 'Pool is closed')
    }
    if (opts?.signal !== undefined && opts.signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Pool acquire canceled by AbortSignal', 0)
    }

    // Fast path: pop MRU/LIFO idle connection so hot sockets stay warm and cold ones shrink
    const now = this.nowMs()
    while (this.idleEntries.length > 0) {
      const entry = this.idleEntries.pop()
      if (entry === undefined) break
      this.clearEntryTimers(entry)
      if (!this.isEntryHealthy(entry) || this.isEntryExpired(entry, now)) {
        this.retireEntry(entry, false)
        continue
      }
      entry.inUse = true
      entry.lastUsedAtMs = now
      return this.wrapEntry(entry)
    }

    // Room to open a fresh connection directly
    if (this.allEntries.size + this.connectingCount < this.config.max) {
      this.connectingCount += 1
      let entry: PoolEntry | undefined = undefined
      try {
        entry = await this.openNewEntry(opts?.signal)
      } catch (err) {
        this.connectingCount -= 1
        if (this.closed) {
          this.checkDrainComplete()
        } else if (this.waiters.length > 0) {
          this.pumpWaiters()
        }
        throw err
      }
      this.connectingCount -= 1

      if (this.closed) {
        this.trackClose(entry.client)
        this.checkDrainComplete()
        throw pgConnectionError(PG_ERR_CLOSED, 'Pool is closed')
      }

      this.allEntries.add(entry)

      if (opts?.signal !== undefined && opts.signal.aborted) {
        this.returnCleanEntry(entry)
        throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Pool acquire canceled by AbortSignal', 0)
      }

      entry.inUse = true
      entry.lastUsedAtMs = this.nowMs()
      return this.wrapEntry(entry)
    }

    // Pool at max capacity: enqueue FIFO waiter with timeout and AbortSignal support
    return this.enqueueWaiter(opts)
  }

  async query(
    sql: string,
    params?: readonly PgParam[],
    opts?: QueryOptions,
  ): Promise<QueryResult> {
    const acquireOpts: AcquireOptions | undefined =
      opts?.signal !== undefined ? { signal: opts.signal } : undefined
    const borrowed = await this.acquire(acquireOpts)
    try {
      return await borrowed.client.query(sql, params, opts)
    } finally {
      borrowed.release()
    }
  }

  async simple(sql: string, opts?: QueryOptions): Promise<readonly SimpleQueryResult[]> {
    const acquireOpts: AcquireOptions | undefined =
      opts?.signal !== undefined ? { signal: opts.signal } : undefined
    const borrowed = await this.acquire(acquireOpts)
    try {
      return await borrowed.client.simple(sql, opts)
    } finally {
      borrowed.release()
    }
  }

  async pipeline(
    items: readonly PipelineItem[],
    opts?: QueryOptions,
  ): Promise<readonly PipelineItemResult[]> {
    const acquireOpts: AcquireOptions | undefined =
      opts?.signal !== undefined ? { signal: opts.signal } : undefined
    const borrowed = await this.acquire(acquireOpts)
    try {
      return await borrowed.client.pipeline(items, opts)
    } finally {
      borrowed.release()
    }
  }

  async transaction<T>(
    fn: (tx: PgTransaction) => Promise<T>,
    opts?: TransactionOptions,
  ): Promise<T> {
    const acquireOpts: AcquireOptions | undefined =
      opts?.signal !== undefined ? { signal: opts.signal } : undefined
    const borrowed = await this.acquire(acquireOpts)
    try {
      return await runTransaction(borrowed.client, fn, opts)
    } finally {
      borrowed.release()
    }
  }

  transactionWithRetry<T>(
    fn: (tx: PgTransaction) => Promise<T>,
    opts?: TransactionRetryOptions,
  ): Promise<T> {
    const acquireOpts: AcquireOptions | undefined =
      opts?.signal !== undefined ? { signal: opts.signal } : undefined
    return runTransactionWithRetry(
      async () => {
        const borrowed = await this.acquire(acquireOpts)
        return {
          client: borrowed.client,
          release: (): void => borrowed.release(),
        }
      },
      fn,
      opts,
    )
  }

  async registerTypes(typeNames: readonly string[]): Promise<void> {
    if (this.closed) {
      throw pgConnectionError(PG_ERR_CLOSED, 'Pool is closed')
    }
    if (typeNames.length === 0) {
      return
    }
    const borrowed = await this.acquire()
    try {
      await borrowed.client.registerTypes(typeNames)
      for (let i = 0; i < typeNames.length; i++) {
        const name = typeNames[i]
        if (name === undefined) continue
        const oid = borrowed.client.registry.resolveOidByName(name)
        if (oid !== undefined) {
          this.registeredNamedOids.set(name, oid)
        }
      }
      for (const entry of this.allEntries) {
        this.applyRegisteredTypes(entry.client)
      }
    } finally {
      borrowed.release()
    }
  }

  async close(drainTimeoutMs = 5_000): Promise<void> {
    if (this.closePromise !== undefined) {
      return this.closePromise
    }
    const promise = this.performClose(drainTimeoutMs)
    this.closePromise = promise
    return promise
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close()
  }

  private async performClose(drainTimeoutMs: number): Promise<void> {
    this.closed = true

    // Reject all queued waiters immediately
    const closedErr = pgConnectionError(PG_ERR_CLOSED, 'Pool is closed')
    while (this.waiters.length > 0) {
      const waiter = this.waiters.shift()
      if (waiter === undefined) break
      this.cleanupWaiter(waiter)
      waiter.reject(closedErr)
    }

    // Close all idle connections immediately
    while (this.idleEntries.length > 0) {
      const entry = this.idleEntries.pop()
      if (entry === undefined) break
      this.retireEntry(entry, false)
    }

    // Wait for active borrows and in-flight connects to drain up to drainTimeoutMs
    if (this.allEntries.size > 0 || this.connectingCount > 0) {
      if (drainTimeoutMs > 0) {
        await new Promise<void>((resolve) => {
          const settled: { value: boolean } = { value: false }
          const timerHolder: { id: ReturnType<typeof setTimeout> | undefined } = {
            id: undefined,
          }
          const done = (): void => {
            if (settled.value) return
            settled.value = true
            if (timerHolder.id !== undefined) {
              clearTimeout(timerHolder.id)
              timerHolder.id = undefined
            }
            this.drainNotify = undefined
            resolve()
          }
          timerHolder.id = setTimeout(done, drainTimeoutMs)
          this.drainNotify = done
          if (this.allEntries.size === 0 && this.connectingCount === 0) {
            done()
          }
        })
      }

      // Force-destroy any remaining active entries after drain timeout
      const remaining: PoolEntry[] = []
      for (const entry of this.allEntries) {
        remaining.push(entry)
      }
      for (let i = 0; i < remaining.length; i++) {
        const entry = remaining[i]
        if (entry === undefined) continue
        this.clearEntryTimers(entry)
        this.detachEntry(entry)
        entry.retired = true
        this.allEntries.delete(entry)
        entry.client.destroy(closedErr)
      }
    }

    // Wait for all initiated graceful closes to complete
    while (this.closingPromises.size > 0) {
      const pending: Promise<void>[] = []
      for (const p of this.closingPromises) {
        pending.push(p)
      }
      await Promise.allSettled(pending)
    }
  }

  private async openNewEntry(signal?: AbortSignal): Promise<PoolEntry> {
    const client = await connectWithHa(this.config, signal, this.connector)
    this.applyRegisteredTypes(client)
    const createdAtMs = this.nowMs()
    const maxLifetimeAtMs =
      this.config.maxLifetimeMs > 0
        ? createdAtMs + Math.max(1, Math.round(this.config.maxLifetimeMs * (0.9 + this.random() * 0.2)))
        : 0

    const entry: PoolEntry = {
      client,
      createdAtMs,
      maxLifetimeAtMs,
      lastUsedAtMs: createdAtMs,
      idleTimer: undefined,
      lifetimeTimer: undefined,
      inUse: false,
      retired: false,
    }
    const pool: PgPool = this
    const detach = client.onError(() => {
      if (entry.retired || entry.inUse) {
        return
      }
      pool.removeIdleEntry(entry)
      pool.retireEntry(entry, true)
    })
    this.entryDetachFns.set(entry, detach)
    return entry
  }

  private detachEntry(entry: PoolEntry): void {
    const fn = this.entryDetachFns.get(entry)
    if (fn !== undefined) {
      this.entryDetachFns.delete(entry)
      fn()
    }
  }

  private applyRegisteredTypes(client: PgClient): void {
    for (const [name, oid] of this.registeredNamedOids) {
      client.registry.registerNamedOid(name, oid)
    }
  }

  private wrapEntry(entry: PoolEntry): PooledClient {
    return new PooledClientHandle(this, entry)
  }

  /** @internal */
  releaseEntry(entry: PoolEntry, destroy: boolean): void {
    if (entry.retired) {
      return
    }
    if (
      destroy ||
      this.closed ||
      !this.isEntryHealthy(entry) ||
      this.isEntryExpired(entry, this.nowMs())
    ) {
      this.retireEntry(entry, !this.closed)
      return
    }

    const needsRollback = entry.client.txStatus === 'T' || entry.client.txStatus === 'E'
    const resetMode = this.config.resetOnRelease
    const needsReset = resetMode === 'discard-all' || resetMode === 'reset-all'

    if (!needsRollback && !needsReset) {
      this.returnCleanEntry(entry)
      return
    }

    void this.runReleaseHygiene(entry, needsRollback, resetMode)
  }

  private async runReleaseHygiene(
    entry: PoolEntry,
    needsRollback: boolean,
    resetMode: ResetOnRelease,
  ): Promise<void> {
    try {
      if (needsRollback) {
        await entry.client.simple('ROLLBACK')
      }
      if (entry.client.txStatus !== 'I') {
        this.retireEntry(entry, !this.closed)
        return
      }
      if (resetMode === 'discard-all') {
        await entry.client.simple('DISCARD ALL')
        entry.client.clearPreparedCache()
      } else if (resetMode === 'reset-all') {
        await entry.client.simple('RESET ALL')
      }
      if (
        this.closed ||
        !this.isEntryHealthy(entry) ||
        entry.client.txStatus !== 'I' ||
        this.isEntryExpired(entry, this.nowMs())
      ) {
        this.retireEntry(entry, !this.closed)
        return
      }
      this.returnCleanEntry(entry)
    } catch {
      this.retireEntry(entry, !this.closed)
    }
  }

  private returnCleanEntry(entry: PoolEntry): void {
    if (this.closed || entry.retired) {
      this.retireEntry(entry, false)
      return
    }

    const waiter = this.shiftLiveWaiter()
    if (waiter !== undefined) {
      entry.inUse = true
      entry.lastUsedAtMs = this.nowMs()
      waiter.resolve(this.wrapEntry(entry))
      return
    }

    entry.inUse = false
    entry.lastUsedAtMs = this.nowMs()
    this.idleEntries.push(entry)
    this.armIdleTimers(entry)
    this.checkDrainComplete()
  }

  private armIdleTimers(entry: PoolEntry): void {
    this.clearEntryTimers(entry)
    const pool: PgPool = this

    if (this.config.idleTimeoutMs > 0) {
      entry.idleTimer = setTimeout(() => {
        entry.idleTimer = undefined
        if (entry.inUse || entry.retired || pool.closed) {
          return
        }
        if (pool.allEntries.size > pool.config.min) {
          pool.removeIdleEntry(entry)
          pool.retireEntry(entry, false)
        }
      }, this.config.idleTimeoutMs)
    }

    if (entry.maxLifetimeAtMs > 0) {
      const remainingMs = Math.max(0, entry.maxLifetimeAtMs - this.nowMs())
      entry.lifetimeTimer = setTimeout(() => {
        entry.lifetimeTimer = undefined
        if (entry.inUse || entry.retired || pool.closed) {
          return
        }
        pool.removeIdleEntry(entry)
        pool.retireEntry(entry, true)
      }, remainingMs)
    }
  }

  private clearEntryTimers(entry: PoolEntry): void {
    if (entry.idleTimer !== undefined) {
      clearTimeout(entry.idleTimer)
      entry.idleTimer = undefined
    }
    if (entry.lifetimeTimer !== undefined) {
      clearTimeout(entry.lifetimeTimer)
      entry.lifetimeTimer = undefined
    }
  }

  private removeIdleEntry(entry: PoolEntry): void {
    const idx = this.idleEntries.indexOf(entry)
    if (idx !== -1) {
      this.idleEntries.splice(idx, 1)
    }
  }

  private retireEntry(entry: PoolEntry, allowReplenish: boolean): void {
    if (entry.retired) {
      return
    }
    entry.retired = true
    entry.inUse = false
    this.clearEntryTimers(entry)
    this.detachEntry(entry)
    this.allEntries.delete(entry)
    this.trackClose(entry.client)
    this.checkDrainComplete()

    if (!this.closed) {
      if (this.waiters.length > 0) {
        this.pumpWaiters()
      } else if (allowReplenish) {
        this.scheduleReplenish()
      }
    }
  }

  private trackClose(client: PgClient): void {
    const holder: { promise: Promise<void> | undefined } = { promise: undefined }
    const p = this.runTrackedClose(client, holder)
    holder.promise = p
    this.closingPromises.add(p)
  }

  private async runTrackedClose(
    client: PgClient,
    holder: { promise: Promise<void> | undefined },
  ): Promise<void> {
    try {
      await safeCloseClient(client)
    } finally {
      if (holder.promise !== undefined) {
        this.closingPromises.delete(holder.promise)
      }
    }
  }

  private isEntryHealthy(entry: PoolEntry): boolean {
    return !entry.retired && !entry.client.isClosed && entry.client.isConnected
  }

  private isEntryExpired(entry: PoolEntry, now: number): boolean {
    return entry.maxLifetimeAtMs > 0 && now >= entry.maxLifetimeAtMs
  }

  private enqueueWaiter(opts: AcquireOptions | undefined): Promise<PooledClient> {
    const pool: PgPool = this
    const signal = opts?.signal
    const timeoutMs =
      opts?.timeoutMs !== undefined ? opts.timeoutMs : this.config.acquireTimeoutMs

    return new Promise<PooledClient>((resolve, reject) => {
      const waiter: PoolWaiter = {
        resolve,
        reject,
        signal,
        timeoutTimer: undefined,
        abortListener: undefined,
        settled: false,
      }

      if (timeoutMs > 0) {
        waiter.timeoutTimer = setTimeout(() => {
          if (waiter.settled) return
          pool.removeWaiter(waiter)
          reject(
            pgTimeoutError(
              PG_ERR_ACQUIRE_TIMEOUT,
              `Pool acquire timed out after ${timeoutMs}ms`,
              timeoutMs,
            ),
          )
        }, timeoutMs)
      }

      if (signal !== undefined) {
        const onAbort = (): void => {
          if (waiter.settled) return
          pool.removeWaiter(waiter)
          reject(
            pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Pool acquire canceled by AbortSignal', 0),
          )
        }
        waiter.abortListener = onAbort
        signal.addEventListener('abort', onAbort, { once: true })
      }

      pool.waiters.push(waiter)
    })
  }

  private cleanupWaiter(waiter: PoolWaiter): void {
    waiter.settled = true
    if (waiter.timeoutTimer !== undefined) {
      clearTimeout(waiter.timeoutTimer)
      waiter.timeoutTimer = undefined
    }
    if (waiter.signal !== undefined && waiter.abortListener !== undefined) {
      waiter.signal.removeEventListener('abort', waiter.abortListener)
      waiter.abortListener = undefined
    }
  }

  private removeWaiter(waiter: PoolWaiter): void {
    this.cleanupWaiter(waiter)
    const idx = this.waiters.indexOf(waiter)
    if (idx !== -1) {
      this.waiters.splice(idx, 1)
    }
  }

  private shiftLiveWaiter(): PoolWaiter | undefined {
    while (this.waiters.length > 0) {
      const waiter = this.waiters.shift()
      if (waiter === undefined) break
      if (waiter.settled) continue
      this.cleanupWaiter(waiter)
      return waiter
    }
    return undefined
  }

  private pumpWaiters(): void {
    while (
      !this.closed &&
      this.waiters.length > 0 &&
      this.allEntries.size + this.connectingCount < this.config.max
    ) {
      void this.connectForWaiter()
    }
  }

  private async connectForWaiter(): Promise<void> {
    if (
      this.closed ||
      this.allEntries.size + this.connectingCount >= this.config.max
    ) {
      return
    }
    this.connectingCount += 1
    let entry: PoolEntry | undefined = undefined
    try {
      entry = await this.openNewEntry(undefined)
    } catch (err) {
      this.connectingCount -= 1
      if (this.closed) {
        this.checkDrainComplete()
        return
      }
      const waiter = this.shiftLiveWaiter()
      if (waiter !== undefined) {
        waiter.reject(err instanceof Error ? err : new Error(String(err)))
      }
      if (this.waiters.length > 0) {
        this.pumpWaiters()
      }
      return
    }
    this.connectingCount -= 1

    if (this.closed) {
      this.trackClose(entry.client)
      this.checkDrainComplete()
      return
    }

    this.allEntries.add(entry)
    this.returnCleanEntry(entry)
  }

  private scheduleReplenish(): void {
    if (this.closed) {
      return
    }
    const deficit = this.config.min - (this.allEntries.size + this.connectingCount)
    for (let i = 0; i < deficit; i++) {
      void this.replenishOne()
    }
  }

  private async replenishOne(): Promise<void> {
    try {
      await this.connectIntoIdle()
    } catch {
      // Background replenishment failures must not produce unhandled rejections
    }
  }

  private async connectIntoIdle(): Promise<void> {
    if (
      this.closed ||
      this.allEntries.size + this.connectingCount >= this.config.max
    ) {
      return
    }
    this.connectingCount += 1
    let entry: PoolEntry | undefined = undefined
    try {
      entry = await this.openNewEntry(undefined)
    } catch (err) {
      this.connectingCount -= 1
      if (this.closed) {
        this.checkDrainComplete()
      }
      throw err
    }
    this.connectingCount -= 1

    if (this.closed) {
      this.trackClose(entry.client)
      this.checkDrainComplete()
      return
    }

    this.allEntries.add(entry)
    this.returnCleanEntry(entry)
  }

  private checkDrainComplete(): void {
    if (
      this.closed &&
      this.drainNotify !== undefined &&
      this.allEntries.size === 0 &&
      this.connectingCount === 0
    ) {
      this.drainNotify()
    }
  }
}
