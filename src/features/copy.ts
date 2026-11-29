// PostgreSQL COPY IN (FROM STDIN) and COPY OUT (TO STDOUT) streaming over PgExclusiveSession.
// Zero module-level heap state; strict HyperTS & Node 24+ compatible.

import { type PgClient, parseCommandCompleteTag } from '../client/client.ts'
import type { AcquiredExclusiveSession, PgExclusiveSession } from '../client/types.ts'
import {
  PG_ERR_INVALID_CONFIG,
  PG_ERR_QUERY_CANCELED,
  PG_ERR_UNEXPECTED_STATE,
  pgConnectionError,
  pgDatabaseError,
  pgProtocolError,
  pgTimeoutError,
} from '../errors.ts'
import {
  encodeBind,
  encodeCopyData,
  encodeCopyDone,
  encodeCopyFail,
  encodeExecute,
  encodeFlush,
  encodeParse,
  encodeSimpleQuery,
  encodeSync,
} from '../wire/encoder.ts'

const DEFAULT_COPY_OUT_MAX_BUFFER_CHUNKS = 64

export interface CopyInOptions {
  readonly signal?: AbortSignal | undefined
  readonly chunkLimitBytes?: number | undefined
}

export interface CopyInResult {
  readonly command: string
  readonly rowCount: number | null
}

export interface CopyOutOptions {
  readonly signal?: AbortSignal | undefined
  readonly maxBufferChunks?: number | undefined
}

interface CopyInBackendState {
  error: Error | undefined
  command: string
  rowCount: number | null
  done: boolean
  onError: (() => void) | undefined
}

type CopyInNextRace =
  | { readonly kind: 'item'; readonly result: IteratorResult<Uint8Array> }
  | { readonly kind: 'backend_error' }
  | { readonly kind: 'aborted' }

function isAsyncIterableUint8Array(
  input: AsyncIterable<Uint8Array> | Iterable<Uint8Array>,
): input is AsyncIterable<Uint8Array> {
  return Symbol.asyncIterator in input
}

async function drainUntilReady(session: PgExclusiveSession): Promise<void> {
  while (true) {
    const msg = await session.readNextMessage()
    if (msg.kind === 'ReadyForQuery') {
      return
    }
  }
}

async function readCopyInCompletion(
  session: PgExclusiveSession,
  state: CopyInBackendState,
): Promise<void> {
  try {
    while (true) {
      const msg = await session.readNextMessage()
      switch (msg.kind) {
        case 'CommandComplete': {
          const parsed = parseCommandCompleteTag(msg.tag)
          state.command = parsed.command
          state.rowCount = parsed.rowCount
          break
        }
        case 'EmptyQueryResponse':
          state.command = ''
          state.rowCount = null
          break
        case 'ErrorResponse':
          if (state.error === undefined) {
            state.error = pgDatabaseError(msg.fields)
            if (state.onError !== undefined) {
              state.onError()
            }
          }
          break
        case 'ReadyForQuery':
          state.done = true
          return
        default:
          if (state.error === undefined) {
            state.error = pgProtocolError(
              PG_ERR_UNEXPECTED_STATE,
              `Unexpected backend message during COPY IN: ${msg.kind}`,
            )
            if (state.onError !== undefined) {
              state.onError()
            }
          }
          break
      }
    }
  } catch (err) {
    if (state.error === undefined) {
      state.error = err instanceof Error ? err : new Error(String(err))
      if (state.onError !== undefined) {
        state.onError()
      }
    }
    state.done = true
  }
}

async function sendChunkWithLimit(
  session: PgExclusiveSession,
  chunk: Uint8Array,
  limit: number | undefined,
  signal: AbortSignal | undefined,
  state: CopyInBackendState,
): Promise<void> {
  if (chunk.length === 0) {
    return
  }
  if (limit === undefined || chunk.length <= limit) {
    await session.writeFrames([encodeCopyData(chunk)])
    return
  }
  let offset = 0
  while (offset < chunk.length) {
    if (state.error !== undefined) {
      return
    }
    if (signal !== undefined && signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'COPY IN was canceled by AbortSignal', 0)
    }
    const end = offset + limit < chunk.length ? offset + limit : chunk.length
    await session.writeFrames([encodeCopyData(chunk.subarray(offset, end))])
    offset = end
  }
}

export async function copyInOnSession(
  session: PgExclusiveSession,
  sql: string,
  chunks: AsyncIterable<Uint8Array> | Iterable<Uint8Array>,
  opts?: CopyInOptions,
): Promise<CopyInResult> {
  const signal = opts?.signal
  if (signal !== undefined && signal.aborted) {
    throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'COPY IN was canceled by AbortSignal', 0)
  }

  const chunkLimit = opts?.chunkLimitBytes
  if (chunkLimit !== undefined && (!Number.isInteger(chunkLimit) || chunkLimit < 1)) {
    throw pgConnectionError(
      PG_ERR_INVALID_CONFIG,
      `COPY IN chunkLimitBytes must be an integer >= 1 (got ${chunkLimit})`,
    )
  }

  // Enter CopyInResponse with Flush — NEVER Sync before CopyDone/CopyFail!
  await session.writeFrames([
    encodeParse('', sql, []),
    encodeBind('', '', [], [], []),
    encodeExecute('', 0),
    encodeFlush(),
  ])

  let enteredCopyIn = false
  while (!enteredCopyIn) {
    const msg = await session.readNextMessage(signal)
    switch (msg.kind) {
      case 'ParseComplete':
      case 'BindComplete':
        break
      case 'CopyInResponse':
        enteredCopyIn = true
        break
      case 'ErrorResponse': {
        const dbErr = pgDatabaseError(msg.fields)
        await session.writeFrames([encodeSync()])
        await drainUntilReady(session)
        throw dbErr
      }
      default:
        throw pgProtocolError(
          PG_ERR_UNEXPECTED_STATE,
          `Unexpected backend message entering COPY IN: ${msg.kind}`,
        )
    }
  }

  // Start concurrent backend reader BEFORE pumping CopyData so mid-COPY errors never hang
  const backendState: CopyInBackendState = {
    error: undefined,
    command: '',
    rowCount: null,
    done: false,
    onError: undefined,
  }
  const backendErrorSignal = new Promise<CopyInNextRace>((resolve) => {
    backendState.onError = (): void => {
      resolve({ kind: 'backend_error' })
    }
  })
  const backendReplyPromise = readCopyInCompletion(session, backendState)

  let pumpError: unknown = undefined
  try {
    if (isAsyncIterableUint8Array(chunks)) {
      const iter = chunks[Symbol.asyncIterator]()
      const abortHolder: { listener: (() => void) | undefined } = { listener: undefined }
      const abortRacePromise: Promise<CopyInNextRace> | undefined =
        signal !== undefined
          ? new Promise<CopyInNextRace>((resolve) => {
              if (signal.aborted) {
                resolve({ kind: 'aborted' })
                return
              }
              const onAbort = (): void => {
                resolve({ kind: 'aborted' })
              }
              abortHolder.listener = onAbort
              signal.addEventListener('abort', onAbort, { once: true })
            })
          : undefined
      try {
        while (true) {
          if (backendState.error !== undefined) {
            break
          }
          if (signal !== undefined && signal.aborted) {
            throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'COPY IN was canceled by AbortSignal', 0)
          }
          const nextPromise = iter
            .next()
            .then((result): CopyInNextRace => ({ kind: 'item', result }))
          const raced =
            abortRacePromise !== undefined
              ? await Promise.race<CopyInNextRace>([
                  nextPromise,
                  backendErrorSignal,
                  abortRacePromise,
                ])
              : await Promise.race<CopyInNextRace>([nextPromise, backendErrorSignal])
          if (raced.kind === 'backend_error') {
            break
          }
          if (raced.kind === 'aborted') {
            throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'COPY IN was canceled by AbortSignal', 0)
          }
          const nextItem = raced.result
          if (nextItem.done) {
            break
          }
          if (backendState.error !== undefined) {
            break
          }
          if (signal !== undefined && signal.aborted) {
            throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'COPY IN was canceled by AbortSignal', 0)
          }
          await sendChunkWithLimit(session, nextItem.value, chunkLimit, signal, backendState)
        }
      } finally {
        if (signal !== undefined && abortHolder.listener !== undefined) {
          signal.removeEventListener('abort', abortHolder.listener)
        }
      }
    } else {
      for (const chunk of chunks) {
        if (backendState.error !== undefined) {
          break
        }
        if (signal !== undefined && signal.aborted) {
          throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'COPY IN was canceled by AbortSignal', 0)
        }
        await sendChunkWithLimit(session, chunk, chunkLimit, signal, backendState)
      }
    }
  } catch (err) {
    pumpError = err
  }

  if (pumpError !== undefined) {
    if (!backendState.done) {
      const failReason =
        pumpError instanceof Error && pumpError.message.length > 0
          ? pumpError.message
          : 'COPY IN aborted by client'
      try {
        await session.writeFrames([encodeCopyFail(failReason), encodeSync()])
      } catch {
        // Socket may already be closed
      }
    }
    await backendReplyPromise
    throw pumpError
  }

  if (backendState.error !== undefined) {
    if (!backendState.done) {
      try {
        await session.writeFrames([encodeSync()])
      } catch {
        // Socket may already be closed
      }
    }
    await backendReplyPromise
    throw backendState.error
  }

  await session.writeFrames([encodeCopyDone(), encodeSync()])
  await backendReplyPromise
  if (backendState.error !== undefined) {
    throw backendState.error
  }
  return {
    command: backendState.command,
    rowCount: backendState.rowCount,
  }
}

export async function copyIn(
  client: PgClient,
  sql: string,
  chunks: AsyncIterable<Uint8Array> | Iterable<Uint8Array>,
  opts?: CopyInOptions,
): Promise<CopyInResult> {
  if (opts?.signal !== undefined && opts.signal.aborted) {
    throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'COPY IN was canceled by AbortSignal', 0)
  }
  const acquired = await client.acquireExclusiveSession()
  try {
    return await copyInOnSession(acquired.session, sql, chunks, opts)
  } finally {
    acquired.release()
  }
}

interface CopyOutConsumerWaiter {
  readonly resolve: (res: IteratorResult<Uint8Array>) => void
  readonly reject: (err: Error) => void
}

class CopyOutReader {
  private readonly client: PgClient | undefined
  private readonly borrowedSession: PgExclusiveSession | undefined
  private readonly sql: string
  private readonly signal: AbortSignal | undefined
  private readonly maxBufferChunks: number
  private readonly lowWatermark: number

  private acquired: AcquiredExclusiveSession | undefined = undefined
  private activeSession: PgExclusiveSession | undefined = undefined
  private started = false
  private closed = false
  private canceling = false
  private readyReceived = false
  private sawCancel57014 = false
  private paused = false
  private streamError: Error | undefined = undefined

  // Burst-safe queue with pause/resume backpressure at maxBufferChunks / lowWatermark
  private queue: Uint8Array[] = []
  private qHead = 0
  private pendingConsumer: CopyOutConsumerWaiter | undefined = undefined
  private readyWaiters: (() => void)[] = []
  private abortListener: (() => void) | undefined = undefined

  constructor(
    client: PgClient | undefined,
    borrowedSession: PgExclusiveSession | undefined,
    sql: string,
    opts: CopyOutOptions | undefined,
  ) {
    const maxChunks =
      opts?.maxBufferChunks !== undefined
        ? opts.maxBufferChunks
        : DEFAULT_COPY_OUT_MAX_BUFFER_CHUNKS
    if (!Number.isInteger(maxChunks) || maxChunks < 1) {
      throw pgConnectionError(
        PG_ERR_INVALID_CONFIG,
        `COPY OUT maxBufferChunks must be an integer >= 1 (got ${maxChunks})`,
      )
    }
    this.client = client
    this.borrowedSession = borrowedSession
    this.sql = sql
    this.signal = opts?.signal
    this.maxBufferChunks = maxChunks
    this.lowWatermark = maxChunks > 1 ? Math.floor(maxChunks / 2) : 1
  }

  async next(): Promise<IteratorResult<Uint8Array>> {
    if (this.closed) {
      return { value: undefined, done: true }
    }

    if (!this.started) {
      await this.start()
    }

    if (this.qHead < this.queue.length) {
      const chunk = this.dequeue()
      if (chunk !== undefined) {
        return { value: chunk, done: false }
      }
    }

    if (this.streamError !== undefined) {
      const err = this.streamError
      this.streamError = undefined
      this.finishAndRelease()
      throw err
    }

    if (this.readyReceived) {
      this.finishAndRelease()
      return { value: undefined, done: true }
    }

    return new Promise<IteratorResult<Uint8Array>>((resolve, reject) => {
      this.pendingConsumer = { resolve, reject }
    })
  }

  async return(): Promise<IteratorResult<Uint8Array>> {
    if (this.closed) {
      return { value: undefined, done: true }
    }
    await this.cancelAndDrain(false)
    this.finishAndRelease()
    return { value: undefined, done: true }
  }

  async throw(err?: unknown): Promise<IteratorResult<Uint8Array>> {
    if (!this.closed) {
      await this.cancelAndDrain(false)
      this.finishAndRelease()
    }
    throw err
  }

  private async start(): Promise<void> {
    if (this.signal !== undefined && this.signal.aborted) {
      this.closed = true
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'COPY OUT was canceled by AbortSignal', 0)
    }

    let session: PgExclusiveSession
    if (this.borrowedSession !== undefined) {
      session = this.borrowedSession
    } else if (this.client !== undefined) {
      const acq = await this.client.acquireExclusiveSession()
      this.acquired = acq
      session = acq.session
    } else {
      throw pgProtocolError(PG_ERR_UNEXPECTED_STATE, 'COPY OUT missing client or session')
    }

    this.activeSession = session
    this.started = true

    try {
      await session.writeFrames([
        encodeParse('', this.sql, []),
        encodeBind('', '', [], [], []),
        encodeExecute('', 0),
        encodeSync(),
      ])

      let enteredCopyOut = false
      while (!enteredCopyOut) {
        const msg = await session.readNextMessage(this.signal)
        switch (msg.kind) {
          case 'ParseComplete':
          case 'BindComplete':
            break
          case 'CopyOutResponse':
            enteredCopyOut = true
            break
          case 'ErrorResponse': {
            const dbErr = pgDatabaseError(msg.fields)
            await drainUntilReady(session)
            throw dbErr
          }
          default:
            throw pgProtocolError(
              PG_ERR_UNEXPECTED_STATE,
              `Unexpected backend message entering COPY OUT: ${msg.kind}`,
            )
        }
      }
    } catch (err) {
      this.finishAndRelease()
      throw err
    }

    if (this.signal !== undefined) {
      this.abortListener = (): void => {
        void this.cancelAndDrain(true)
      }
      if (this.signal.aborted) {
        this.abortListener()
      } else {
        this.signal.addEventListener('abort', this.abortListener, { once: true })
      }
    }

    void this.runPump(session)
  }

  private async runPump(session: PgExclusiveSession): Promise<void> {
    try {
      while (true) {
        const msg = await session.readNextMessage()
        switch (msg.kind) {
          case 'CopyData':
            if (!this.canceling && !this.closed) {
              this.enqueueOrDeliver(msg.data, session)
            }
            break
          case 'CopyDone':
          case 'CommandComplete':
          case 'EmptyQueryResponse':
            break
          case 'ErrorResponse':
            if (msg.fields.sqlState === '57014') {
              this.sawCancel57014 = true
            }
            if (this.streamError === undefined && !this.canceling) {
              this.streamError = pgDatabaseError(msg.fields)
            }
            break
          case 'ReadyForQuery':
            this.readyReceived = true
            this.notifyReadyWaiters()
            this.wakeConsumerOnEnd()
            return
          default:
            if (this.streamError === undefined && !this.canceling) {
              this.streamError = pgProtocolError(
                PG_ERR_UNEXPECTED_STATE,
                `Unexpected backend message during COPY OUT: ${msg.kind}`,
              )
            }
            break
        }
      }
    } catch (err) {
      if (this.streamError === undefined) {
        this.streamError = err instanceof Error ? err : new Error(String(err))
      }
      this.readyReceived = true
      this.notifyReadyWaiters()
      this.wakeConsumerOnEnd()
    }
  }

  private enqueueOrDeliver(chunk: Uint8Array, session: PgExclusiveSession): void {
    const waiter = this.pendingConsumer
    if (waiter !== undefined) {
      this.pendingConsumer = undefined
      waiter.resolve({ value: chunk, done: false })
      return
    }
    this.queue.push(chunk)
    const buffered = this.queue.length - this.qHead
    if (buffered >= this.maxBufferChunks && !this.paused) {
      this.paused = true
      session.pauseReading()
    }
  }

  private dequeue(): Uint8Array | undefined {
    if (this.qHead >= this.queue.length) {
      return undefined
    }
    const chunk = this.queue[this.qHead]
    this.qHead += 1
    if (this.qHead >= this.queue.length) {
      this.queue = []
      this.qHead = 0
    } else if (this.qHead >= 64 && this.qHead * 2 >= this.queue.length) {
      this.queue = this.queue.slice(this.qHead)
      this.qHead = 0
    }
    const buffered = this.queue.length - this.qHead
    if (this.paused && buffered <= this.lowWatermark && this.activeSession !== undefined) {
      this.paused = false
      this.activeSession.resumeReading()
    }
    return chunk
  }

  private wakeConsumerOnEnd(): void {
    const waiter = this.pendingConsumer
    if (waiter === undefined) {
      return
    }
    this.pendingConsumer = undefined
    if (this.streamError !== undefined) {
      const err = this.streamError
      this.streamError = undefined
      this.finishAndRelease()
      waiter.reject(err)
      return
    }
    this.finishAndRelease()
    waiter.resolve({ value: undefined, done: true })
  }

  private notifyReadyWaiters(): void {
    const waiters = this.readyWaiters
    this.readyWaiters = []
    for (let i = 0; i < waiters.length; i++) {
      const fn = waiters[i]
      if (fn !== undefined) fn()
    }
  }

  private async cancelAndDrain(fromAbortSignal: boolean): Promise<void> {
    if (this.canceling) {
      if (!this.readyReceived) {
        await this.waitForReadyWithGrace()
      }
      return
    }
    this.canceling = true

    this.queue = []
    this.qHead = 0

    if (fromAbortSignal && this.streamError === undefined) {
      this.streamError = pgTimeoutError(
        PG_ERR_QUERY_CANCELED,
        'COPY OUT was canceled by AbortSignal',
        0,
      )
    }

    const session = this.activeSession
    if (session !== undefined && !this.readyReceived) {
      if (this.paused) {
        this.paused = false
        session.resumeReading()
      }
      // Give already-buffered small COPY OUT frames a brief tick to finish naturally so we
      // do not send a late CancelRequest that could race with the next query on this connection.
      await this.waitForReadyBriefly(10)
      if (!this.readyReceived) {
        const cancelSent = session.sendCancelRequest()
        await this.waitForReadyWithGrace()
        await cancelSent
        // If PostgreSQL finished COPY OUT with CommandComplete before processing SIGINT,
        // QueryCancelPending may still be armed in the backend. Flush it with an empty
        // SimpleQuery so the next caller query never receives a stale 57014.
        if (this.readyReceived && !this.sawCancel57014) {
          try {
            await session.writeFrames([encodeSimpleQuery('')])
            await drainUntilReady(session)
          } catch {
            // Connection may already be closed/destroyed; ignore cleanup failure
          }
        }
      }
    }

    if (fromAbortSignal) {
      this.wakeConsumerOnEnd()
    }
  }

  private waitForReadyBriefly(ms: number): Promise<void> {
    if (this.readyReceived) {
      return Promise.resolve()
    }
    return new Promise<void>((resolve) => {
      let settled = false
      const done = (): void => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        resolve()
      }
      this.readyWaiters.push(done)
      const timer = setTimeout(done, ms)
    })
  }

  private waitForReadyWithGrace(): Promise<void> {
    if (this.readyReceived) {
      return Promise.resolve()
    }
    const session = this.activeSession
    const graceMs = session !== undefined ? session.config.cancelGraceMs : 2000
    return new Promise<void>((resolve) => {
      let settled = false
      let timer: ReturnType<typeof setTimeout> | undefined = undefined
      const done = (): void => {
        if (settled) return
        settled = true
        if (timer !== undefined) {
          clearTimeout(timer)
        }
        resolve()
      }
      this.readyWaiters.push(done)
      timer = setTimeout(() => {
        if (!settled && !this.readyReceived && session !== undefined) {
          session.destroy(
            pgTimeoutError(
              PG_ERR_QUERY_CANCELED,
              `COPY OUT cancel drain exceeded ${graceMs}ms grace period`,
              graceMs,
            ),
          )
        }
        done()
      }, graceMs)
    })
  }

  private finishAndRelease(): void {
    if (this.closed) {
      return
    }
    this.closed = true
    if (this.signal !== undefined && this.abortListener !== undefined) {
      this.signal.removeEventListener('abort', this.abortListener)
      this.abortListener = undefined
    }
    if (this.paused && this.activeSession !== undefined) {
      this.paused = false
      this.activeSession.resumeReading()
    }
    const acq = this.acquired
    this.acquired = undefined
    this.activeSession = undefined
    if (acq !== undefined) {
      acq.release()
    }
  }
}

async function* iterateCopyOut(reader: CopyOutReader): AsyncIterableIterator<Uint8Array> {
  try {
    while (true) {
      const step = await reader.next()
      if (step.done) {
        return
      }
      yield step.value
    }
  } finally {
    await reader.return()
  }
}

export function copyOutOnSession(
  session: PgExclusiveSession,
  sql: string,
  opts?: CopyOutOptions,
): AsyncIterable<Uint8Array> {
  return iterateCopyOut(new CopyOutReader(undefined, session, sql, opts))
}

export function copyOut(
  client: PgClient,
  sql: string,
  opts?: CopyOutOptions,
): AsyncIterable<Uint8Array> {
  return iterateCopyOut(new CopyOutReader(client, undefined, sql, opts))
}
