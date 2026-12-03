// Named portal streaming cursor (PgCursor) over an active PgExclusiveSession.
// Zero module-level heap state; strict HyperTS & Node 24+ compatible.

import { parseCommandCompleteTag } from '../client/client.ts'
import {
  decodeDataRowColumns,
  type DecodeErrorBox,
  type DecodeRowSink,
} from '../client/row-decoder.ts'
import type {
  PgExclusiveSession,
  PgRow,
  PgRowMode,
  QueryResult,
} from '../client/types.ts'
import {
  PG_ERR_CLOSED,
  PG_ERR_INVALID_CONFIG,
  PG_ERR_QUERY_CANCELED,
  PG_ERR_UNEXPECTED_STATE,
  pgConnectionError,
  pgDatabaseError,
  pgProtocolError,
  pgTimeoutError,
} from '../errors.ts'
import type { TypeCodec } from '../types/registry.ts'
import type { PgParam, PgValue } from '../types/values.ts'
import {
  encodeBind,
  encodeClose,
  encodeDescribe,
  encodeExecute,
  encodeFlush,
  encodeParse,
  encodeSync,
} from '../wire/encoder.ts'
import type {
  PgFieldDescription,
  PgFormatCode,
} from '../wire/messages.ts'

export interface CursorOptions {
  readonly batchSize: number
  readonly rowMode?: PgRowMode | undefined
  readonly signal?: AbortSignal | undefined
}

async function* iterateCursor(cursor: PgCursor): AsyncIterableIterator<readonly PgRow[]> {
  try {
    while (!cursor.isExhausted && !cursor.isClosed) {
      const rows = await cursor.read()
      if (rows.length === 0 && (cursor.isExhausted || cursor.isClosed)) {
        return
      }
      yield rows
    }
  } finally {
    await cursor.close()
  }
}

export class PgCursor {
  private readonly session: PgExclusiveSession
  private readonly isOwnerOpen: () => boolean
  private readonly sql: string
  private readonly params: readonly PgParam[]
  private readonly batchSize: number
  private readonly rowMode: PgRowMode
  private readonly signal: AbortSignal | undefined

  private portalName = ''
  private fields: readonly PgFieldDescription[] = []
  private textFormats: readonly PgFormatCode[] = []
  private columnCodecs: readonly (TypeCodec | undefined)[] = []
  private opened = false
  private exhausted = false
  private closed = false

  constructor(
    session: PgExclusiveSession,
    isOwnerOpen: () => boolean,
    sql: string,
    params: readonly PgParam[],
    opts: CursorOptions,
  ) {
    if (!Number.isInteger(opts.batchSize) || opts.batchSize < 1) {
      throw pgConnectionError(
        PG_ERR_INVALID_CONFIG,
        `Cursor batchSize must be an integer >= 1 (got ${opts.batchSize})`,
      )
    }
    this.session = session
    this.isOwnerOpen = isOwnerOpen
    this.sql = sql
    this.params = params
    this.batchSize = opts.batchSize
    this.rowMode = opts.rowMode ?? 'both'
    this.signal = opts.signal
  }

  get isOpened(): boolean {
    return this.opened
  }

  get isExhausted(): boolean {
    return this.exhausted
  }

  get isClosed(): boolean {
    return this.closed
  }

  get name(): string {
    return this.portalName
  }

  get columnFields(): readonly PgFieldDescription[] {
    return this.fields
  }

  async open(): Promise<void> {
    this.assertOwnerOpen()
    if (this.closed) {
      throw pgConnectionError(PG_ERR_CLOSED, 'Cursor is closed')
    }
    if (this.opened) {
      return
    }
    if (this.signal !== undefined && this.signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Cursor open was canceled by AbortSignal', 0)
    }

    const portal = this.session.nextPortalName()
    this.portalName = portal

    const inferredOids: number[] = []
    const paramFormats: PgFormatCode[] = []
    const paramBytes: (Uint8Array | null)[] = []
    for (let i = 0; i < this.params.length; i++) {
      const p = this.params[i]
      const param = p === undefined ? null : p
      const oid = this.session.registry.inferParamOid(param)
      inferredOids.push(oid)
      const encoded = this.session.registry.encodeParam(param, oid, false)
      paramFormats.push(encoded.format)
      paramBytes.push(encoded.bytes)
    }

    await this.session.writeFrames([
      encodeParse('', this.sql, inferredOids),
      encodeBind(portal, '', paramFormats, paramBytes, [0]),
      encodeDescribe('P', portal),
      encodeFlush(),
    ])

    let gotParse = false
    let gotBind = false
    let gotDescribe = false

    while (!gotParse || !gotBind || !gotDescribe) {
      const msg = await this.session.readNextMessage(this.signal)
      switch (msg.kind) {
        case 'ParseComplete':
          gotParse = true
          break
        case 'BindComplete':
          gotBind = true
          break
        case 'RowDescription': {
          this.fields = msg.fields
          const fmts: PgFormatCode[] = []
          for (let i = 0; i < msg.fields.length; i++) {
            fmts.push(0)
          }
          this.textFormats = fmts
          this.columnCodecs = this.session.registry.resolveColumnCodecs(msg.fields)
          gotDescribe = true
          break
        }
        case 'NoData':
          this.fields = []
          this.textFormats = []
          this.columnCodecs = []
          gotDescribe = true
          break
        case 'ErrorResponse': {
          const dbErr = pgDatabaseError(msg.fields)
          this.closed = true
          this.exhausted = true
          await this.syncAfterError()
          throw dbErr
        }
        default:
          this.closed = true
          this.exhausted = true
          throw pgProtocolError(
            PG_ERR_UNEXPECTED_STATE,
            `Unexpected message while opening cursor: ${msg.kind}`,
          )
      }
    }

    this.opened = true
  }

  async readBatch(count?: number): Promise<QueryResult> {
    this.assertOwnerOpen()
    const fetchCount = count !== undefined ? count : this.batchSize
    if (!Number.isInteger(fetchCount) || fetchCount < 1) {
      throw pgConnectionError(
        PG_ERR_INVALID_CONFIG,
        `Cursor fetch count must be an integer >= 1 (got ${fetchCount})`,
      )
    }

    if (this.closed || this.exhausted) {
      return {
        command: '',
        rowCount: 0,
        fields: this.fields,
        rows: [],
        rawRows: [],
      }
    }

    if (!this.opened) {
      await this.open()
    }

    if (this.signal !== undefined && this.signal.aborted) {
      await this.close()
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Cursor read was canceled by AbortSignal', 0)
    }

    await this.session.writeFrames([
      encodeExecute(this.portalName, fetchCount),
      encodeFlush(),
    ])

    const rows: PgRow[] = []
    const rawRows: (readonly PgValue[])[] = []
    const sink: DecodeRowSink = {
      kind: 'collect',
      rowMode: this.rowMode,
      rows,
      rawRows,
    }
    const errorBox: DecodeErrorBox = { error: undefined }
    let fetchedRows = 0

    while (true) {
      const msg = await this.session.readNextMessage(this.signal)
      switch (msg.kind) {
        case 'DataRow':
          if (errorBox.error === undefined) {
            this.decodeRow(msg.columns, sink, errorBox)
          }
          fetchedRows += 1
          break
        case 'PortalSuspended':
          if (errorBox.error !== undefined) {
            this.closed = true
            this.exhausted = true
            await this.closePortalAndSync()
            throw errorBox.error
          }
          return {
            command: 'FETCH',
            rowCount: fetchedRows,
            fields: this.fields,
            rows,
            rawRows,
          }
        case 'CommandComplete': {
          const parsed = parseCommandCompleteTag(msg.tag)
          this.exhausted = true
          this.closed = true
          await this.closePortalAndSync()
          if (errorBox.error !== undefined) {
            throw errorBox.error
          }
          return {
            command: parsed.command,
            rowCount: parsed.rowCount,
            fields: this.fields,
            rows,
            rawRows,
          }
        }
        case 'EmptyQueryResponse':
          this.exhausted = true
          this.closed = true
          await this.closePortalAndSync()
          if (errorBox.error !== undefined) {
            throw errorBox.error
          }
          return {
            command: '',
            rowCount: null,
            fields: this.fields,
            rows,
            rawRows,
          }
        case 'ErrorResponse': {
          // PG is now in discard-until-Sync mode: send Sync ONLY (never Close!)
          const dbErr = pgDatabaseError(msg.fields)
          this.closed = true
          this.exhausted = true
          await this.syncAfterError()
          throw dbErr
        }
        default:
          this.closed = true
          this.exhausted = true
          throw pgProtocolError(
            PG_ERR_UNEXPECTED_STATE,
            `Unexpected message during cursor read: ${msg.kind}`,
          )
      }
    }
  }

  async read(count?: number): Promise<readonly PgRow[]> {
    const batch = await this.readBatch(count)
    return batch.rows
  }

  async close(): Promise<void> {
    if (this.closed) {
      return
    }
    this.closed = true
    this.exhausted = true
    if (!this.opened || !this.isOwnerOpen()) {
      return
    }
    await this.closePortalAndSync()
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close()
  }

  [Symbol.asyncIterator](): AsyncIterableIterator<readonly PgRow[]> {
    return iterateCursor(this)
  }

  private assertOwnerOpen(): void {
    if (!this.isOwnerOpen()) {
      throw pgConnectionError(PG_ERR_CLOSED, 'Enclosing transaction or session is closed')
    }
  }

  private decodeRow(
    columns: readonly (Uint8Array | null)[],
    sink: DecodeRowSink,
    errorBox: DecodeErrorBox,
  ): void {
    decodeDataRowColumns(
      columns,
      this.session.registry,
      this.fields,
      this.textFormats,
      this.columnCodecs,
      sink,
      errorBox,
    )
  }

  private async closePortalAndSync(): Promise<void> {
    await this.session.writeFrames([
      encodeClose('P', this.portalName),
      encodeSync(),
    ])
    let closeErr: Error | undefined = undefined
    while (true) {
      const msg = await this.session.readNextMessage()
      if (msg.kind === 'CloseComplete') {
        continue
      }
      if (msg.kind === 'ErrorResponse') {
        if (closeErr === undefined) {
          closeErr = pgDatabaseError(msg.fields)
        }
        continue
      }
      if (msg.kind === 'ReadyForQuery') {
        if (closeErr !== undefined) {
          throw closeErr
        }
        return
      }
      throw pgProtocolError(
        PG_ERR_UNEXPECTED_STATE,
        `Unexpected message while closing cursor portal: ${msg.kind}`,
      )
    }
  }

  private async syncAfterError(): Promise<void> {
    await this.session.writeFrames([encodeSync()])
    while (true) {
      const msg = await this.session.readNextMessage()
      if (msg.kind === 'ReadyForQuery') {
        return
      }
    }
  }
}

export async function openCursor(
  session: PgExclusiveSession,
  isOwnerOpen: () => boolean,
  sql: string,
  params: readonly PgParam[],
  opts: CursorOptions,
): Promise<PgCursor> {
  const cursor = new PgCursor(session, isOwnerOpen, sql, params, opts)
  await cursor.open()
  return cursor
}
