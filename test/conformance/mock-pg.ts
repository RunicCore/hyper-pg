// Shared in-process mock PostgreSQL v3.0 wire helpers for conformance tests.
// Strict TypeScript: zero `any`, zero `as T` casts, zero non-null assertions.

import { createServer, type Server, type Socket } from 'node:net'
import { concatChunks } from '../../src/wire/encoder.ts'
import type { PgFormatCode, PgTxStatus } from '../../src/wire/messages.ts'

export function writeI16(buf: Uint8Array, off: number, val: number): void {
  buf[off] = (val >>> 8) & 0xff
  buf[off + 1] = val & 0xff
}

export function writeI32(buf: Uint8Array, off: number, val: number): void {
  buf[off] = (val >>> 24) & 0xff
  buf[off + 1] = (val >>> 16) & 0xff
  buf[off + 2] = (val >>> 8) & 0xff
  buf[off + 3] = val & 0xff
}

export function readI16(buf: Uint8Array, off: number): number {
  const v = ((buf[off] ?? 0) << 8) | (buf[off + 1] ?? 0)
  return (v & 0x8000) !== 0 ? v - 0x10000 : v
}

export function readI32(buf: Uint8Array, off: number): number {
  return (
    ((buf[off] ?? 0) << 24) |
    ((buf[off + 1] ?? 0) << 16) |
    ((buf[off + 2] ?? 0) << 8) |
    (buf[off + 3] ?? 0)
  )
}

export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s)
}

export function decodeUtf8(b: Uint8Array): string {
  return new TextDecoder().decode(b)
}

export function cstr(s: string): Uint8Array {
  const b = utf8(s)
  const out = new Uint8Array(b.length + 1)
  out.set(b, 0)
  out[b.length] = 0
  return out
}

export function frame(tag: string, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(1 + 4 + payload.length)
  out[0] = tag.charCodeAt(0)
  writeI32(out, 1, 4 + payload.length)
  out.set(payload, 5)
  return out
}

export function msgAuthOk(): Uint8Array {
  const p = new Uint8Array(4)
  writeI32(p, 0, 0)
  return frame('R', p)
}

export function msgAuthSasl(mechs: readonly string[]): Uint8Array {
  const head = new Uint8Array(4)
  writeI32(head, 0, 10)
  const parts: Uint8Array[] = [head]
  for (let i = 0; i < mechs.length; i++) {
    const m = mechs[i]
    if (m !== undefined) parts.push(cstr(m))
  }
  parts.push(new Uint8Array([0]))
  return frame('R', concatChunks(parts))
}

export function msgAuthSaslContinue(text: string): Uint8Array {
  const body = utf8(text)
  const p = new Uint8Array(4 + body.length)
  writeI32(p, 0, 11)
  p.set(body, 4)
  return frame('R', p)
}

export function msgAuthSaslFinal(text: string): Uint8Array {
  const body = utf8(text)
  const p = new Uint8Array(4 + body.length)
  writeI32(p, 0, 12)
  p.set(body, 4)
  return frame('R', p)
}

export function msgBackendKeyData(pid: number, secret: number): Uint8Array {
  const p = new Uint8Array(8)
  writeI32(p, 0, pid)
  writeI32(p, 4, secret)
  return frame('K', p)
}

export function msgParameterStatus(name: string, value: string): Uint8Array {
  return frame('S', concatChunks([cstr(name), cstr(value)]))
}

export function msgReadyForQuery(status: PgTxStatus): Uint8Array {
  return frame('Z', new Uint8Array([status.charCodeAt(0)]))
}

export function msgParseComplete(): Uint8Array {
  return frame('1', new Uint8Array(0))
}

export function msgBindComplete(): Uint8Array {
  return frame('2', new Uint8Array(0))
}

export function msgCloseComplete(): Uint8Array {
  return frame('3', new Uint8Array(0))
}

export function msgNoData(): Uint8Array {
  return frame('n', new Uint8Array(0))
}

export function msgPortalSuspended(): Uint8Array {
  return frame('s', new Uint8Array(0))
}

export function msgEmptyQueryResponse(): Uint8Array {
  return frame('I', new Uint8Array(0))
}

export function msgParameterDescription(oids: readonly number[]): Uint8Array {
  const p = new Uint8Array(2 + oids.length * 4)
  writeI16(p, 0, oids.length)
  for (let i = 0; i < oids.length; i++) {
    writeI32(p, 2 + i * 4, oids[i] ?? 0)
  }
  return frame('t', p)
}

export interface MockColumnSpec {
  readonly name: string
  readonly typeOid: number
  readonly format?: PgFormatCode
}

export function msgRowDescription(cols: readonly MockColumnSpec[]): Uint8Array {
  const parts: Uint8Array[] = []
  const countBuf = new Uint8Array(2)
  writeI16(countBuf, 0, cols.length)
  parts.push(countBuf)
  for (let i = 0; i < cols.length; i++) {
    const c = cols[i]
    if (c === undefined) continue
    parts.push(cstr(c.name))
    const meta = new Uint8Array(18)
    writeI32(meta, 0, 0)
    writeI16(meta, 4, i + 1)
    writeI32(meta, 6, c.typeOid)
    writeI16(meta, 10, -1)
    writeI32(meta, 12, -1)
    writeI16(meta, 16, c.format ?? 0)
    parts.push(meta)
  }
  return frame('T', concatChunks(parts))
}

export function msgDataRow(cols: readonly (Uint8Array | null)[]): Uint8Array {
  const parts: Uint8Array[] = []
  const countBuf = new Uint8Array(2)
  writeI16(countBuf, 0, cols.length)
  parts.push(countBuf)
  for (let i = 0; i < cols.length; i++) {
    const col = cols[i]
    const lenBuf = new Uint8Array(4)
    if (col === null || col === undefined) {
      writeI32(lenBuf, 0, -1)
      parts.push(lenBuf)
    } else {
      writeI32(lenBuf, 0, col.length)
      parts.push(lenBuf, col)
    }
  }
  return frame('D', concatChunks(parts))
}

export function msgCommandComplete(tag: string): Uint8Array {
  return frame('C', cstr(tag))
}

export function msgDiagnostic(
  tag: 'E' | 'N',
  fields: readonly (readonly [string, string])[],
): Uint8Array {
  const parts: Uint8Array[] = []
  for (let i = 0; i < fields.length; i++) {
    const pair = fields[i]
    if (pair === undefined) continue
    parts.push(new Uint8Array([pair[0].charCodeAt(0)]), cstr(pair[1]))
  }
  parts.push(new Uint8Array([0]))
  return frame(tag, concatChunks(parts))
}

export function msgNotification(pid: number, channel: string, payload: string): Uint8Array {
  const pidBuf = new Uint8Array(4)
  writeI32(pidBuf, 0, pid)
  return frame('A', concatChunks([pidBuf, cstr(channel), cstr(payload)]))
}

export function msgCopyOutResponse(overallFormat: PgFormatCode, colFormats: readonly PgFormatCode[]): Uint8Array {
  const p = new Uint8Array(3 + colFormats.length * 2)
  p[0] = overallFormat
  writeI16(p, 1, colFormats.length)
  for (let i = 0; i < colFormats.length; i++) {
    writeI16(p, 3 + i * 2, colFormats[i] ?? 0)
  }
  return frame('H', p)
}

export function msgCopyData(data: Uint8Array): Uint8Array {
  return frame('d', data)
}

export function msgCopyDone(): Uint8Array {
  return frame('c', new Uint8Array(0))
}

export function readCStringAt(
  buf: Uint8Array,
  pos: number,
): { readonly value: string; readonly next: number } {
  const nul = buf.indexOf(0, pos)
  const end = nul === -1 ? buf.length : nul
  return { value: decodeUtf8(buf.subarray(pos, end)), next: end + 1 }
}

export interface ParsedFrontendMsg {
  readonly tag: string
  readonly payload: Uint8Array
}

export interface ParsedParse {
  readonly stmt: string
  readonly sql: string
  readonly paramOids: readonly number[]
}

export function parseParsePayload(payload: Uint8Array): ParsedParse {
  const p0 = readCStringAt(payload, 0)
  const p1 = readCStringAt(payload, p0.next)
  let pos = p1.next
  const count = readI16(payload, pos)
  pos += 2
  const paramOids: number[] = []
  for (let i = 0; i < count; i++) {
    paramOids.push(readI32(payload, pos) >>> 0)
    pos += 4
  }
  return { stmt: p0.value, sql: p1.value, paramOids }
}

export interface ParsedBind {
  readonly portal: string
  readonly stmt: string
  readonly paramFormats: readonly number[]
  readonly params: readonly (Uint8Array | null)[]
  readonly resultFormats: readonly number[]
}

export function parseBindPayload(payload: Uint8Array): ParsedBind {
  const p0 = readCStringAt(payload, 0)
  const p1 = readCStringAt(payload, p0.next)
  let pos = p1.next
  const pfCount = readI16(payload, pos)
  pos += 2
  const paramFormats: number[] = []
  for (let i = 0; i < pfCount; i++) {
    paramFormats.push(readI16(payload, pos))
    pos += 2
  }
  const pCount = readI16(payload, pos)
  pos += 2
  const params: (Uint8Array | null)[] = []
  for (let i = 0; i < pCount; i++) {
    const len = readI32(payload, pos)
    pos += 4
    if (len === -1) {
      params.push(null)
    } else {
      params.push(payload.slice(pos, pos + len))
      pos += len
    }
  }
  const rfCount = readI16(payload, pos)
  pos += 2
  const resultFormats: number[] = []
  for (let i = 0; i < rfCount; i++) {
    resultFormats.push(readI16(payload, pos))
    pos += 2
  }
  return { portal: p0.value, stmt: p1.value, paramFormats, params, resultFormats }
}

export interface ParsedExecute {
  readonly portal: string
  readonly maxRows: number
}

export function parseExecutePayload(payload: Uint8Array): ParsedExecute {
  const p0 = readCStringAt(payload, 0)
  const maxRows = readI32(payload, p0.next)
  return { portal: p0.value, maxRows }
}

export class FrontendFrameReader {
  private buf = new Uint8Array(0)
  private started = false

  push(chunk: Uint8Array): void {
    const next = new Uint8Array(this.buf.length + chunk.length)
    next.set(this.buf, 0)
    next.set(chunk, this.buf.length)
    this.buf = next
  }

  readStartupOrCancel():
    | { readonly kind: 'startup'; readonly params: ReadonlyMap<string, string> }
    | { readonly kind: 'cancel'; readonly pid: number; readonly secret: number }
    | null {
    if (this.started || this.buf.length < 8) return null
    const len = readI32(this.buf, 0)
    if (this.buf.length < len) return null
    const code = readI32(this.buf, 4)
    const slice = this.buf.slice(0, len)
    this.buf = this.buf.slice(len)
    this.started = true
    if (code === 80877102) {
      return { kind: 'cancel', pid: readI32(slice, 8), secret: readI32(slice, 12) }
    }
    const params = new Map<string, string>()
    let pos = 8
    while (pos < slice.length && slice[pos] !== 0) {
      const k = readCStringAt(slice, pos)
      const v = readCStringAt(slice, k.next)
      params.set(k.value, v.value)
      pos = v.next
    }
    return { kind: 'startup', params }
  }

  nextMessage(): ParsedFrontendMsg | null {
    if (!this.started || this.buf.length < 5) return null
    const tag = String.fromCharCode(this.buf[0] ?? 0)
    const len = readI32(this.buf, 1)
    if (this.buf.length < 1 + len) return null
    const payload = this.buf.slice(5, 1 + len)
    this.buf = this.buf.slice(1 + len)
    return { tag, payload }
  }
}

export interface ByteByByteWriter {
  enqueue(data: Uint8Array): void
  end(): void
}

// Writes every backend byte strictly 1 byte per sock.write(), yielding via setImmediate
// between bytes while preserving FIFO order across enqueued frames.
export function createByteByByteWriter(sock: Socket): ByteByByteWriter {
  const queue: Uint8Array[] = []
  let qHead = 0
  let bytePos = 0
  let pumping = false
  let shouldEnd = false

  const pump = (): void => {
    if (sock.destroyed) {
      pumping = false
      return
    }
    while (qHead < queue.length) {
      const current = queue[qHead]
      if (current === undefined || bytePos >= current.length) {
        qHead += 1
        bytePos = 0
        continue
      }
      const b = current[bytePos] ?? 0
      bytePos += 1
      sock.write(new Uint8Array([b]))
      setImmediate(pump)
      return
    }
    queue.length = 0
    qHead = 0
    bytePos = 0
    pumping = false
    if (shouldEnd && !sock.destroyed) {
      sock.end()
    }
  }

  return {
    enqueue(data: Uint8Array): void {
      if (data.length === 0 || sock.destroyed) return
      queue.push(data)
      if (!pumping) {
        pumping = true
        setImmediate(pump)
      }
    },
    end(): void {
      shouldEnd = true
      if (!pumping && !sock.destroyed) {
        sock.end()
      }
    },
  }
}

export interface MockServerHandle {
  readonly port: number
  close(): Promise<void>
}

export async function startMockPgServer(
  onConnection: (socket: Socket) => void,
): Promise<MockServerHandle> {
  const sockets = new Set<Socket>()
  const server: Server = createServer((sock) => {
    sock.setNoDelay(true)
    sockets.add(sock)
    sock.once('close', () => {
      sockets.delete(sock)
    })
    onConnection(sock)
  })

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject)
      resolve()
    })
  })

  const addr = server.address()
  if (typeof addr !== 'object' || addr === null) {
    server.close()
    throw new Error('Expected TCP AddressInfo from mock server')
  }
  const port = addr.port

  return {
    port,
    close(): Promise<void> {
      for (const s of sockets) {
        s.destroy()
      }
      return new Promise<void>((resolve) => {
        server.close(() => resolve())
      })
    },
  }
}
