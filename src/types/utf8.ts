// Shared zero-copy UTF-8 text decoding and safe byte-copy helpers (zero module-level heap state).
// Preserves leading UTF-8 BOMs and replaces invalid byte sequences with U+FFFD.

import { Buffer } from '#buffer'

export type Utf8Decoder = InstanceType<typeof TextDecoder>

export function createUtf8Decoder(): Utf8Decoder {
  return new TextDecoder('utf-8', { ignoreBOM: true })
}

export function utf8Text(
  buf: Uint8Array,
  off: number,
  len: number,
  decoder: Utf8Decoder,
): string {
  if (len === 0) {
    return ''
  }
  if (buf instanceof Buffer) {
    return buf.toString('utf8', off, off + len)
  }
  return decoder.decode(off === 0 && len === buf.length ? buf : buf.subarray(off, off + len))
}

export function copyBytes(buf: Uint8Array, start: number, end: number): Uint8Array {
  const len = end - start
  const out = new Uint8Array(len)
  if (len > 0) {
    out.set(start === 0 && end === buf.length ? buf : buf.subarray(start, end), 0)
  }
  return out
}
