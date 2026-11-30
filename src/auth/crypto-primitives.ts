import { Buffer } from '#buffer'
import { createHash, createHmac, pbkdf2Sync, randomBytes } from '#crypto'
import { PG_ERR_AUTH_FAILED, pgConnectionError } from '../errors.ts'

function copyToUint8Array(src: Uint8Array): Uint8Array {
  const out = new Uint8Array(src.length)
  out.set(src, 0)
  return out
}

export function sha256(data: Uint8Array): Uint8Array {
  const digest = createHash('sha256').update(data).digest()
  return copyToUint8Array(digest)
}

export function hashWithAlgorithm(
  alg: 'sha256' | 'sha384' | 'sha512',
  data: Uint8Array,
): Uint8Array {
  const digest = createHash(alg).update(data).digest()
  return copyToUint8Array(digest)
}

export function hmacSha256(key: Uint8Array, message: Uint8Array): Uint8Array {
  const digest = createHmac('sha256', key).update(message).digest()
  return copyToUint8Array(digest)
}

export function pbkdf2Sha256(
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
): Uint8Array {
  if (!Number.isInteger(iterations) || iterations < 1) {
    throw pgConnectionError(
      PG_ERR_AUTH_FAILED,
      `Invalid PBKDF2 iteration count: ${iterations}`,
    )
  }
  const derived = pbkdf2Sync(password, salt, iterations, 32, 'sha256')
  return copyToUint8Array(derived)
}

export function xorBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length !== b.length) {
    throw pgConnectionError(
      PG_ERR_AUTH_FAILED,
      `XOR byte length mismatch: ${a.length} !== ${b.length}`,
    )
  }
  const out = new Uint8Array(a.length)
  for (let i = 0; i < a.length; i++) {
    out[i] = (a[i] ?? 0) ^ (b[i] ?? 0)
  }
  return out
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false
  }
  let diff = 0
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0)
  }
  return diff === 0
}

export function randomNonceBytes(size: number): Uint8Array {
  return copyToUint8Array(randomBytes(size))
}

export function toBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64')
}

function isBase64DataChar(code: number): boolean {
  return (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    (code >= 48 && code <= 57) || // 0-9
    code === 43 || // '+'
    code === 47 // '/'
  )
}

export function fromBase64(b64: string): Uint8Array {
  const len = b64.length
  if (len === 0) {
    return new Uint8Array(0)
  }
  if (len % 4 !== 0) {
    throw pgConnectionError(
      PG_ERR_AUTH_FAILED,
      'Invalid base64 string length in authentication payload',
    )
  }

  let padCount = 0
  if (b64.charCodeAt(len - 1) === 61) {
    padCount += 1
    if (b64.charCodeAt(len - 2) === 61) {
      padCount += 1
    }
  }

  const dataEnd = len - padCount
  for (let i = 0; i < dataEnd; i++) {
    if (!isBase64DataChar(b64.charCodeAt(i))) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        'Invalid base64 character in authentication payload',
      )
    }
  }

  return copyToUint8Array(Buffer.from(b64, 'base64'))
}
