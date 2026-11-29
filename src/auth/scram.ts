import { Buffer } from '#buffer'
import type { ChannelBindingMode } from '../config.ts'
import { PG_ERR_AUTH_FAILED, pgConnectionError } from '../errors.ts'
import {
  constantTimeEqual,
  fromBase64,
  hmacSha256,
  pbkdf2Sha256,
  randomNonceBytes,
  sha256,
  toBase64,
  xorBytes,
} from './crypto-primitives.ts'
import { saslPrep } from './saslprep.ts'

export const SCRAM_MIN_ITERATIONS = 4096
export const SCRAM_MAX_ITERATIONS = 1_000_000

const SCRAM_NONCE_BYTES = 18
const SCRAM_PLAIN_MECH = 'SCRAM-SHA-256'
const SCRAM_PLUS_MECH = 'SCRAM-SHA-256-PLUS'

export interface ScramStartOptions {
  readonly username: string
  readonly password: string
  readonly serverMechanisms: readonly string[]
  readonly tlsActive: boolean
  readonly tlsServerEndPoint: Uint8Array | undefined
  readonly channelBinding: ChannelBindingMode
  readonly clientNonceOverride?: string | undefined
}

function escapeScramUsername(username: string): string {
  const prepped = saslPrep(username)
  let out = ''
  for (let i = 0; i < prepped.length; i++) {
    const ch = prepped.charCodeAt(i)
    if (ch === 44) {
      // ','
      out += '=2C'
    } else if (ch === 61) {
      // '='
      out += '=3D'
    } else {
      out += prepped.charAt(i)
    }
  }
  return out
}

function validateNonce(nonce: string): void {
  if (nonce.length === 0) {
    throw pgConnectionError(PG_ERR_AUTH_FAILED, 'SCRAM nonce must not be empty')
  }
  for (let i = 0; i < nonce.length; i++) {
    const ch = nonce.charCodeAt(i)
    if (ch < 0x21 || ch > 0x7e || ch === 44) {
      throw pgConnectionError(PG_ERR_AUTH_FAILED, 'SCRAM nonce contains invalid characters')
    }
  }
}

function parseScramAttributes(message: string): Map<string, string> {
  if (message.length === 0) {
    throw pgConnectionError(PG_ERR_AUTH_FAILED, 'Empty SCRAM message')
  }
  const attrs = new Map<string, string>()
  let start = 0
  while (start <= message.length) {
    const commaIdx = message.indexOf(',', start)
    const end = commaIdx === -1 ? message.length : commaIdx
    const part = message.slice(start, end)
    if (part.length < 2 || part.charCodeAt(1) !== 61) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        `Malformed SCRAM attribute: ${part}`,
      )
    }
    const keyCode = part.charCodeAt(0)
    const isAsciiLetter =
      (keyCode >= 97 && keyCode <= 122) || (keyCode >= 65 && keyCode <= 90)
    if (!isAsciiLetter) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        `Invalid SCRAM attribute key: ${part.charAt(0)}`,
      )
    }
    const key = part.charAt(0)
    if (attrs.has(key)) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        `Duplicate SCRAM attribute: ${key}`,
      )
    }
    attrs.set(key, part.slice(2))
    if (commaIdx === -1) {
      break
    }
    start = commaIdx + 1
  }
  return attrs
}

function parseScramIterations(raw: string): number {
  if (raw.length === 0) {
    throw pgConnectionError(PG_ERR_AUTH_FAILED, 'Empty SCRAM iteration count')
  }
  let value = 0
  for (let i = 0; i < raw.length; i++) {
    const ch = raw.charCodeAt(i)
    if (ch < 48 || ch > 57) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        `Invalid SCRAM iteration count: ${raw}`,
      )
    }
    value = value * 10 + (ch - 48)
    if (!Number.isSafeInteger(value)) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        `SCRAM iteration count overflow: ${raw}`,
      )
    }
  }
  if (value < SCRAM_MIN_ITERATIONS || value > SCRAM_MAX_ITERATIONS) {
    throw pgConnectionError(
      PG_ERR_AUTH_FAILED,
      `SCRAM iteration count ${value} out of allowed bounds [${SCRAM_MIN_ITERATIONS}, ${SCRAM_MAX_ITERATIONS}]`,
    )
  }
  return value
}

function utf8Bytes(str: string): Uint8Array {
  const buf = Buffer.from(str, 'utf8')
  const out = new Uint8Array(buf.length)
  out.set(buf, 0)
  return out
}

export class ScramClientSession {
  readonly mechanism: 'SCRAM-SHA-256' | 'SCRAM-SHA-256-PLUS'
  private _verified = false
  private state: 'init' | 'sent-first' | 'sent-final' | 'done' = 'init'

  private readonly username: string
  private readonly password: string
  private readonly gs2Header: string
  private readonly cbindInput: Uint8Array
  private readonly clientNonceOverride: string | undefined
  private readonly decoder = new TextDecoder()

  private clientNonce = ''
  private clientFirstBare = ''
  private expectedServerSignature: Uint8Array | undefined = undefined

  constructor(options: ScramStartOptions) {
    let serverOffersPlus = false
    let serverOffersPlain = false
    for (let i = 0; i < options.serverMechanisms.length; i++) {
      const m = options.serverMechanisms[i]
      if (m === SCRAM_PLUS_MECH) {
        serverOffersPlus = true
      } else if (m === SCRAM_PLAIN_MECH) {
        serverOffersPlain = true
      }
    }

    const certHash = options.tlsServerEndPoint

    if (options.channelBinding === 'require') {
      if (!options.tlsActive || certHash === undefined || !serverOffersPlus) {
        throw pgConnectionError(
          PG_ERR_AUTH_FAILED,
          'channel_binding=require requires TLS, a supported peer certificate hash, and server support for SCRAM-SHA-256-PLUS',
        )
      }
    }

    if (
      options.channelBinding !== 'disable' &&
      options.tlsActive &&
      certHash !== undefined &&
      serverOffersPlus
    ) {
      this.mechanism = SCRAM_PLUS_MECH
      this.gs2Header = 'p=tls-server-end-point,,'
      const headerBytes = utf8Bytes(this.gs2Header)
      const combined = new Uint8Array(headerBytes.length + certHash.length)
      combined.set(headerBytes, 0)
      combined.set(certHash, headerBytes.length)
      this.cbindInput = combined
    } else if (
      options.channelBinding !== 'disable' &&
      options.tlsActive &&
      certHash !== undefined &&
      !serverOffersPlus &&
      serverOffersPlain
    ) {
      // RFC 5802 §5: client supports channel binding but server did not advertise -PLUS
      this.mechanism = SCRAM_PLAIN_MECH
      this.gs2Header = 'y,,'
      this.cbindInput = utf8Bytes(this.gs2Header)
    } else if (serverOffersPlain) {
      this.mechanism = SCRAM_PLAIN_MECH
      this.gs2Header = 'n,,'
      this.cbindInput = utf8Bytes(this.gs2Header)
    } else {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        `Server does not offer a supported SCRAM-SHA-256 mechanism (offered: ${options.serverMechanisms.join(', ')})`,
      )
    }

    this.username = options.username
    this.password = options.password
    this.clientNonceOverride = options.clientNonceOverride
  }

  get verified(): boolean {
    return this._verified
  }

  clientFirstMessage(): Uint8Array {
    if (this.state !== 'init') {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        'SCRAM clientFirstMessage() already called',
      )
    }

    const escapedUser = escapeScramUsername(this.username)
    const nonce =
      this.clientNonceOverride !== undefined
        ? this.clientNonceOverride
        : toBase64(randomNonceBytes(SCRAM_NONCE_BYTES))
    validateNonce(nonce)

    this.clientNonce = nonce
    this.clientFirstBare = `n=${escapedUser},r=${nonce}`
    this.state = 'sent-first'
    return utf8Bytes(`${this.gs2Header}${this.clientFirstBare}`)
  }

  processServerFirst(serverFirstBytes: Uint8Array): Uint8Array {
    if (this.state !== 'sent-first') {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        'SCRAM processServerFirst() called in invalid state',
      )
    }

    const serverFirst = this.decoder.decode(serverFirstBytes)
    const attrs = parseScramAttributes(serverFirst)

    if (attrs.has('m')) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        'Unsupported mandatory SCRAM extension (m=) in server-first-message',
      )
    }

    const serverNonce = attrs.get('r')
    const saltB64 = attrs.get('s')
    const iterRaw = attrs.get('i')
    if (serverNonce === undefined || saltB64 === undefined || iterRaw === undefined) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        'Missing required r=, s=, or i= attribute in SCRAM server-first-message',
      )
    }

    if (
      !serverNonce.startsWith(this.clientNonce) ||
      serverNonce.length <= this.clientNonce.length
    ) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        'SCRAM server nonce does not extend client nonce',
      )
    }

    const salt = fromBase64(saltB64)
    const iterations = parseScramIterations(iterRaw)

    const preppedPassword = utf8Bytes(saslPrep(this.password))
    const saltedPassword = pbkdf2Sha256(preppedPassword, salt, iterations)
    const clientKey = hmacSha256(saltedPassword, utf8Bytes('Client Key'))
    const storedKey = sha256(clientKey)

    const clientFinalWithoutProof = `c=${toBase64(this.cbindInput)},r=${serverNonce}`
    const authMessage = utf8Bytes(
      `${this.clientFirstBare},${serverFirst},${clientFinalWithoutProof}`,
    )

    const clientSignature = hmacSha256(storedKey, authMessage)
    const clientProof = xorBytes(clientKey, clientSignature)
    const serverKey = hmacSha256(saltedPassword, utf8Bytes('Server Key'))
    this.expectedServerSignature = hmacSha256(serverKey, authMessage)

    this.state = 'sent-final'
    return utf8Bytes(`${clientFinalWithoutProof},p=${toBase64(clientProof)}`)
  }

  verifyServerFinal(serverFinalBytes: Uint8Array): void {
    const expectedSig = this.expectedServerSignature
    if (this.state !== 'sent-final' || expectedSig === undefined) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        'SCRAM verifyServerFinal() called in invalid state',
      )
    }

    const serverFinal = this.decoder.decode(serverFinalBytes)
    const attrs = parseScramAttributes(serverFinal)

    const errAttr = attrs.get('e')
    if (errAttr !== undefined) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        `SCRAM authentication error from server: ${errAttr}`,
      )
    }

    const verifierB64 = attrs.get('v')
    if (verifierB64 === undefined) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        'Missing v= server signature in SCRAM server-final-message',
      )
    }

    const serverSignature = fromBase64(verifierB64)
    if (!constantTimeEqual(serverSignature, expectedSig)) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        'SCRAM server signature verification failed',
      )
    }

    this._verified = true
    this.state = 'done'
  }
}
