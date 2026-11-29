import { PG_ERR_AUTH_FAILED, pgConnectionError } from '../errors.ts'
import { hashWithAlgorithm } from './crypto-primitives.ts'

export type ChannelBindingHashAlg = 'sha256' | 'sha384' | 'sha512'

export type CertSignatureHashResult =
  | { readonly kind: 'hash'; readonly algorithm: ChannelBindingHashAlg }
  | { readonly kind: 'unsupported'; readonly oid: string }

const TAG_OID = 0x06
const TAG_SEQUENCE = 0x30
const TAG_CONTEXT_0_CONSTRUCTED = 0xa0

interface DerTlv {
  readonly tag: number
  readonly contentStart: number
  readonly contentEnd: number
  readonly nextPos: number
}

function readDerTlv(bytes: Uint8Array, pos: number, limit: number): DerTlv {
  if (pos >= limit) {
    throw pgConnectionError(PG_ERR_AUTH_FAILED, 'Truncated ASN.1 DER element')
  }
  const tag = bytes[pos]
  if (tag === undefined) {
    throw pgConnectionError(PG_ERR_AUTH_FAILED, 'Truncated ASN.1 DER tag')
  }
  if (pos + 1 >= limit) {
    throw pgConnectionError(PG_ERR_AUTH_FAILED, 'Truncated ASN.1 DER length')
  }
  const lenByte = bytes[pos + 1]
  if (lenByte === undefined) {
    throw pgConnectionError(PG_ERR_AUTH_FAILED, 'Truncated ASN.1 DER length')
  }

  let contentStart: number
  let contentLen: number
  if (lenByte < 0x80) {
    contentStart = pos + 2
    contentLen = lenByte
  } else if (lenByte === 0x80) {
    throw pgConnectionError(
      PG_ERR_AUTH_FAILED,
      'Indefinite-length ASN.1 DER encoding is not supported',
    )
  } else {
    const numLenBytes = lenByte & 0x7f
    if (numLenBytes === 0 || numLenBytes > 4) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        `Unsupported ASN.1 DER length octet count: ${numLenBytes}`,
      )
    }
    if (pos + 2 + numLenBytes > limit) {
      throw pgConnectionError(PG_ERR_AUTH_FAILED, 'Truncated ASN.1 DER long length')
    }
    let acc = 0
    for (let i = 0; i < numLenBytes; i++) {
      const b = bytes[pos + 2 + i]
      if (b === undefined) {
        throw pgConnectionError(PG_ERR_AUTH_FAILED, 'Truncated ASN.1 DER long length')
      }
      acc = acc * 256 + b
    }
    contentStart = pos + 2 + numLenBytes
    contentLen = acc
  }

  const contentEnd = contentStart + contentLen
  if (contentEnd > limit) {
    throw pgConnectionError(
      PG_ERR_AUTH_FAILED,
      'ASN.1 DER element length exceeds enclosing bounds',
    )
  }

  return {
    tag,
    contentStart,
    contentEnd,
    nextPos: contentEnd,
  }
}

function decodeOid(bytes: Uint8Array, start: number, end: number): string {
  if (start >= end) {
    throw pgConnectionError(PG_ERR_AUTH_FAILED, 'Empty ASN.1 DER OID')
  }
  const first = bytes[start]
  if (first === undefined) {
    throw pgConnectionError(PG_ERR_AUTH_FAILED, 'Empty ASN.1 DER OID')
  }

  let arc0: number
  let arc1: number
  if (first < 40) {
    arc0 = 0
    arc1 = first
  } else if (first < 80) {
    arc0 = 1
    arc1 = first - 40
  } else {
    arc0 = 2
    arc1 = first - 80
  }

  let out = `${arc0}.${arc1}`
  let pos = start + 1
  while (pos < end) {
    const lead = bytes[pos]
    if (lead === undefined) {
      throw pgConnectionError(PG_ERR_AUTH_FAILED, 'Truncated ASN.1 DER OID arc')
    }
    if (lead === 0x80) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        'Non-canonical leading zero in ASN.1 DER OID arc',
      )
    }
    let val = 0
    let done = false
    while (pos < end) {
      const b = bytes[pos]
      if (b === undefined) {
        throw pgConnectionError(PG_ERR_AUTH_FAILED, 'Truncated ASN.1 DER OID arc')
      }
      pos += 1
      val = val * 128 + (b & 0x7f)
      if (!Number.isSafeInteger(val)) {
        throw pgConnectionError(PG_ERR_AUTH_FAILED, 'ASN.1 DER OID arc overflow')
      }
      if ((b & 0x80) === 0) {
        done = true
        break
      }
    }
    if (!done) {
      throw pgConnectionError(PG_ERR_AUTH_FAILED, 'Unterminated ASN.1 DER OID arc')
    }
    out += `.${val}`
  }

  return out
}

function parseRsassaPssHash(
  certDer: Uint8Array,
  paramsStart: number,
  paramsEnd: number,
): CertSignatureHashResult {
  // RFC 4055 §3.1: omitted RSASSA-PSS-params defaults hashAlgorithm to SHA-1 (-> sha256 per RFC 5929).
  if (paramsStart >= paramsEnd) {
    return { kind: 'hash', algorithm: 'sha256' }
  }

  const pssParams = readDerTlv(certDer, paramsStart, paramsEnd)
  if (pssParams.tag !== TAG_SEQUENCE) {
    throw pgConnectionError(
      PG_ERR_AUTH_FAILED,
      'Expected SEQUENCE for RSASSA-PSS-params',
    )
  }

  let pos = pssParams.contentStart
  while (pos < pssParams.contentEnd) {
    const field = readDerTlv(certDer, pos, pssParams.contentEnd)
    pos = field.nextPos
    if (field.tag === TAG_CONTEXT_0_CONSTRUCTED) {
      const hashAlgSeq = readDerTlv(certDer, field.contentStart, field.contentEnd)
      if (hashAlgSeq.tag !== TAG_SEQUENCE) {
        throw pgConnectionError(
          PG_ERR_AUTH_FAILED,
          'Expected SEQUENCE for RSASSA-PSS hashAlgorithm',
        )
      }
      const hashOidTlv = readDerTlv(
        certDer,
        hashAlgSeq.contentStart,
        hashAlgSeq.contentEnd,
      )
      if (hashOidTlv.tag !== TAG_OID) {
        throw pgConnectionError(
          PG_ERR_AUTH_FAILED,
          'Expected OID for RSASSA-PSS hashAlgorithm',
        )
      }
      const hashOid = decodeOid(certDer, hashOidTlv.contentStart, hashOidTlv.contentEnd)
      switch (hashOid) {
        case '1.3.14.3.2.26': // id-sha1
        case '2.16.840.1.101.3.4.2.1': // id-sha256
          return { kind: 'hash', algorithm: 'sha256' }
        case '2.16.840.1.101.3.4.2.2': // id-sha384
          return { kind: 'hash', algorithm: 'sha384' }
        case '2.16.840.1.101.3.4.2.3': // id-sha512
          return { kind: 'hash', algorithm: 'sha512' }
        default:
          return { kind: 'unsupported', oid: hashOid }
      }
    }
  }

  // Context tag [0] hashAlgorithm omitted -> default SHA-1 -> sha256 per RFC 5929 §4.1
  return { kind: 'hash', algorithm: 'sha256' }
}

export function parseCertSignatureHashAlgorithm(
  certDer: Uint8Array,
): CertSignatureHashResult {
  if (certDer.length === 0) {
    throw pgConnectionError(PG_ERR_AUTH_FAILED, 'Empty X.509 certificate DER')
  }

  const certSeq = readDerTlv(certDer, 0, certDer.length)
  if (certSeq.tag !== TAG_SEQUENCE) {
    throw pgConnectionError(
      PG_ERR_AUTH_FAILED,
      'Expected outer SEQUENCE in X.509 certificate DER',
    )
  }

  const tbsCert = readDerTlv(certDer, certSeq.contentStart, certSeq.contentEnd)
  if (tbsCert.tag !== TAG_SEQUENCE) {
    throw pgConnectionError(
      PG_ERR_AUTH_FAILED,
      'Expected tbsCertificate SEQUENCE in X.509 certificate DER',
    )
  }

  const sigAlg = readDerTlv(certDer, tbsCert.nextPos, certSeq.contentEnd)
  if (sigAlg.tag !== TAG_SEQUENCE) {
    throw pgConnectionError(
      PG_ERR_AUTH_FAILED,
      'Expected signatureAlgorithm SEQUENCE in X.509 certificate DER',
    )
  }

  const oidTlv = readDerTlv(certDer, sigAlg.contentStart, sigAlg.contentEnd)
  if (oidTlv.tag !== TAG_OID) {
    throw pgConnectionError(
      PG_ERR_AUTH_FAILED,
      'Expected algorithm OID in X.509 signatureAlgorithm',
    )
  }

  const oid = decodeOid(certDer, oidTlv.contentStart, oidTlv.contentEnd)
  switch (oid) {
    case '1.2.840.113549.1.1.4': // md5WithRSAEncryption
    case '1.2.840.113549.1.1.5': // sha1WithRSAEncryption
    case '1.2.840.113549.1.1.11': // sha256WithRSAEncryption
    case '1.2.840.10045.4.1': // ecdsa-with-SHA1
    case '1.2.840.10045.4.3.2': // ecdsa-with-SHA256
      return { kind: 'hash', algorithm: 'sha256' }
    case '1.2.840.113549.1.1.12': // sha384WithRSAEncryption
    case '1.2.840.10045.4.3.3': // ecdsa-with-SHA384
      return { kind: 'hash', algorithm: 'sha384' }
    case '1.2.840.113549.1.1.13': // sha512WithRSAEncryption
    case '1.2.840.10045.4.3.4': // ecdsa-with-SHA512
      return { kind: 'hash', algorithm: 'sha512' }
    case '1.2.840.113549.1.1.10': // id-RSASSA-PSS
      return parseRsassaPssHash(certDer, oidTlv.nextPos, sigAlg.contentEnd)
    default:
      return { kind: 'unsupported', oid }
  }
}

export function computeTlsServerEndPoint(
  certDer: Uint8Array,
): Uint8Array | undefined {
  const res = parseCertSignatureHashAlgorithm(certDer)
  if (res.kind === 'unsupported') {
    return undefined
  }
  return hashWithAlgorithm(res.algorithm, certDer)
}
