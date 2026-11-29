import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import {
  constantTimeEqual,
  fromBase64,
  hashWithAlgorithm,
  hmacSha256,
  pbkdf2Sha256,
  sha256,
  toBase64,
  xorBytes,
} from '../../src/auth/crypto-primitives.ts'
import { computeMd5PasswordResponse } from '../../src/auth/md5.ts'
import { saslPrep } from '../../src/auth/saslprep.ts'
import {
  SCRAM_MAX_ITERATIONS,
  SCRAM_MIN_ITERATIONS,
  ScramClientSession,
} from '../../src/auth/scram.ts'
import {
  computeTlsServerEndPoint,
  parseCertSignatureHashAlgorithm,
} from '../../src/auth/x509.ts'
import { PG_ERR_AUTH_FAILED, PgConnectionError } from '../../src/errors.ts'

function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s)
}

function decodeUtf8(b: Uint8Array): string {
  return new TextDecoder().decode(b)
}

function toHex(bytes: Uint8Array): string {
  let out = ''
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i] ?? 0
    out += b.toString(16).padStart(2, '0')
  }
  return out
}

function isAuthError(err: unknown): boolean {
  return err instanceof PgConnectionError && err.code === PG_ERR_AUTH_FAILED
}

// Synthetic ASN.1 DER builder helpers for X.509 certificate tests
function derLength(len: number): Uint8Array {
  if (len < 0x80) {
    return new Uint8Array([len])
  }
  const octets: number[] = []
  let rem = len
  while (rem > 0) {
    octets.unshift(rem & 0xff)
    rem = Math.floor(rem / 256)
  }
  return new Uint8Array([0x80 | octets.length, ...octets])
}

function derTlv(tag: number, content: Uint8Array): Uint8Array {
  const lenBytes = derLength(content.length)
  const out = new Uint8Array(1 + lenBytes.length + content.length)
  out[0] = tag
  out.set(lenBytes, 1)
  out.set(content, 1 + lenBytes.length)
  return out
}

function derConcat(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i]
    if (p !== undefined) total += p.length
  }
  const out = new Uint8Array(total)
  let pos = 0
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i]
    if (p !== undefined) {
      out.set(p, pos)
      pos += p.length
    }
  }
  return out
}

function derOid(dotted: string): Uint8Array {
  const parts = dotted.split('.').map((s) => Number(s))
  const a0 = parts[0] ?? 0
  const a1 = parts[1] ?? 0
  const body: number[] = [a0 * 40 + a1]
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i] ?? 0
    if (v === 0) {
      body.push(0)
      continue
    }
    const chunks: number[] = []
    while (v > 0) {
      chunks.unshift(v & 0x7f)
      v = Math.floor(v / 128)
    }
    for (let j = 0; j < chunks.length; j++) {
      const c = chunks[j] ?? 0
      body.push(j < chunks.length - 1 ? c | 0x80 : c)
    }
  }
  return derTlv(0x06, new Uint8Array(body))
}

function buildSyntheticCert(
  sigAlgOid: string,
  sigAlgParams?: Uint8Array,
  tbsPayloadSize = 140,
): Uint8Array {
  // tbsCertificate SEQUENCE with > 128 bytes to exercise DER long-form length encoding
  const tbsBody = new Uint8Array(tbsPayloadSize)
  for (let i = 0; i < tbsBody.length; i++) {
    tbsBody[i] = i & 0xff
  }
  const tbsCert = derTlv(0x30, tbsBody)
  const algInner =
    sigAlgParams !== undefined
      ? derConcat([derOid(sigAlgOid), sigAlgParams])
      : derOid(sigAlgOid)
  const sigAlg = derTlv(0x30, algInner)
  const sigValue = derTlv(0x03, new Uint8Array([0x00, 0xde, 0xad, 0xbe, 0xef]))
  return derTlv(0x30, derConcat([tbsCert, sigAlg, sigValue]))
}

describe('crypto-primitives (HMAC-SHA-256, PBKDF2-SHA-256, base64, constantTimeEqual)', () => {
  it('matches RFC 4231 HMAC-SHA-256 test vectors', () => {
    // RFC 4231 Test Case 1
    const key1 = new Uint8Array(20).fill(0x0b)
    assert.equal(
      toHex(hmacSha256(key1, utf8('Hi There'))),
      'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7',
    )

    // RFC 4231 Test Case 2
    assert.equal(
      toHex(hmacSha256(utf8('Jefe'), utf8('what do ya want for nothing?'))),
      '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
    )

    // RFC 4231 Test Case 6 (key longer than 64-byte block size)
    const key6 = new Uint8Array(131).fill(0xaa)
    assert.equal(
      toHex(
        hmacSha256(
          key6,
          utf8('Test Using Larger Than Block-Size Key - Hash Key First'),
        ),
      ),
      '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54',
    )
  })

  it('matches RFC 6070 / PBKDF2-HMAC-SHA-256 known vectors', () => {
    assert.equal(
      toHex(pbkdf2Sha256(utf8('password'), utf8('salt'), 1)),
      '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b',
    )
    assert.equal(
      toHex(pbkdf2Sha256(utf8('password'), utf8('salt'), 2)),
      'ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43',
    )
    assert.equal(
      toHex(pbkdf2Sha256(utf8('password'), utf8('salt'), 4096)),
      'c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a',
    )
  })

  it('validates constantTimeEqual, xorBytes, and strict base64 decoding', () => {
    assert.equal(
      constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3])),
      true,
    )
    assert.equal(
      constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4])),
      false,
    )
    assert.equal(
      constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3])),
      false,
    )

    assert.deepEqual(
      xorBytes(new Uint8Array([0xaa, 0x55]), new Uint8Array([0xff, 0x0f])),
      new Uint8Array([0x55, 0x5a]),
    )
    assert.throws(
      () => xorBytes(new Uint8Array([1]), new Uint8Array([1, 2])),
      isAuthError,
    )

    const sample = utf8('n,,')
    assert.equal(toBase64(sample), 'biws')
    assert.deepEqual(fromBase64('biws'), sample)
    assert.deepEqual(fromBase64(''), new Uint8Array(0))

    assert.throws(() => fromBase64('abc'), isAuthError)
    assert.throws(() => fromBase64('ab!d'), isAuthError)
    assert.throws(() => fromBase64('a=bc'), isAuthError)
  })
})

describe('saslPrep (RFC 4013)', () => {
  it('handles ASCII fast-path, space mapping, B.1 stripping, and NFKC normalization', () => {
    assert.equal(saslPrep('pencil'), 'pencil')
    assert.equal(saslPrep('user\u00A0name'), 'user name')
    assert.equal(saslPrep('a\u3000b'), 'a b')
    assert.equal(saslPrep('I\u00ADX'), 'IX')
    assert.equal(saslPrep('ab\u200Bcd'), 'abcd')
    assert.equal(saslPrep('\u2168'), 'IX')
    assert.equal(saslPrep('\u00AA'), 'a')
  })

  it('rejects prohibited control, surrogate, and non-character code points', () => {
    assert.throws(() => saslPrep('bad\x07pass'), isAuthError)
    assert.throws(() => saslPrep('bad\x7fpass'), isAuthError)
    assert.throws(() => saslPrep('bad\u0085pass'), isAuthError)
    assert.throws(() => saslPrep('bad\uD800pass'), isAuthError)
    assert.throws(() => saslPrep('bad\uFFFFpass'), isAuthError)
  })

  it('enforces RFC 3454 section 6 bidirectional rules', () => {
    // Valid pure RandALCat string (Hebrew alef + bet)
    assert.equal(saslPrep('\u05D0\u05D1'), '\u05D0\u05D1')
    // Prohibited: RandALCat mixed with LCat
    assert.throws(() => saslPrep('\u05D0a\u05D1'), isAuthError)
    // Prohibited: RandALCat not both first and last
    assert.throws(() => saslPrep('\u05D01'), isAuthError)
    assert.throws(() => saslPrep('1\u05D0'), isAuthError)
  })
})

describe('X.509 ASN.1 DER signatureAlgorithm parser & tls-server-end-point', () => {
  it('maps RSA, ECDSA, and RSASSA-PSS OIDs per RFC 5929 section 4.1', () => {
    const derNull = derTlv(0x05, new Uint8Array(0))

    const rsaSha1 = buildSyntheticCert('1.2.840.113549.1.1.5', derNull)
    assert.deepEqual(parseCertSignatureHashAlgorithm(rsaSha1), {
      kind: 'hash',
      algorithm: 'sha256',
    })
    assert.deepEqual(computeTlsServerEndPoint(rsaSha1), sha256(rsaSha1))

    const rsaSha256 = buildSyntheticCert('1.2.840.113549.1.1.11', derNull)
    assert.deepEqual(parseCertSignatureHashAlgorithm(rsaSha256), {
      kind: 'hash',
      algorithm: 'sha256',
    })

    const rsaSha384 = buildSyntheticCert('1.2.840.113549.1.1.12', derNull)
    assert.deepEqual(parseCertSignatureHashAlgorithm(rsaSha384), {
      kind: 'hash',
      algorithm: 'sha384',
    })
    assert.deepEqual(
      computeTlsServerEndPoint(rsaSha384),
      hashWithAlgorithm('sha384', rsaSha384),
    )

    const rsaSha512 = buildSyntheticCert('1.2.840.113549.1.1.13', derNull)
    assert.deepEqual(parseCertSignatureHashAlgorithm(rsaSha512), {
      kind: 'hash',
      algorithm: 'sha512',
    })
    assert.deepEqual(
      computeTlsServerEndPoint(rsaSha512),
      hashWithAlgorithm('sha512', rsaSha512),
    )

    const ecdsaSha384 = buildSyntheticCert('1.2.840.10045.4.3.3')
    assert.deepEqual(parseCertSignatureHashAlgorithm(ecdsaSha384), {
      kind: 'hash',
      algorithm: 'sha384',
    })

    // RSASSA-PSS with explicit [0] SHA-512 hashAlgorithm
    const pssSha512Params = derTlv(
      0x30,
      derTlv(0xa0, derTlv(0x30, derConcat([derOid('2.16.840.1.101.3.4.2.3'), derNull]))),
    )
    const pssSha512 = buildSyntheticCert('1.2.840.113549.1.1.10', pssSha512Params)
    assert.deepEqual(parseCertSignatureHashAlgorithm(pssSha512), {
      kind: 'hash',
      algorithm: 'sha512',
    })

    // RSASSA-PSS with omitted params -> defaults to SHA-1 -> sha256 per RFC 4055 & RFC 5929
    const pssDefault = buildSyntheticCert('1.2.840.113549.1.1.10')
    assert.deepEqual(parseCertSignatureHashAlgorithm(pssDefault), {
      kind: 'hash',
      algorithm: 'sha256',
    })

    // RSASSA-PSS with empty RSASSA-PSS-params SEQUENCE -> defaults to SHA-1 -> sha256
    const pssEmptySeq = buildSyntheticCert(
      '1.2.840.113549.1.1.10',
      derTlv(0x30, new Uint8Array(0)),
    )
    assert.deepEqual(parseCertSignatureHashAlgorithm(pssEmptySeq), {
      kind: 'hash',
      algorithm: 'sha256',
    })
  })

  it('returns unsupported / undefined for Ed25519 and rejects malformed DER with 1004', () => {
    const ed25519 = buildSyntheticCert('1.3.101.112')
    assert.deepEqual(parseCertSignatureHashAlgorithm(ed25519), {
      kind: 'unsupported',
      oid: '1.3.101.112',
    })
    assert.equal(computeTlsServerEndPoint(ed25519), undefined)

    // Truncated DER
    assert.throws(() => parseCertSignatureHashAlgorithm(ed25519.subarray(0, 10)), isAuthError)
    // Empty DER
    assert.throws(() => parseCertSignatureHashAlgorithm(new Uint8Array(0)), isAuthError)
    // Indefinite length (0x80)
    assert.throws(
      () => parseCertSignatureHashAlgorithm(new Uint8Array([0x30, 0x80, 0x00, 0x00])),
      isAuthError,
    )
    // Non-SEQUENCE outer tag
    assert.throws(
      () => parseCertSignatureHashAlgorithm(new Uint8Array([0x31, 0x02, 0x05, 0x00])),
      isAuthError,
    )
  })
})

describe('ScramClientSession (RFC 5802 / RFC 7677)', () => {
  it('matches the official RFC 7677 section 3 SCRAM-SHA-256 test vector', () => {
    const session = new ScramClientSession({
      username: 'user',
      password: 'pencil',
      serverMechanisms: ['SCRAM-SHA-256'],
      tlsActive: false,
      tlsServerEndPoint: undefined,
      channelBinding: 'prefer',
      clientNonceOverride: 'rOprNGfwEbeRWgbNEkqO',
    })

    assert.equal(session.mechanism, 'SCRAM-SHA-256')
    assert.equal(session.verified, false)

    const clientFirst = decodeUtf8(session.clientFirstMessage())
    assert.equal(clientFirst, 'n,,n=user,r=rOprNGfwEbeRWgbNEkqO')

    const serverFirst =
      'r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096'
    const clientFinal = decodeUtf8(session.processServerFirst(utf8(serverFirst)))
    assert.equal(
      clientFinal,
      'c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=',
    )

    // Still unverified until verifyServerFinal succeeds
    assert.equal(session.verified, false)

    session.verifyServerFinal(utf8('v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4='))
    assert.equal(session.verified, true)
  })

  it('escapes comma and equals in SCRAM usernames', () => {
    const session = new ScramClientSession({
      username: 'a,b=c',
      password: 'pw',
      serverMechanisms: ['SCRAM-SHA-256'],
      tlsActive: false,
      tlsServerEndPoint: undefined,
      channelBinding: 'disable',
      clientNonceOverride: 'nonce123',
    })
    assert.equal(
      decodeUtf8(session.clientFirstMessage()),
      'n,,n=a=2Cb=3Dc,r=nonce123',
    )
  })

  it('negotiates SCRAM-SHA-256-PLUS with p=tls-server-end-point,, and bound cert hash', () => {
    const certHash = sha256(utf8('mock-cert-der'))
    const session = new ScramClientSession({
      username: 'alice',
      password: 'secret',
      serverMechanisms: ['SCRAM-SHA-256', 'SCRAM-SHA-256-PLUS'],
      tlsActive: true,
      tlsServerEndPoint: certHash,
      channelBinding: 'prefer',
      clientNonceOverride: 'clientNonceA',
    })

    assert.equal(session.mechanism, 'SCRAM-SHA-256-PLUS')
    const clientFirst = decodeUtf8(session.clientFirstMessage())
    assert.equal(clientFirst, 'p=tls-server-end-point,,n=alice,r=clientNonceA')

    const serverFirst = 'r=clientNonceAServerPart,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096'
    const clientFinal = decodeUtf8(session.processServerFirst(utf8(serverFirst)))

    const expectedCbind = new Uint8Array(
      utf8('p=tls-server-end-point,,').length + certHash.length,
    )
    expectedCbind.set(utf8('p=tls-server-end-point,,'), 0)
    expectedCbind.set(certHash, utf8('p=tls-server-end-point,,').length)
    assert.ok(clientFinal.startsWith(`c=${toBase64(expectedCbind)},r=clientNonceAServerPart,p=`))
  })

  it('sends MITM downgrade header y,, when TLS cert hash exists but server omits -PLUS', () => {
    const certHash = sha256(utf8('mock-cert-der'))
    const session = new ScramClientSession({
      username: 'alice',
      password: 'secret',
      serverMechanisms: ['SCRAM-SHA-256'],
      tlsActive: true,
      tlsServerEndPoint: certHash,
      channelBinding: 'prefer',
      clientNonceOverride: 'clientNonceB',
    })

    assert.equal(session.mechanism, 'SCRAM-SHA-256')
    const clientFirst = decodeUtf8(session.clientFirstMessage())
    assert.equal(clientFirst, 'y,,n=alice,r=clientNonceB')

    const serverFirst = 'r=clientNonceBServerPart,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096'
    const clientFinal = decodeUtf8(session.processServerFirst(utf8(serverFirst)))
    assert.ok(clientFinal.startsWith(`c=${toBase64(utf8('y,,'))},r=clientNonceBServerPart,p=`))
  })

  it('enforces channelBinding=require failure when -PLUS or cert hash is unavailable', () => {
    const certHash = sha256(utf8('mock-cert-der'))

    // Server does not offer -PLUS
    assert.throws(
      () =>
        new ScramClientSession({
          username: 'alice',
          password: 'secret',
          serverMechanisms: ['SCRAM-SHA-256'],
          tlsActive: true,
          tlsServerEndPoint: certHash,
          channelBinding: 'require',
        }),
      isAuthError,
    )

    // Ed25519 cert (tlsServerEndPoint === undefined)
    assert.throws(
      () =>
        new ScramClientSession({
          username: 'alice',
          password: 'secret',
          serverMechanisms: ['SCRAM-SHA-256', 'SCRAM-SHA-256-PLUS'],
          tlsActive: true,
          tlsServerEndPoint: undefined,
          channelBinding: 'require',
        }),
      isAuthError,
    )

    // Cleartext connection
    assert.throws(
      () =>
        new ScramClientSession({
          username: 'alice',
          password: 'secret',
          serverMechanisms: ['SCRAM-SHA-256', 'SCRAM-SHA-256-PLUS'],
          tlsActive: false,
          tlsServerEndPoint: certHash,
          channelBinding: 'require',
        }),
      isAuthError,
    )
  })

  it('rejects bad server nonces, mandatory m= extensions, out-of-range iterations, and wrong server signatures', () => {
    const makeSession = (): ScramClientSession => {
      const s = new ScramClientSession({
        username: 'user',
        password: 'pencil',
        serverMechanisms: ['SCRAM-SHA-256'],
        tlsActive: false,
        tlsServerEndPoint: undefined,
        channelBinding: 'disable',
        clientNonceOverride: 'rOprNGfwEbeRWgbNEkqO',
      })
      s.clientFirstMessage()
      return s
    }

    // Server nonce does not start with client nonce
    assert.throws(
      () =>
        makeSession().processServerFirst(
          utf8('r=wrongPrefix12345,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096'),
        ),
      isAuthError,
    )

    // Server nonce did not extend client nonce
    assert.throws(
      () =>
        makeSession().processServerFirst(
          utf8('r=rOprNGfwEbeRWgbNEkqO,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096'),
        ),
      isAuthError,
    )

    // Mandatory m= extension
    assert.throws(
      () =>
        makeSession().processServerFirst(
          utf8('m=mandatory,r=rOprNGfwEbeRWgbNEkqOext,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096'),
        ),
      isAuthError,
    )

    // Iteration count below floor (< 4096)
    assert.throws(
      () =>
        makeSession().processServerFirst(
          utf8(
            `r=rOprNGfwEbeRWgbNEkqOext,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=${SCRAM_MIN_ITERATIONS - 1}`,
          ),
        ),
      isAuthError,
    )

    // Iteration count above cap (> 1_000_000)
    assert.throws(
      () =>
        makeSession().processServerFirst(
          utf8(
            `r=rOprNGfwEbeRWgbNEkqOext,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=${SCRAM_MAX_ITERATIONS + 1}`,
          ),
        ),
      isAuthError,
    )

    // Wrong v= signature keeps verified === false
    const badSigSession = makeSession()
    badSigSession.processServerFirst(
      utf8(
        'r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096',
      ),
    )
    assert.throws(
      () => badSigSession.verifyServerFinal(utf8('v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')),
      isAuthError,
    )
    assert.equal(badSigSession.verified, false)

    // Server e= error
    const errSession = makeSession()
    errSession.processServerFirst(
      utf8(
        'r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096',
      ),
    )
    assert.throws(
      () => errSession.verifyServerFinal(utf8('e=invalid-proof')),
      isAuthError,
    )
    assert.equal(errSession.verified, false)
  })
})

describe('computeMd5PasswordResponse', () => {
  it('matches PostgreSQL two-stage MD5 auth response and rejects invalid salt lengths', () => {
    const salt = new Uint8Array([0x01, 0x02, 0x03, 0x04])
    const inner = createHash('md5').update('secretpostgres').digest('hex')
    const expected = `md5${createHash('md5').update(inner).update(salt).digest('hex')}`

    const actual = computeMd5PasswordResponse('postgres', 'secret', salt)
    assert.equal(actual, expected)
    assert.equal(actual.length, 35)
    assert.ok(actual.startsWith('md5'))

    assert.throws(
      () => computeMd5PasswordResponse('postgres', 'secret', new Uint8Array([1, 2, 3])),
      isAuthError,
    )
  })
})
