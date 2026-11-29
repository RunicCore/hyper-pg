import { PG_ERR_AUTH_FAILED, pgConnectionError } from '../errors.ts'

function isPrintableAsciiOnly(input: string): boolean {
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i)
    if (ch < 0x20 || ch > 0x7e) {
      return false
    }
  }
  return true
}

// RFC 3454 Table B.1: Commonly mapped to nothing
function isMappedToNothing(cp: number): boolean {
  if (cp === 0x00ad || cp === 0x034f || cp === 0x1806 || cp === 0x2060 || cp === 0xfeff) {
    return true
  }
  if (cp >= 0x180b && cp <= 0x180d) return true
  if (cp >= 0x200b && cp <= 0x200d) return true
  if (cp >= 0xfe00 && cp <= 0xfe0f) return true
  return false
}

// RFC 3454 Table C.1.2: Non-ASCII space characters
function isNonAsciiSpace(cp: number): boolean {
  if (
    cp === 0x00a0 ||
    cp === 0x1680 ||
    cp === 0x202f ||
    cp === 0x205f ||
    cp === 0x3000
  ) {
    return true
  }
  return cp >= 0x2000 && cp <= 0x200b
}

// RFC 3454 Tables C.1.2, C.2.1, C.2.2, C.3, C.4, C.5, C.6, C.7, C.8, C.9
function isProhibitedCodePoint(cp: number, allowUnassigned: boolean): boolean {
  // C.1.2 Non-ASCII spaces
  if (isNonAsciiSpace(cp)) return true

  // C.2.1 ASCII control characters
  if (cp <= 0x001f || cp === 0x007f) return true

  // C.2.2 Non-ASCII control characters
  if (cp >= 0x0080 && cp <= 0x009f) return true
  if (
    cp === 0x06dd ||
    cp === 0x070f ||
    cp === 0x180e ||
    cp === 0x200c ||
    cp === 0x200d ||
    cp === 0x2028 ||
    cp === 0x2029 ||
    cp === 0xfeff
  ) {
    return true
  }
  if (cp >= 0x2060 && cp <= 0x2063) return true
  if (cp >= 0x206a && cp <= 0x206f) return true
  if (cp >= 0xfff9 && cp <= 0xfffc) return true
  if (cp >= 0x1d173 && cp <= 0x1d17a) return true

  // C.3 Private use
  if (cp >= 0xe000 && cp <= 0xf8ff) return true
  if (cp >= 0xf0000 && cp <= 0xffffd) return true
  if (cp >= 0x100000 && cp <= 0x10fffd) return true

  // C.4 Non-character code points
  if (cp >= 0xfdd0 && cp <= 0xfdef) return true
  const low16 = cp & 0xffff
  if (low16 === 0xfffe || low16 === 0xffff) return true

  // C.5 Surrogate codes
  if (cp >= 0xd800 && cp <= 0xdfff) return true

  // C.6 Inappropriate for plain text
  if (cp >= 0xfff9 && cp <= 0xfffd) return true

  // C.7 Inappropriate for canonical representation
  if (cp >= 0x2ff0 && cp <= 0x2ffb) return true

  // C.8 Change display properties or deprecated
  if (cp === 0x0340 || cp === 0x0341 || cp === 0x200e || cp === 0x200f) return true
  if (cp >= 0x202a && cp <= 0x202e) return true

  // C.9 Tagging characters
  if (cp === 0xe0001 || (cp >= 0xe0020 && cp <= 0xe007f)) return true

  // A.1 Unassigned code points (minimal guard for clearly unassigned planes when !allowUnassigned)
  if (!allowUnassigned && cp >= 0x40000 && cp <= 0xdffff) {
    return true
  }

  return false
}

// RFC 3454 Table D.1: Characters with bidirectional property "R" or "AL"
function isRandALCat(cp: number): boolean {
  if (cp === 0x05be || cp === 0x05c0 || cp === 0x05c3 || cp === 0x200f) return true
  if (cp >= 0x05d0 && cp <= 0x05ea) return true
  if (cp >= 0x05f0 && cp <= 0x05f4) return true
  if (cp === 0x061b || cp === 0x061f) return true
  if (cp >= 0x0621 && cp <= 0x063a) return true
  if (cp >= 0x0640 && cp <= 0x064a) return true
  if (cp >= 0x066d && cp <= 0x066f) return true
  if (cp >= 0x0671 && cp <= 0x06d5) return true
  if (cp === 0x06dd || cp === 0x06e5 || cp === 0x06e6) return true
  if (cp >= 0x06fa && cp <= 0x06fe) return true
  if (cp === 0x0700 || cp === 0x070d || cp === 0x0710) return true
  if (cp >= 0x0701 && cp <= 0x070c) return true
  if (cp >= 0x0712 && cp <= 0x072c) return true
  if (cp >= 0x0780 && cp <= 0x07a5) return true
  if (cp === 0x07b1) return true
  if (cp === 0xfb1d || (cp >= 0xfb1f && cp <= 0xfb28)) return true
  if (cp >= 0xfb2a && cp <= 0xfb36) return true
  if (cp >= 0xfb38 && cp <= 0xfb3c) return true
  if (cp === 0xfb3e || cp === 0xfb40 || cp === 0xfb41) return true
  if (cp === 0xfb43 || cp === 0xfb44 || (cp >= 0xfb46 && cp <= 0xfbb1)) return true
  if (cp >= 0xfbd3 && cp <= 0xfd3d) return true
  if (cp >= 0xfd50 && cp <= 0xfd8f) return true
  if (cp >= 0xfd92 && cp <= 0xfdc7) return true
  if (cp >= 0xfdf0 && cp <= 0xfdfc) return true
  if (cp >= 0xfe70 && cp <= 0xfe74) return true
  if (cp >= 0xfe76 && cp <= 0xfefc) return true
  return false
}

// RFC 3454 Table D.2: Characters with bidirectional property "L"
function isLCat(cp: number): boolean {
  if ((cp >= 0x0041 && cp <= 0x005a) || (cp >= 0x0061 && cp <= 0x007a)) return true
  if (cp === 0x00aa || cp === 0x00b5 || cp === 0x00ba) return true
  if (cp >= 0x00c0 && cp <= 0x00d6) return true
  if (cp >= 0x00d8 && cp <= 0x00f6) return true
  if (cp >= 0x00f8 && cp <= 0x0220) return true
  if (cp >= 0x0222 && cp <= 0x0233) return true
  if (cp >= 0x0250 && cp <= 0x02ad) return true
  if (cp >= 0x02b0 && cp <= 0x02b8) return true
  if (cp >= 0x02bb && cp <= 0x02c1) return true
  if (cp >= 0x02d0 && cp <= 0x02d1) return true
  if (cp >= 0x02e0 && cp <= 0x02e4) return true
  if (cp === 0x02ee || cp === 0x037a || cp === 0x0386) return true
  if (cp >= 0x0388 && cp <= 0x038a) return true
  if (cp === 0x038c || (cp >= 0x038e && cp <= 0x03a1)) return true
  if (cp >= 0x03a3 && cp <= 0x03ce) return true
  if (cp >= 0x03d0 && cp <= 0x03f5) return true
  if (cp >= 0x0400 && cp <= 0x0482) return true
  if (cp >= 0x048a && cp <= 0x04ce) return true
  if (cp >= 0x04d0 && cp <= 0x04f5) return true
  if (cp >= 0x04f8 && cp <= 0x04f9) return true
  if (cp >= 0x0500 && cp <= 0x050f) return true
  if (cp >= 0x0531 && cp <= 0x0556) return true
  if (cp >= 0x0559 && cp <= 0x055f) return true
  if (cp >= 0x0561 && cp <= 0x0587) return true
  if (cp === 0x0589) return true
  if (cp >= 0x0903 && cp <= 0x1fff) return true
  if (cp === 0x200e || cp === 0x2102 || cp === 0x2107) return true
  if (cp >= 0x210a && cp <= 0x2113) return true
  if (cp === 0x2115 || (cp >= 0x2119 && cp <= 0x211d)) return true
  if (cp === 0x2124 || cp === 0x2126 || cp === 0x2128) return true
  if (cp >= 0x212a && cp <= 0x212d) return true
  if (cp >= 0x212f && cp <= 0x2131) return true
  if (cp >= 0x2133 && cp <= 0x2139) return true
  if (cp >= 0x2160 && cp <= 0x2183) return true
  if (cp >= 0x3041 && cp <= 0x3096) return true
  if (cp >= 0x30a1 && cp <= 0x30fa) return true
  if (cp >= 0x3105 && cp <= 0x312c) return true
  if (cp >= 0x3400 && cp <= 0x4db5) return true
  if (cp >= 0x4e00 && cp <= 0x9fa5) return true
  if (cp >= 0xac00 && cp <= 0xd7a3) return true
  if (cp >= 0xf900 && cp <= 0xfa2d) return true
  if (cp >= 0xfb00 && cp <= 0xfb06) return true
  if (cp >= 0xfb13 && cp <= 0xfb17) return true
  if (cp >= 0xff21 && cp <= 0xff3a) return true
  if (cp >= 0xff41 && cp <= 0xff5a) return true
  if (cp >= 0xff66 && cp <= 0xffbe) return true
  return false
}

function composeLatinPair(base: number, mark: number): number {
  switch (mark) {
    case 0x0300:
      switch (base) {
        case 0x41: return 0xc0
        case 0x45: return 0xc8
        case 0x49: return 0xcc
        case 0x4f: return 0xd2
        case 0x55: return 0xd9
        case 0x61: return 0xe0
        case 0x65: return 0xe8
        case 0x69: return 0xec
        case 0x6f: return 0xf2
        case 0x75: return 0xf9
        default: return -1
      }
    case 0x0301:
      switch (base) {
        case 0x41: return 0xc1
        case 0x45: return 0xc9
        case 0x49: return 0xcd
        case 0x4f: return 0xd3
        case 0x55: return 0xda
        case 0x59: return 0xdd
        case 0x61: return 0xe1
        case 0x65: return 0xe9
        case 0x69: return 0xed
        case 0x6f: return 0xf3
        case 0x75: return 0xfa
        case 0x79: return 0xfd
        default: return -1
      }
    case 0x0302:
      switch (base) {
        case 0x41: return 0xc2
        case 0x45: return 0xca
        case 0x49: return 0xce
        case 0x4f: return 0xd4
        case 0x55: return 0xdb
        case 0x61: return 0xe2
        case 0x65: return 0xea
        case 0x69: return 0xee
        case 0x6f: return 0xf4
        case 0x75: return 0xfb
        default: return -1
      }
    case 0x0303:
      switch (base) {
        case 0x41: return 0xc3
        case 0x4e: return 0xd1
        case 0x4f: return 0xd5
        case 0x61: return 0xe3
        case 0x6e: return 0xf1
        case 0x6f: return 0xf5
        default: return -1
      }
    case 0x0308:
      switch (base) {
        case 0x41: return 0xc4
        case 0x45: return 0xcb
        case 0x49: return 0xcf
        case 0x4f: return 0xd6
        case 0x55: return 0xdc
        case 0x61: return 0xe4
        case 0x65: return 0xeb
        case 0x69: return 0xef
        case 0x6f: return 0xf6
        case 0x75: return 0xfc
        case 0x79: return 0xff
        default: return -1
      }
    case 0x030a:
      return base === 0x41 ? 0xc5 : base === 0x61 ? 0xe5 : -1
    case 0x0327:
      return base === 0x43 ? 0xc7 : base === 0x63 ? 0xe7 : -1
    default:
      return -1
  }
}

function canonicalComposeNfkd(nfkd: string): string {
  const cps: number[] = []
  let idx = 0
  while (idx < nfkd.length) {
    const cp = nfkd.codePointAt(idx)
    if (cp === undefined) {
      break
    }
    idx += cp > 0xffff ? 2 : 1
    if (cps.length > 0) {
      const prev = cps[cps.length - 1]
      if (prev !== undefined) {
        // Algorithmic Hangul L+V and LV+T composition (Unicode §3.12)
        if (prev >= 0x1100 && prev <= 0x1112 && cp >= 0x1161 && cp <= 0x1175) {
          cps[cps.length - 1] = 0xac00 + ((prev - 0x1100) * 21 + (cp - 0x1161)) * 28
          continue
        }
        if (prev >= 0xac00 && prev <= 0xd7a3 && (prev - 0xac00) % 28 === 0 && cp >= 0x11a8 && cp <= 0x11c2) {
          cps[cps.length - 1] = prev + (cp - 0x11a7)
          continue
        }
        const composed = composeLatinPair(prev, cp)
        if (composed >= 0) {
          cps[cps.length - 1] = composed
          continue
        }
      }
    }
    cps.push(cp)
  }
  let out = ''
  for (let i = 0; i < cps.length; i += 1) {
    const cp = cps[i]
    if (cp !== undefined) {
      out += String.fromCodePoint(cp)
    }
  }
  return out
}

export function saslPrep(input: string, allowUnassigned = false): string {
  if (isPrintableAsciiOnly(input)) {
    return input
  }

  let mapped = ''
  let i = 0
  while (i < input.length) {
    const cp = input.codePointAt(i)
    if (cp === undefined) {
      break
    }
    const step = cp > 0xffff ? 2 : 1

    // Reject lone surrogates before NFKC normalization
    if (cp >= 0xd800 && cp <= 0xdfff) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        `Prohibited surrogate code point U+${cp.toString(16).toUpperCase()} in SASLprep input`,
      )
    }

    if (isMappedToNothing(cp)) {
      // Strip RFC 3454 Table B.1 code points
    } else if (isNonAsciiSpace(cp)) {
      mapped += ' '
    } else {
      mapped += String.fromCodePoint(cp)
    }
    i += step
  }

  // HyperTS String.normalize supports NFD/NFKD natively; compose NFKD into NFKC in pure TS.
  const normalized = canonicalComposeNfkd(mapped.normalize('NFKD'))

  let hasRandALCat = false
  let hasLCat = false
  let firstIsRandALCat = false
  let lastIsRandALCat = false
  let isFirst = true

  let pos = 0
  while (pos < normalized.length) {
    const cp = normalized.codePointAt(pos)
    if (cp === undefined) {
      break
    }
    const step = cp > 0xffff ? 2 : 1

    if (isProhibitedCodePoint(cp, allowUnassigned)) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        `Prohibited code point U+${cp.toString(16).toUpperCase()} in SASLprep output`,
      )
    }

    const randAl = isRandALCat(cp)
    if (randAl) {
      hasRandALCat = true
      if (isFirst) {
        firstIsRandALCat = true
      }
    } else if (isLCat(cp)) {
      hasLCat = true
    }

    lastIsRandALCat = randAl
    isFirst = false
    pos += step
  }

  if (hasRandALCat) {
    if (hasLCat) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        'SASLprep bidi error: string contains both RandALCat and LCat characters',
      )
    }
    if (!firstIsRandALCat || !lastIsRandALCat) {
      throw pgConnectionError(
        PG_ERR_AUTH_FAILED,
        'SASLprep bidi error: string containing RandALCat must start and end with RandALCat',
      )
    }
  }

  return normalized
}
