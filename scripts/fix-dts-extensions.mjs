#!/usr/bin/env node
// Character-level lexical scanner that rewrites relative `.ts` module specifiers
// to `.js` in emitted `dist/**/*.d.ts` declaration files (skipping `.map` files).
// Zero dependencies, zero regular expressions.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'

function isWhitespace(code) {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12 || code === 11
}

function isIdentStart(code) {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95 ||
    code === 36
  )
}

function isIdentContinue(code) {
  return isIdentStart(code) || (code >= 48 && code <= 57)
}

function rewriteRelativeTsSpecifier(spec) {
  if (
    (spec.startsWith('./') || spec.startsWith('../')) &&
    spec.endsWith('.ts') &&
    !spec.endsWith('.d.ts')
  ) {
    return `${spec.slice(0, spec.length - 3)}.js`
  }
  return spec
}

export function rewriteDtsSpecifiers(source) {
  const len = source.length
  const chunks = []
  let copyFrom = 0
  let i = 0
  let expectSpecifier = 'none'
  let prevNonWs = 0

  while (i < len) {
    const ch = source.charCodeAt(i)

    // Whitespace
    if (isWhitespace(ch)) {
      i += 1
      continue
    }

    // Line comment: // ... \n
    if (ch === 47 && i + 1 < len && source.charCodeAt(i + 1) === 47) {
      i += 2
      while (i < len && source.charCodeAt(i) !== 10) {
        i += 1
      }
      continue
    }

    // Block comment: /* ... */
    if (ch === 47 && i + 1 < len && source.charCodeAt(i + 1) === 42) {
      i += 2
      while (i + 1 < len) {
        if (source.charCodeAt(i) === 42 && source.charCodeAt(i + 1) === 47) {
          i += 2
          break
        }
        i += 1
      }
      if (i >= len - 1 && !(source.charCodeAt(i - 2) === 42 && source.charCodeAt(i - 1) === 47)) {
        i = len
      }
      continue
    }

    // String literal: '...' or "..."
    if (ch === 39 || ch === 34) {
      const quote = ch
      const strStart = i
      i += 1
      while (i < len) {
        const sc = source.charCodeAt(i)
        if (sc === 92) {
          i += 2
          continue
        }
        if (sc === quote) {
          i += 1
          break
        }
        i += 1
      }
      const strEnd = i
      if (expectSpecifier !== 'none' && strEnd >= strStart + 2 && source.charCodeAt(strEnd - 1) === quote) {
        const inner = source.slice(strStart + 1, strEnd - 1)
        const rewritten = rewriteRelativeTsSpecifier(inner)
        if (rewritten !== inner) {
          chunks.push(source.slice(copyFrom, strStart + 1), rewritten)
          copyFrom = strEnd - 1
        }
      }
      expectSpecifier = 'none'
      prevNonWs = quote
      continue
    }

    // Template literal: `...` (skip raw contents safely)
    if (ch === 96) {
      i += 1
      while (i < len) {
        const tc = source.charCodeAt(i)
        if (tc === 92) {
          i += 2
          continue
        }
        if (tc === 96) {
          i += 1
          break
        }
        i += 1
      }
      expectSpecifier = 'none'
      prevNonWs = 96
      continue
    }

    // Identifier / keyword
    if (isIdentStart(ch)) {
      const idStart = i
      i += 1
      while (i < len && isIdentContinue(source.charCodeAt(i))) {
        i += 1
      }
      const ident = source.slice(idStart, i)
      if (prevNonWs !== 46) {
        if (ident === 'from') {
          expectSpecifier = 'after-from'
        } else if (ident === 'import') {
          expectSpecifier = 'after-import'
        } else {
          expectSpecifier = 'none'
        }
      } else {
        expectSpecifier = 'none'
      }
      prevNonWs = source.charCodeAt(i - 1)
      continue
    }

    // Punctuation
    if (expectSpecifier === 'after-import' && ch === 40) {
      // '(' after import -> import('...')
      expectSpecifier = 'after-import-paren'
    } else {
      expectSpecifier = 'none'
    }
    prevNonWs = ch
    i += 1
  }

  if (chunks.length === 0) {
    return source
  }
  chunks.push(source.slice(copyFrom))
  return chunks.join('')
}

function walkDtsFiles(dir, out) {
  const entries = readdirSync(dir, { withFileTypes: true })
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]
    if (entry === undefined) continue
    const full = join(dir, entry.name)
    if (entry.isDirectory()) {
      walkDtsFiles(full, out)
    } else if (entry.isFile() && entry.name.endsWith('.d.ts')) {
      out.push(full)
    }
  }
}

const distDir = resolve(process.cwd(), 'dist')
const dtsFiles = []
walkDtsFiles(distDir, dtsFiles)

for (let i = 0; i < dtsFiles.length; i++) {
  const file = dtsFiles[i]
  if (file === undefined) continue
  const before = readFileSync(file, 'utf8')
  const after = rewriteDtsSpecifiers(before)
  if (after !== before) {
    writeFileSync(file, after, 'utf8')
  }
}
