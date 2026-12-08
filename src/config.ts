import { Buffer } from '#buffer'
import {
  PG_ERR_INVALID_CONFIG,
  PG_ERR_TLS_FAILED,
  pgConnectionError,
} from './errors.ts'
import { validateNoNul } from './ident.ts'

export type SslNegotiation = 'postgres' | 'direct'

export interface SslTlsOptions {
  readonly negotiation?: SslNegotiation | undefined
  readonly ca?: string | undefined
  readonly cert?: string | undefined
  readonly key?: string | undefined
  readonly servername?: string | undefined
}

export type SslConfig =
  | { readonly mode: 'disable' }
  | ({ readonly mode: 'prefer' } & SslTlsOptions)
  | ({ readonly mode: 'require' } & SslTlsOptions)
  | ({ readonly mode: 'verify-ca' } & SslTlsOptions)
  | ({ readonly mode: 'verify-full' } & SslTlsOptions)

export type ChannelBindingMode = 'disable' | 'prefer' | 'require'

export type PreparedStatementsConfig =
  | { readonly kind: 'lru'; readonly max: number }
  | { readonly kind: 'unnamed' }

export type TargetSessionAttrs =
  | 'any'
  | 'read-write'
  | 'read-only'
  | 'primary'
  | 'standby'
  | 'prefer-standby'

export type ResetOnRelease = 'none' | 'discard-all' | 'reset-all'

export type TimestamptzMode = 'date' | 'micros' | 'string'

export type PgHostEndpoint =
  | { readonly kind: 'tcp'; readonly host: string; readonly port: number }
  | { readonly kind: 'unix'; readonly path: string }

export interface ParsedConnectionUrl {
  readonly hosts: readonly PgHostEndpoint[]
  readonly user: string | undefined
  readonly password: string | undefined
  readonly database: string | undefined
  readonly ssl: SslConfig | undefined
  readonly channelBinding: ChannelBindingMode | undefined
  readonly targetSessionAttrs: TargetSessionAttrs | undefined
  readonly applicationName: string | undefined
  readonly connectTimeoutMs: number | undefined
  readonly options: string | undefined
}

export interface PgClientConfig {
  readonly url?: string | undefined
  readonly host?: string | undefined
  readonly port?: number | undefined
  readonly hosts?: readonly PgHostEndpoint[] | undefined
  readonly user?: string | undefined
  readonly password?: string | undefined
  readonly database?: string | undefined
  readonly ssl?: SslConfig | undefined
  readonly channelBinding?: ChannelBindingMode | undefined
  readonly targetSessionAttrs?: TargetSessionAttrs | undefined
  readonly applicationName?: string | undefined
  readonly options?: string | undefined
  readonly connectTimeoutMs?: number | undefined
  readonly queryTimeoutMs?: number | undefined
  readonly cancelGraceMs?: number | undefined
  readonly maxMessageBytes?: number | undefined
  readonly preparedStatements?: PreparedStatementsConfig | undefined
  readonly allowCleartextOverPlaintext?: boolean | undefined
  readonly int8AsNumber?: boolean | undefined
  readonly timestamptzMode?: TimestamptzMode | undefined
}

export interface PgPoolConfig extends PgClientConfig {
  readonly min?: number | undefined
  readonly max?: number | undefined
  readonly idleTimeoutMs?: number | undefined
  readonly maxLifetimeMs?: number | undefined
  readonly acquireTimeoutMs?: number | undefined
  readonly resetOnRelease?: ResetOnRelease | undefined
  readonly pgbouncerMode?: boolean | undefined
}

export interface ResolvedClientConfig {
  readonly hosts: readonly PgHostEndpoint[]
  readonly user: string
  readonly password: string | undefined
  readonly database: string
  readonly ssl: SslConfig
  readonly channelBinding: ChannelBindingMode
  readonly targetSessionAttrs: TargetSessionAttrs
  readonly applicationName: string | undefined
  readonly options: string | undefined
  readonly connectTimeoutMs: number
  readonly queryTimeoutMs: number
  readonly cancelGraceMs: number
  readonly maxMessageBytes: number
  readonly preparedStatements: PreparedStatementsConfig
  readonly allowCleartextOverPlaintext: boolean
  readonly int8AsNumber: boolean
  readonly timestamptzMode: TimestamptzMode
}

export interface ResolvedPoolConfig extends ResolvedClientConfig {
  readonly min: number
  readonly max: number
  readonly idleTimeoutMs: number
  readonly maxLifetimeMs: number
  readonly acquireTimeoutMs: number
  readonly resetOnRelease: ResetOnRelease
  readonly pgbouncerMode: boolean
}

const DEFAULT_HOST = '127.0.0.1'
const DEFAULT_PORT = 5432
const DEFAULT_USER = 'postgres'
const DEFAULT_CONNECT_TIMEOUT_MS = 10_000
const DEFAULT_QUERY_TIMEOUT_MS = 0
const DEFAULT_CANCEL_GRACE_MS = 2_000
const DEFAULT_MAX_MESSAGE_BYTES = 512 * 1024 * 1024
const DEFAULT_LRU_MAX = 512
const DEFAULT_POOL_MIN = 0
const DEFAULT_POOL_MAX = 10
const DEFAULT_IDLE_TIMEOUT_MS = 30_000
const DEFAULT_MAX_LIFETIME_MS = 3_600_000
const DEFAULT_ACQUIRE_TIMEOUT_MS = 5_000

function asciiLower(input: string): string {
  let out = ''
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i)
    if (ch >= 65 && ch <= 90) {
      out += String.fromCharCode(ch + 32)
    } else {
      out += input.charAt(i)
    }
  }
  return out
}

function hexDigitValue(code: number): number {
  if (code >= 48 && code <= 57) return code - 48
  if (code >= 65 && code <= 70) return code - 55
  if (code >= 97 && code <= 102) return code - 87
  return -1
}

function percentDecode(raw: string, label: string): string {
  if (raw.indexOf('%') === -1) {
    return raw
  }
  const bytes: number[] = []
  let i = 0
  while (i < raw.length) {
    const ch = raw.charCodeAt(i)
    if (ch === 37) {
      if (i + 2 >= raw.length) {
        throw pgConnectionError(
          PG_ERR_INVALID_CONFIG,
          `Malformed percent-encoding in connection URL ${label}`,
        )
      }
      const hi = hexDigitValue(raw.charCodeAt(i + 1))
      const lo = hexDigitValue(raw.charCodeAt(i + 2))
      if (hi < 0 || lo < 0) {
        throw pgConnectionError(
          PG_ERR_INVALID_CONFIG,
          `Invalid hex escape in connection URL ${label}`,
        )
      }
      bytes.push((hi << 4) | lo)
      i += 3
    } else if (ch < 128) {
      bytes.push(ch)
      i += 1
    } else {
      // Preserve surrogate pairs when encoding non-ASCII characters to UTF-8
      let end = i + 1
      if (ch >= 0xd800 && ch <= 0xdbff && end < raw.length) {
        const next = raw.charCodeAt(end)
        if (next >= 0xdc00 && next <= 0xdfff) {
          end += 1
        }
      }
      const encoded = Buffer.from(raw.slice(i, end), 'utf8')
      for (let j = 0; j < encoded.length; j++) {
        const b = encoded[j]
        if (b !== undefined) bytes.push(b)
      }
      i = end
    }
  }
  return Buffer.from(bytes).toString('utf8')
}

function parsePortString(raw: string): number {
  if (raw.length === 0) {
    throw pgConnectionError(PG_ERR_INVALID_CONFIG, 'Port must not be empty')
  }
  let value = 0
  for (let i = 0; i < raw.length; i++) {
    const ch = raw.charCodeAt(i)
    if (ch < 48 || ch > 57) {
      throw pgConnectionError(PG_ERR_INVALID_CONFIG, `Invalid port value: ${raw}`)
    }
    value = value * 10 + (ch - 48)
    if (value > 65535) {
      throw pgConnectionError(PG_ERR_INVALID_CONFIG, `Port out of range: ${raw}`)
    }
  }
  if (value < 1 || value > 65535) {
    throw pgConnectionError(PG_ERR_INVALID_CONFIG, `Port out of range: ${raw}`)
  }
  return value
}

function validatePort(port: number): void {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw pgConnectionError(PG_ERR_INVALID_CONFIG, `Invalid port: ${port}`)
  }
}

function parseNonNegativeInt(raw: string, label: string): number {
  if (raw.length === 0) {
    throw pgConnectionError(PG_ERR_INVALID_CONFIG, `Invalid ${label}: empty value`)
  }
  let value = 0
  for (let i = 0; i < raw.length; i++) {
    const ch = raw.charCodeAt(i)
    if (ch < 48 || ch > 57) {
      throw pgConnectionError(PG_ERR_INVALID_CONFIG, `Invalid ${label}: ${raw}`)
    }
    value = value * 10 + (ch - 48)
    if (!Number.isSafeInteger(value)) {
      throw pgConnectionError(PG_ERR_INVALID_CONFIG, `Invalid ${label}: ${raw}`)
    }
  }
  return value
}

function splitCommaRespectingBrackets(input: string): string[] {
  const parts: string[] = []
  let start = 0
  let inBrackets = false
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i)
    if (ch === 91) {
      inBrackets = true
    } else if (ch === 93) {
      inBrackets = false
    } else if (ch === 44 && !inBrackets) {
      parts.push(input.slice(start, i))
      start = i + 1
    }
  }
  parts.push(input.slice(start))
  return parts
}

function parseAuthorityHostEntry(entry: string): PgHostEndpoint {
  if (entry.length === 0) {
    return { kind: 'tcp', host: DEFAULT_HOST, port: DEFAULT_PORT }
  }
  if (entry.charCodeAt(0) === 91) {
    // IPv6 literal: [addr] or [addr]:port
    const closeIdx = entry.indexOf(']')
    if (closeIdx === -1) {
      throw pgConnectionError(PG_ERR_INVALID_CONFIG, `Unterminated IPv6 host literal: ${entry}`)
    }
    const host = percentDecode(entry.slice(1, closeIdx), 'host')
    if (host.length === 0) {
      throw pgConnectionError(PG_ERR_INVALID_CONFIG, 'Empty IPv6 host literal')
    }
    const rest = entry.slice(closeIdx + 1)
    let port = DEFAULT_PORT
    if (rest.length > 0) {
      if (rest.charCodeAt(0) !== 58) {
        throw pgConnectionError(PG_ERR_INVALID_CONFIG, `Invalid host authority syntax: ${entry}`)
      }
      const portStr = rest.slice(1)
      if (portStr.length > 0) {
        port = parsePortString(portStr)
      }
    }
    return { kind: 'tcp', host, port }
  }

  const colonIdx = entry.lastIndexOf(':')
  let rawHost = entry
  let port = DEFAULT_PORT
  if (colonIdx !== -1) {
    rawHost = entry.slice(0, colonIdx)
    const rawPort = entry.slice(colonIdx + 1)
    if (rawPort.length > 0) {
      port = parsePortString(rawPort)
    }
  }
  const decodedHost = percentDecode(rawHost, 'host')
  if (decodedHost.startsWith('/')) {
    return { kind: 'unix', path: decodedHost }
  }
  return {
    kind: 'tcp',
    host: decodedHost.length > 0 ? decodedHost : DEFAULT_HOST,
    port,
  }
}

function buildSslConfig(
  mode: 'disable' | 'prefer' | 'require' | 'verify-ca' | 'verify-full' | undefined,
  negotiation: SslNegotiation | undefined,
): SslConfig | undefined {
  if (mode === undefined && negotiation === undefined) {
    return undefined
  }
  const resolvedMode = mode === undefined ? 'prefer' : mode
  if (resolvedMode === 'disable') {
    return { mode: 'disable' }
  }
  if (negotiation === undefined) {
    return { mode: resolvedMode }
  }
  return { mode: resolvedMode, negotiation }
}

export function parseConnectionUrl(rawUrl: string): ParsedConnectionUrl {
  const schemeSep = rawUrl.indexOf('://')
  if (schemeSep === -1) {
    throw pgConnectionError(
      PG_ERR_INVALID_CONFIG,
      'Connection URL must begin with postgres:// or postgresql://',
    )
  }
  const scheme = asciiLower(rawUrl.slice(0, schemeSep))
  if (scheme !== 'postgres' && scheme !== 'postgresql') {
    throw pgConnectionError(
      PG_ERR_INVALID_CONFIG,
      `Unsupported connection URL scheme: ${rawUrl.slice(0, schemeSep)}`,
    )
  }

  const afterScheme = schemeSep + 3
  const queryIdx = rawUrl.indexOf('?', afterScheme)
  const beforeQueryEnd = queryIdx === -1 ? rawUrl.length : queryIdx
  const slashIdx = rawUrl.indexOf('/', afterScheme)
  const authorityEnd =
    slashIdx !== -1 && slashIdx < beforeQueryEnd ? slashIdx : beforeQueryEnd

  const authority = rawUrl.slice(afterScheme, authorityEnd)
  const pathPart =
    slashIdx !== -1 && slashIdx < beforeQueryEnd
      ? rawUrl.slice(slashIdx + 1, beforeQueryEnd)
      : ''
  const queryPart = queryIdx === -1 ? '' : rawUrl.slice(queryIdx + 1)

  let user: string | undefined = undefined
  let password: string | undefined = undefined
  let hostListStr = authority

  const atIdx = authority.lastIndexOf('@')
  if (atIdx !== -1) {
    const userInfo = authority.slice(0, atIdx)
    hostListStr = authority.slice(atIdx + 1)
    const colonIdx = userInfo.indexOf(':')
    if (colonIdx === -1) {
      if (userInfo.length > 0) {
        user = percentDecode(userInfo, 'user')
      }
    } else {
      const rawUser = userInfo.slice(0, colonIdx)
      const rawPass = userInfo.slice(colonIdx + 1)
      if (rawUser.length > 0) {
        user = percentDecode(rawUser, 'user')
      }
      password = percentDecode(rawPass, 'password')
    }
  }

  let hosts: PgHostEndpoint[] = []
  if (hostListStr.length > 0) {
    const rawEntries = splitCommaRespectingBrackets(hostListStr)
    for (let i = 0; i < rawEntries.length; i++) {
      const entry = rawEntries[i]
      if (entry !== undefined) {
        hosts.push(parseAuthorityHostEntry(entry))
      }
    }
  }

  let database: string | undefined =
    pathPart.length > 0 ? percentDecode(pathPart, 'database') : undefined

  let sslMode: 'disable' | 'prefer' | 'require' | 'verify-ca' | 'verify-full' | undefined =
    undefined
  let sslNegotiation: SslNegotiation | undefined = undefined
  let channelBinding: ChannelBindingMode | undefined = undefined
  let targetSessionAttrs: TargetSessionAttrs | undefined = undefined
  let applicationName: string | undefined = undefined
  let connectTimeoutMs: number | undefined = undefined
  let options: string | undefined = undefined
  let queryHostRaw: string | undefined = undefined
  let queryPortRaw: string | undefined = undefined

  if (queryPart.length > 0) {
    let pairStart = 0
    while (pairStart <= queryPart.length) {
      const ampIdx = queryPart.indexOf('&', pairStart)
      const pairEnd = ampIdx === -1 ? queryPart.length : ampIdx
      if (pairEnd > pairStart) {
        const pair = queryPart.slice(pairStart, pairEnd)
        const eqIdx = pair.indexOf('=')
        const rawKey = eqIdx === -1 ? pair : pair.slice(0, eqIdx)
        const rawVal = eqIdx === -1 ? '' : pair.slice(eqIdx + 1)
        const key = percentDecode(rawKey, 'query key')
        const val = percentDecode(rawVal, 'query value')

        switch (key) {
          case 'host':
            queryHostRaw = val
            break
          case 'port':
            queryPortRaw = val
            break
          case 'user':
            user = val
            break
          case 'password':
            password = val
            break
          case 'dbname':
            database = val
            break
          case 'sslmode':
            if (
              val === 'disable' ||
              val === 'prefer' ||
              val === 'require' ||
              val === 'verify-ca' ||
              val === 'verify-full'
            ) {
              sslMode = val
            } else {
              throw pgConnectionError(PG_ERR_INVALID_CONFIG, `Invalid sslmode: ${val}`)
            }
            break
          case 'sslnegotiation':
            if (val === 'postgres' || val === 'direct') {
              sslNegotiation = val
            } else {
              throw pgConnectionError(PG_ERR_INVALID_CONFIG, `Invalid sslnegotiation: ${val}`)
            }
            break
          case 'channel_binding':
            if (val === 'disable' || val === 'prefer' || val === 'require') {
              channelBinding = val
            } else {
              throw pgConnectionError(PG_ERR_INVALID_CONFIG, `Invalid channel_binding: ${val}`)
            }
            break
          case 'target_session_attrs':
            if (
              val === 'any' ||
              val === 'read-write' ||
              val === 'read-only' ||
              val === 'primary' ||
              val === 'standby' ||
              val === 'prefer-standby'
            ) {
              targetSessionAttrs = val
            } else {
              throw pgConnectionError(
                PG_ERR_INVALID_CONFIG,
                `Invalid target_session_attrs: ${val}`,
              )
            }
            break
          case 'application_name':
            applicationName = val
            break
          case 'connect_timeout': {
            const seconds = parseNonNegativeInt(val, 'connect_timeout')
            connectTimeoutMs = seconds * 1000
            break
          }
          case 'options':
            options = val
            break
          default:
            break
        }
      }
      if (ampIdx === -1) break
      pairStart = ampIdx + 1
    }
  }

  if (queryHostRaw !== undefined || queryPortRaw !== undefined) {
    let queryPorts: number[] | undefined = undefined
    if (queryPortRaw !== undefined && queryPortRaw.length > 0) {
      const rawPorts = splitCommaRespectingBrackets(queryPortRaw)
      queryPorts = []
      for (let i = 0; i < rawPorts.length; i++) {
        const rp = rawPorts[i]
        if (rp === undefined || rp.length === 0) {
          queryPorts.push(DEFAULT_PORT)
        } else {
          queryPorts.push(parsePortString(rp))
        }
      }
    }

    if (queryHostRaw !== undefined && queryHostRaw.length > 0) {
      const rawHosts = splitCommaRespectingBrackets(queryHostRaw)
      if (queryPorts !== undefined && queryPorts.length !== 1 && queryPorts.length !== rawHosts.length) {
        throw pgConnectionError(
          PG_ERR_INVALID_CONFIG,
          `Port count (${queryPorts.length}) does not match host count (${rawHosts.length})`,
        )
      }
      const nextHosts: PgHostEndpoint[] = []
      for (let i = 0; i < rawHosts.length; i++) {
        const h = rawHosts[i] ?? ''
        const p =
          queryPorts === undefined
            ? DEFAULT_PORT
            : queryPorts.length === 1
              ? (queryPorts[0] ?? DEFAULT_PORT)
              : (queryPorts[i] ?? DEFAULT_PORT)
        if (h.startsWith('/')) {
          nextHosts.push({ kind: 'unix', path: h })
        } else if (h.length > 0 && h.charCodeAt(0) === 91) {
          if (h.charCodeAt(h.length - 1) !== 93) {
            throw pgConnectionError(PG_ERR_INVALID_CONFIG, `Unterminated IPv6 host literal: ${h}`)
          }
          const inner = h.slice(1, h.length - 1)
          if (inner.length === 0) {
            throw pgConnectionError(PG_ERR_INVALID_CONFIG, 'Empty IPv6 host literal')
          }
          nextHosts.push({ kind: 'tcp', host: inner, port: p })
        } else {
          nextHosts.push({ kind: 'tcp', host: h.length > 0 ? h : DEFAULT_HOST, port: p })
        }
      }
      hosts = nextHosts
    } else if (queryPorts !== undefined) {
      if (hosts.length === 0) {
        const nextHosts: PgHostEndpoint[] = []
        for (let i = 0; i < queryPorts.length; i++) {
          nextHosts.push({ kind: 'tcp', host: DEFAULT_HOST, port: queryPorts[i] ?? DEFAULT_PORT })
        }
        hosts = nextHosts
      } else {
        if (queryPorts.length !== 1 && queryPorts.length !== hosts.length) {
          throw pgConnectionError(
            PG_ERR_INVALID_CONFIG,
            `Port count (${queryPorts.length}) does not match host count (${hosts.length})`,
          )
        }
        const nextHosts: PgHostEndpoint[] = []
        for (let i = 0; i < hosts.length; i++) {
          const ep = hosts[i]
          if (ep === undefined) continue
          if (ep.kind === 'unix') {
            nextHosts.push(ep)
          } else {
            const p =
              queryPorts.length === 1
                ? (queryPorts[0] ?? DEFAULT_PORT)
                : (queryPorts[i] ?? DEFAULT_PORT)
            nextHosts.push({ kind: 'tcp', host: ep.host, port: p })
          }
        }
        hosts = nextHosts
      }
    }
  }

  return {
    hosts,
    user,
    password,
    database,
    ssl: buildSslConfig(sslMode, sslNegotiation),
    channelBinding,
    targetSessionAttrs,
    applicationName,
    connectTimeoutMs,
    options,
  }
}

function validateNonNegativeFinite(value: number, label: string): void {
  if (!Number.isFinite(value) || value < 0) {
    throw pgConnectionError(PG_ERR_INVALID_CONFIG, `${label} must be a non-negative finite number`)
  }
}

export function resolveClientConfig(config: PgClientConfig): ResolvedClientConfig {
  const parsed = config.url !== undefined ? parseConnectionUrl(config.url) : undefined

  let hosts: PgHostEndpoint[]
  if (config.hosts !== undefined && config.hosts.length > 0) {
    hosts = []
    for (let i = 0; i < config.hosts.length; i++) {
      const ep = config.hosts[i]
      if (ep !== undefined) hosts.push(ep)
    }
  } else if (config.host !== undefined) {
    if (config.host.startsWith('/')) {
      hosts = [{ kind: 'unix', path: config.host }]
    } else {
      const port = config.port !== undefined ? config.port : DEFAULT_PORT
      validatePort(port)
      hosts = [{ kind: 'tcp', host: config.host, port }]
    }
  } else if (parsed !== undefined && parsed.hosts.length > 0) {
    if (config.port !== undefined) {
      validatePort(config.port)
      const overridePort = config.port
      hosts = []
      for (let i = 0; i < parsed.hosts.length; i++) {
        const ep = parsed.hosts[i]
        if (ep === undefined) continue
        if (ep.kind === 'unix') {
          hosts.push(ep)
        } else {
          hosts.push({ kind: 'tcp', host: ep.host, port: overridePort })
        }
      }
    } else {
      hosts = []
      for (let i = 0; i < parsed.hosts.length; i++) {
        const ep = parsed.hosts[i]
        if (ep !== undefined) hosts.push(ep)
      }
    }
  } else {
    const port = config.port !== undefined ? config.port : DEFAULT_PORT
    validatePort(port)
    hosts = [{ kind: 'tcp', host: DEFAULT_HOST, port }]
  }

  const ssl: SslConfig =
    config.ssl !== undefined
      ? config.ssl
      : parsed !== undefined && parsed.ssl !== undefined
        ? parsed.ssl
        : { mode: 'prefer' }

  const sslRequired =
    ssl.mode === 'require' || ssl.mode === 'verify-ca' || ssl.mode === 'verify-full'

  for (let i = 0; i < hosts.length; i++) {
    const ep = hosts[i]
    if (ep === undefined) continue
    if (ep.kind === 'tcp') {
      if (ep.host.length === 0) {
        throw pgConnectionError(PG_ERR_INVALID_CONFIG, 'Host must not be empty')
      }
      validateNoNul(ep.host, 'host')
      validatePort(ep.port)
    } else {
      if (ep.path.length === 0) {
        throw pgConnectionError(PG_ERR_INVALID_CONFIG, 'Unix socket path must not be empty')
      }
      validateNoNul(ep.path, 'unix socket path')
      if (sslRequired) {
        throw pgConnectionError(
          PG_ERR_TLS_FAILED,
          `TLS mode '${ssl.mode}' is not supported over Unix domain sockets`,
          ep.path,
        )
      }
    }
  }

  const user =
    config.user !== undefined
      ? config.user
      : parsed !== undefined && parsed.user !== undefined
        ? parsed.user
        : DEFAULT_USER
  const password =
    config.password !== undefined
      ? config.password
      : parsed !== undefined
        ? parsed.password
        : undefined
  const database =
    config.database !== undefined
      ? config.database
      : parsed !== undefined && parsed.database !== undefined
        ? parsed.database
        : user
  const applicationName =
    config.applicationName !== undefined
      ? config.applicationName
      : parsed !== undefined
        ? parsed.applicationName
        : undefined
  const options =
    config.options !== undefined
      ? config.options
      : parsed !== undefined
        ? parsed.options
        : undefined

  validateNoNul(user, 'user')
  validateNoNul(database, 'database')
  if (password !== undefined) validateNoNul(password, 'password')
  if (applicationName !== undefined) validateNoNul(applicationName, 'applicationName')
  if (options !== undefined) validateNoNul(options, 'options')

  const channelBinding: ChannelBindingMode =
    config.channelBinding !== undefined
      ? config.channelBinding
      : parsed !== undefined && parsed.channelBinding !== undefined
        ? parsed.channelBinding
        : 'prefer'

  const targetSessionAttrs: TargetSessionAttrs =
    config.targetSessionAttrs !== undefined
      ? config.targetSessionAttrs
      : parsed !== undefined && parsed.targetSessionAttrs !== undefined
        ? parsed.targetSessionAttrs
        : 'any'

  const connectTimeoutMs =
    config.connectTimeoutMs !== undefined
      ? config.connectTimeoutMs
      : parsed !== undefined && parsed.connectTimeoutMs !== undefined
        ? parsed.connectTimeoutMs
        : DEFAULT_CONNECT_TIMEOUT_MS
  const queryTimeoutMs =
    config.queryTimeoutMs !== undefined ? config.queryTimeoutMs : DEFAULT_QUERY_TIMEOUT_MS
  const cancelGraceMs =
    config.cancelGraceMs !== undefined ? config.cancelGraceMs : DEFAULT_CANCEL_GRACE_MS
  const maxMessageBytes =
    config.maxMessageBytes !== undefined ? config.maxMessageBytes : DEFAULT_MAX_MESSAGE_BYTES

  validateNonNegativeFinite(connectTimeoutMs, 'connectTimeoutMs')
  validateNonNegativeFinite(queryTimeoutMs, 'queryTimeoutMs')
  validateNonNegativeFinite(cancelGraceMs, 'cancelGraceMs')
  if (!Number.isInteger(maxMessageBytes) || maxMessageBytes < 4) {
    throw pgConnectionError(
      PG_ERR_INVALID_CONFIG,
      `maxMessageBytes must be an integer >= 4 (got ${maxMessageBytes})`,
    )
  }

  const preparedStatements: PreparedStatementsConfig =
    config.preparedStatements !== undefined
      ? config.preparedStatements
      : { kind: 'lru', max: DEFAULT_LRU_MAX }
  if (preparedStatements.kind === 'lru') {
    if (!Number.isInteger(preparedStatements.max) || preparedStatements.max < 1) {
      throw pgConnectionError(
        PG_ERR_INVALID_CONFIG,
        `preparedStatements.max must be an integer >= 1 (got ${preparedStatements.max})`,
      )
    }
  }

  const allowCleartextOverPlaintext =
    config.allowCleartextOverPlaintext !== undefined ? config.allowCleartextOverPlaintext : false
  const int8AsNumber = config.int8AsNumber !== undefined ? config.int8AsNumber : false
  const rawTimestamptzMode = config.timestamptzMode
  let timestamptzMode: TimestamptzMode
  if (rawTimestamptzMode === undefined) {
    timestamptzMode = 'date'
  } else if (
    rawTimestamptzMode === 'date' ||
    rawTimestamptzMode === 'micros' ||
    rawTimestamptzMode === 'string'
  ) {
    timestamptzMode = rawTimestamptzMode
  } else {
    throw pgConnectionError(
      PG_ERR_INVALID_CONFIG,
      `Invalid timestamptzMode: ${String(rawTimestamptzMode)} (expected 'date', 'micros', or 'string')`,
    )
  }

  return {
    hosts,
    user,
    password,
    database,
    ssl,
    channelBinding,
    targetSessionAttrs,
    applicationName,
    options,
    connectTimeoutMs,
    queryTimeoutMs,
    cancelGraceMs,
    maxMessageBytes,
    preparedStatements,
    allowCleartextOverPlaintext,
    int8AsNumber,
    timestamptzMode,
  }
}

export function resolvePoolConfig(config: PgPoolConfig): ResolvedPoolConfig {
  const pgbouncerMode = config.pgbouncerMode !== undefined ? config.pgbouncerMode : false
  const resetOnRelease: ResetOnRelease =
    config.resetOnRelease !== undefined ? config.resetOnRelease : 'none'

  if (pgbouncerMode) {
    if (config.preparedStatements !== undefined && config.preparedStatements.kind === 'lru') {
      throw pgConnectionError(
        PG_ERR_INVALID_CONFIG,
        'pgbouncerMode cannot be combined with preparedStatements.kind === "lru"',
      )
    }
    if (resetOnRelease === 'discard-all') {
      throw pgConnectionError(
        PG_ERR_INVALID_CONFIG,
        'pgbouncerMode cannot be combined with resetOnRelease === "discard-all"',
      )
    }
  }

  const clientInput: PgClientConfig =
    pgbouncerMode && config.preparedStatements === undefined
      ? { ...config, preparedStatements: { kind: 'unnamed' } }
      : config

  const client = resolveClientConfig(clientInput)

  const min = config.min !== undefined ? config.min : DEFAULT_POOL_MIN
  const max = config.max !== undefined ? config.max : DEFAULT_POOL_MAX
  if (!Number.isInteger(min) || !Number.isInteger(max) || min < 0 || max < 1 || min > max) {
    throw pgConnectionError(
      PG_ERR_INVALID_CONFIG,
      `Invalid pool bounds: min=${min}, max=${max} (requires 0 <= min <= max and max >= 1)`,
    )
  }

  const idleTimeoutMs =
    config.idleTimeoutMs !== undefined ? config.idleTimeoutMs : DEFAULT_IDLE_TIMEOUT_MS
  const maxLifetimeMs =
    config.maxLifetimeMs !== undefined ? config.maxLifetimeMs : DEFAULT_MAX_LIFETIME_MS
  const acquireTimeoutMs =
    config.acquireTimeoutMs !== undefined ? config.acquireTimeoutMs : DEFAULT_ACQUIRE_TIMEOUT_MS

  validateNonNegativeFinite(idleTimeoutMs, 'idleTimeoutMs')
  validateNonNegativeFinite(maxLifetimeMs, 'maxLifetimeMs')
  validateNonNegativeFinite(acquireTimeoutMs, 'acquireTimeoutMs')

  return {
    ...client,
    min,
    max,
    idleTimeoutMs,
    maxLifetimeMs,
    acquireTimeoutMs,
    resetOnRelease,
    pgbouncerMode,
  }
}
