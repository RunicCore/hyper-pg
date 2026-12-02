import { Buffer } from '#buffer'
import { isIP, connect as netConnect, type Socket } from '#net'
import { connect as tlsConnect, type PeerCertificate, type TLSSocket } from '#tls'
import type { PgHostEndpoint, SslConfig, SslTlsOptions } from '../config.ts'
import {
  PG_ERR_CONNECT_FAILED,
  PG_ERR_CONNECT_TIMEOUT,
  PG_ERR_QUERY_CANCELED,
  PG_ERR_TLS_FAILED,
  PgError,
  pgConnectionError,
  pgDatabaseError,
  pgTimeoutError,
} from '../errors.ts'
import { WireDecoder } from '../wire/decoder.ts'
import { encodeSSLRequest } from '../wire/encoder.ts'
import { computeTlsServerEndPoint } from './x509.ts'

export interface ConnectedTransport {
  readonly socket: Socket
  readonly tls: TLSSocket | undefined
  readonly tlsActive: boolean
  readonly tlsServerEndPoint: Uint8Array | undefined
  readonly resolvedAddress: string | undefined
  readonly resolvedPort: number | undefined
  readonly unixPath: string | undefined
}

interface DirectTlsConnectOptions {
  host: string
  port: number
  servername?: string
  ca?: string
  cert?: string
  key?: string
  ALPNProtocols?: readonly string[]
  rejectUnauthorized?: boolean
  checkServerIdentity?: (hostname: string, cert: PeerCertificate) => Error | undefined
}

interface UpgradeTlsConnectOptions {
  socket: Socket
  servername?: string
  ca?: string
  cert?: string
  key?: string
  rejectUnauthorized?: boolean
  checkServerIdentity?: (hostname: string, cert: PeerCertificate) => Error | undefined
}

function formatEndpoint(endpoint: PgHostEndpoint): string {
  if (endpoint.kind === 'unix') {
    return endpoint.path
  }
  return `${endpoint.host}:${endpoint.port}`
}

function toError(err: unknown): Error {
  if (err instanceof Error) return err
  if (typeof err === 'string') return new Error(err)
  if (typeof err === 'number' || typeof err === 'boolean' || typeof err === 'bigint') return new Error(`${err}`)
  return new Error('Unknown TLS error')
}

function wrapConnectError(err: unknown, code: number, label: string, endpoint: string): PgError {
  if (err instanceof PgError) {
    return err
  }
  const cause = toError(err)
  return pgConnectionError(code, `${label}: ${cause.message}`, endpoint, { cause })
}

function extractTlsServerEndPoint(tlsSocket: TLSSocket): Uint8Array | undefined {
  const peerCert = tlsSocket.getPeerCertificate()
  const raw = peerCert.raw
  if (raw === undefined || raw.length === 0) {
    return undefined
  }
  return computeTlsServerEndPoint(raw)
}

function applyCommonTlsOptions(
  target: DirectTlsConnectOptions | UpgradeTlsConnectOptions,
  mode: 'prefer' | 'require' | 'verify-ca' | 'verify-full',
  opts: SslTlsOptions,
  defaultHost: string,
): void {
  if (opts.servername !== undefined && opts.servername.length > 0) {
    target.servername = opts.servername
  } else if (defaultHost.length > 0 && isIP(defaultHost) === 0) {
    target.servername = defaultHost
  }
  if (opts.ca !== undefined) {
    target.ca = opts.ca
  }
  if (opts.cert !== undefined) {
    target.cert = opts.cert
  }
  if (opts.key !== undefined) {
    target.key = opts.key
  }

  if (mode === 'prefer' || mode === 'require') {
    target.rejectUnauthorized = false
  } else if (mode === 'verify-ca') {
    target.rejectUnauthorized = true
    target.checkServerIdentity = () => undefined
  } else {
    // 'verify-full': verify CA chain AND hostname via default checkServerIdentity
    target.rejectUnauthorized = true
  }
}

function createDeadline(
  connectTimeoutMs: number,
  signal: AbortSignal | undefined,
  onTimeout: () => void,
  onAbort: () => void,
): { readonly clear: () => void } {
  let timer: ReturnType<typeof setTimeout> | undefined = undefined
  if (connectTimeoutMs > 0) {
    timer = setTimeout(onTimeout, connectTimeoutMs)
  }
  let abortListener: (() => void) | undefined = undefined
  if (signal !== undefined) {
    abortListener = onAbort
    signal.addEventListener('abort', abortListener, { once: true })
  }
  return {
    clear(): void {
      if (timer !== undefined) {
        clearTimeout(timer)
        timer = undefined
      }
      if (signal !== undefined && abortListener !== undefined) {
        signal.removeEventListener('abort', abortListener)
        abortListener = undefined
      }
    },
  }
}

function connectPlainSocket(
  endpoint: PgHostEndpoint,
  connectTimeoutMs: number,
  signal: AbortSignal | undefined,
): Promise<Socket> {
  const epLabel = formatEndpoint(endpoint)
  return new Promise<Socket>((resolve, reject) => {
    if (signal !== undefined && signal.aborted) {
      reject(
        pgTimeoutError(
          PG_ERR_QUERY_CANCELED,
          `Connection to ${epLabel} was aborted before connecting`,
          0,
        ),
      )
      return
    }

    let settled = false
    let socket: Socket
    try {
      socket =
        endpoint.kind === 'unix'
          ? netConnect({ path: endpoint.path })
          : netConnect({ host: endpoint.host, port: endpoint.port, noDelay: true })
    } catch (err) {
      reject(wrapConnectError(err, PG_ERR_CONNECT_FAILED, `Failed to connect to ${epLabel}`, epLabel))
      return
    }

    const cleanup = (): void => {
      deadline.clear()
      socket.off('connect', onConnect)
      socket.off('error', onError)
      socket.off('close', onClose)
    }

    const fail = (err: PgError): void => {
      if (settled) return
      settled = true
      cleanup()
      socket.destroy()
      reject(err)
    }

    const onConnect = (): void => {
      if (settled) return
      settled = true
      cleanup()
      resolve(socket)
    }

    const onError = (err: Error): void => {
      fail(wrapConnectError(err, PG_ERR_CONNECT_FAILED, `Failed to connect to ${epLabel}`, epLabel))
    }

    const onClose = (): void => {
      fail(
        pgConnectionError(
          PG_ERR_CONNECT_FAILED,
          `Socket closed before connecting to ${epLabel}`,
          epLabel,
        ),
      )
    }

    const deadline = createDeadline(
      connectTimeoutMs,
      signal,
      () => {
        fail(
          pgTimeoutError(
            PG_ERR_CONNECT_TIMEOUT,
            `Connection to ${epLabel} timed out after ${connectTimeoutMs}ms`,
            connectTimeoutMs,
          ),
        )
      },
      () => {
        fail(
          pgTimeoutError(
            PG_ERR_QUERY_CANCELED,
            `Connection to ${epLabel} was aborted`,
            0,
          ),
        )
      },
    )

    socket.once('connect', onConnect)
    socket.once('error', onError)
    socket.once('close', onClose)
  })
}

function negotiateSslRequest(
  socket: Socket,
  epLabel: string,
  connectTimeoutMs: number,
  signal: AbortSignal | undefined,
): Promise<boolean> {
  return new Promise<boolean>((resolve, reject) => {
    if (signal !== undefined && signal.aborted) {
      socket.destroy()
      reject(
        pgTimeoutError(
          PG_ERR_QUERY_CANCELED,
          `TLS negotiation with ${epLabel} was aborted`,
          0,
        ),
      )
      return
    }

    let settled = false
    const decoder = new WireDecoder()

    const cleanup = (): void => {
      deadline.clear()
      socket.off('data', onData)
      socket.off('error', onError)
      socket.off('end', onEnd)
      socket.off('close', onClose)
    }

    const fail = (err: PgError): void => {
      if (settled) return
      settled = true
      cleanup()
      socket.destroy()
      reject(err)
    }

    const onData = (chunk: Buffer | string): void => {
      if (settled) return
      try {
        const bytes = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk
        decoder.push(bytes)
        const res = decoder.readSslResponse()
        if (res === null) {
          return
        }
        if (res.kind === 'ssl') {
          settled = true
          cleanup()
          resolve(res.accepted)
          return
        }
        if (res.message.kind === 'ErrorResponse') {
          fail(pgDatabaseError(res.message.fields))
          return
        }
        fail(
          pgConnectionError(
            PG_ERR_TLS_FAILED,
            `Unexpected server message during SSLRequest negotiation: ${res.message.kind}`,
            epLabel,
          ),
        )
      } catch (err) {
        fail(
          wrapConnectError(
            err,
            PG_ERR_TLS_FAILED,
            `SSLRequest negotiation failed for ${epLabel}`,
            epLabel,
          ),
        )
      }
    }

    const onError = (err: Error): void => {
      fail(
        wrapConnectError(
          err,
          PG_ERR_TLS_FAILED,
          `SSLRequest negotiation error for ${epLabel}`,
          epLabel,
        ),
      )
    }

    const onEnd = (): void => {
      fail(
        pgConnectionError(
          PG_ERR_TLS_FAILED,
          `Server closed connection during SSLRequest negotiation (${epLabel})`,
          epLabel,
        ),
      )
    }

    const onClose = (): void => {
      fail(
        pgConnectionError(
          PG_ERR_TLS_FAILED,
          `Connection closed during SSLRequest negotiation (${epLabel})`,
          epLabel,
        ),
      )
    }

    const deadline = createDeadline(
      connectTimeoutMs,
      signal,
      () => {
        fail(
          pgTimeoutError(
            PG_ERR_CONNECT_TIMEOUT,
            `TLS negotiation with ${epLabel} timed out after ${connectTimeoutMs}ms`,
            connectTimeoutMs,
          ),
        )
      },
      () => {
        fail(
          pgTimeoutError(
            PG_ERR_QUERY_CANCELED,
            `TLS negotiation with ${epLabel} was aborted`,
            0,
          ),
        )
      },
    )

    socket.on('data', onData)
    socket.once('error', onError)
    socket.once('end', onEnd)
    socket.once('close', onClose)

    socket.write(encodeSSLRequest(), undefined, (writeErr?: Error | null) => {
      if (writeErr !== undefined && writeErr !== null) {
        fail(
          wrapConnectError(
            writeErr,
            PG_ERR_TLS_FAILED,
            `Failed to write SSLRequest to ${epLabel}`,
            epLabel,
          ),
        )
      }
    })
  })
}

function awaitSecureConnect(
  tlsSocket: TLSSocket,
  epLabel: string,
  requireAlpnPostgresql: boolean,
  connectTimeoutMs: number,
  signal: AbortSignal | undefined,
): Promise<ConnectedTransport> {
  return new Promise<ConnectedTransport>((resolve, reject) => {
    if (signal !== undefined && signal.aborted) {
      tlsSocket.destroy()
      reject(
        pgTimeoutError(
          PG_ERR_QUERY_CANCELED,
          `TLS handshake with ${epLabel} was aborted`,
          0,
        ),
      )
      return
    }

    let settled = false

    const cleanup = (): void => {
      deadline.clear()
      tlsSocket.off('secureConnect', onSecureConnect)
      tlsSocket.off('error', onError)
      tlsSocket.off('close', onClose)
    }

    const fail = (err: PgError): void => {
      if (settled) return
      settled = true
      cleanup()
      tlsSocket.destroy()
      reject(err)
    }

    const onSecureConnect = (): void => {
      if (settled) return
      if (requireAlpnPostgresql && tlsSocket.alpnProtocol !== 'postgresql') {
        fail(
          pgConnectionError(
            PG_ERR_TLS_FAILED,
            `Direct TLS ALPN mismatch for ${epLabel}: expected 'postgresql', got '${typeof tlsSocket.alpnProtocol === 'string' ? tlsSocket.alpnProtocol : 'none'}'`,
            epLabel,
          ),
        )
        return
      }

      let tlsServerEndPoint: Uint8Array | undefined = undefined
      try {
        tlsServerEndPoint = extractTlsServerEndPoint(tlsSocket)
      } catch (err) {
        fail(
          wrapConnectError(
            err,
            PG_ERR_TLS_FAILED,
            `Failed to parse peer TLS certificate for ${epLabel}`,
            epLabel,
          ),
        )
        return
      }

      settled = true
      cleanup()
      resolve({
        socket: tlsSocket,
        tls: tlsSocket,
        tlsActive: true,
        tlsServerEndPoint,
        resolvedAddress: tlsSocket.remoteAddress,
        resolvedPort: tlsSocket.remotePort,
        unixPath: undefined,
      })
    }

    const onError = (err: Error): void => {
      fail(
        wrapConnectError(
          err,
          PG_ERR_TLS_FAILED,
          `TLS handshake failed for ${epLabel}`,
          epLabel,
        ),
      )
    }

    const onClose = (): void => {
      fail(
        pgConnectionError(
          PG_ERR_TLS_FAILED,
          `TLS socket closed before handshake completed (${epLabel})`,
          epLabel,
        ),
      )
    }

    const deadline = createDeadline(
      connectTimeoutMs,
      signal,
      () => {
        fail(
          pgTimeoutError(
            PG_ERR_CONNECT_TIMEOUT,
            `TLS handshake with ${epLabel} timed out after ${connectTimeoutMs}ms`,
            connectTimeoutMs,
          ),
        )
      },
      () => {
        fail(
          pgTimeoutError(
            PG_ERR_QUERY_CANCELED,
            `TLS handshake with ${epLabel} was aborted`,
            0,
          ),
        )
      },
    )

    tlsSocket.once('secureConnect', onSecureConnect)
    tlsSocket.once('error', onError)
    tlsSocket.once('close', onClose)
  })
}

export async function openTransport(
  endpoint: PgHostEndpoint,
  ssl: SslConfig,
  connectTimeoutMs: number,
  signal?: AbortSignal | undefined,
): Promise<ConnectedTransport> {
  const epLabel = formatEndpoint(endpoint)

  if (endpoint.kind === 'unix') {
    if (
      ssl.mode === 'require' ||
      ssl.mode === 'verify-ca' ||
      ssl.mode === 'verify-full'
    ) {
      throw pgConnectionError(
        PG_ERR_TLS_FAILED,
        `TLS mode '${ssl.mode}' is not supported over Unix domain sockets`,
        endpoint.path,
      )
    }
    const socket = await connectPlainSocket(endpoint, connectTimeoutMs, signal)
    return {
      socket,
      tls: undefined,
      tlsActive: false,
      tlsServerEndPoint: undefined,
      resolvedAddress: undefined,
      resolvedPort: undefined,
      unixPath: endpoint.path,
    }
  }

  // TCP cleartext when SSL is disabled
  if (ssl.mode === 'disable') {
    const socket = await connectPlainSocket(endpoint, connectTimeoutMs, signal)
    return {
      socket,
      tls: undefined,
      tlsActive: false,
      tlsServerEndPoint: undefined,
      resolvedAddress: socket.remoteAddress,
      resolvedPort: socket.remotePort,
      unixPath: undefined,
    }
  }

  // PG 17 Direct ALPN TLS
  if (ssl.negotiation === 'direct') {
    if (signal !== undefined && signal.aborted) {
      throw pgTimeoutError(
        PG_ERR_QUERY_CANCELED,
        `Connection to ${epLabel} was aborted before connecting`,
        0,
      )
    }
    const opts: DirectTlsConnectOptions = {
      host: endpoint.host,
      port: endpoint.port,
      ALPNProtocols: ['postgresql'],
    }
    applyCommonTlsOptions(opts, ssl.mode, ssl, endpoint.host)

    let tlsSocket: TLSSocket
    try {
      tlsSocket = tlsConnect(opts)
      tlsSocket.setNoDelay(true)
    } catch (err) {
      throw wrapConnectError(
        err,
        PG_ERR_TLS_FAILED,
        `Failed to initiate direct TLS connection to ${epLabel}`,
        epLabel,
      )
    }
    return awaitSecureConnect(tlsSocket, epLabel, true, connectTimeoutMs, signal)
  }

  // Standard PostgreSQL STARTTLS ('postgres' negotiation)
  const plainSocket = await connectPlainSocket(endpoint, connectTimeoutMs, signal)
  const accepted = await negotiateSslRequest(
    plainSocket,
    epLabel,
    connectTimeoutMs,
    signal,
  )

  if (!accepted) {
    if (ssl.mode === 'prefer') {
      return {
        socket: plainSocket,
        tls: undefined,
        tlsActive: false,
        tlsServerEndPoint: undefined,
        resolvedAddress: plainSocket.remoteAddress,
        resolvedPort: plainSocket.remotePort,
        unixPath: undefined,
      }
    }
    plainSocket.destroy()
    throw pgConnectionError(
      PG_ERR_TLS_FAILED,
      `Server declined TLS (SSLRequest returned 'N') while ssl.mode='${ssl.mode}'`,
      epLabel,
    )
  }

  const upgradeOpts: UpgradeTlsConnectOptions = {
    socket: plainSocket,
  }
  applyCommonTlsOptions(upgradeOpts, ssl.mode, ssl, endpoint.host)

  let tlsSocket: TLSSocket
  try {
    tlsSocket = tlsConnect(upgradeOpts)
  } catch (err) {
    plainSocket.destroy()
    throw wrapConnectError(
      err,
      PG_ERR_TLS_FAILED,
      `Failed to upgrade socket to TLS for ${epLabel}`,
      epLabel,
    )
  }

  return awaitSecureConnect(tlsSocket, epLabel, false, connectTimeoutMs, signal)
}
