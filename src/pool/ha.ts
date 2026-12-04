// Libpq 6-mode Multi-Host HA selector (targetSessionAttrs) for PgPool.
// Zero module-level heap state; strict TypeScript compatible with HyperTS and Node 24+.

import { PgClient } from '../client/client.ts'
import type {
  PgHostEndpoint,
  ResolvedClientConfig,
  TargetSessionAttrs,
} from '../config.ts'
import {
  PG_ERR_NO_MATCHING_HOST,
  PG_ERR_QUERY_CANCELED,
  pgConnectionError,
  pgTimeoutError,
  unknownToError,
} from '../errors.ts'
import type { TypeRegistry } from '../types/registry.ts'

export type HostConnector = (
  config: ResolvedClientConfig,
  endpointIndex: number,
  signal?: AbortSignal,
  registry?: TypeRegistry,
) => Promise<PgClient>

function defaultHostConnector(
  config: ResolvedClientConfig,
  endpointIndex: number,
  signal?: AbortSignal,
  registry?: TypeRegistry,
): Promise<PgClient> {
  return PgClient.connect(config, endpointIndex, signal, registry)
}

function formatEndpoint(ep: PgHostEndpoint): string {
  return ep.kind === 'tcp' ? `${ep.host}:${ep.port}` : ep.path
}

function formatEndpointList(hosts: readonly PgHostEndpoint[]): string {
  let out = ''
  for (let i = 0; i < hosts.length; i++) {
    const ep = hosts[i]
    if (ep === undefined) continue
    if (out.length > 0) {
      out += ','
    }
    out += formatEndpoint(ep)
  }
  return out
}

async function safeCloseClient(client: PgClient): Promise<void> {
  try {
    await client.close()
  } catch {
    client.destroy()
  }
}

export async function verifySessionAttrs(
  client: PgClient,
  required: Exclude<TargetSessionAttrs, 'any' | 'prefer-standby'>,
  signal?: AbortSignal,
): Promise<boolean> {
  if (signal !== undefined && signal.aborted) {
    throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Session verification canceled by AbortSignal', 0)
  }

  const inHotStandby = client.getParameterStatus('in_hot_standby')
  const defaultRo = client.getParameterStatus('default_transaction_read_only')

  switch (required) {
    case 'read-write': {
      // Per libpq fe-connect.c: a hot standby is never read-write even when
      // default_transaction_read_only is 'off'.
      if (inHotStandby === 'on' || defaultRo === 'on') return false
      if (defaultRo === 'off' && inHotStandby === 'off') return true
      const res =
        signal !== undefined
          ? await client.query('SHOW transaction_read_only', [], { rowMode: 'array', signal })
          : await client.query('SHOW transaction_read_only', [], { rowMode: 'array' })
      return res.rawRows[0]?.[0] === 'off'
    }
    case 'read-only': {
      if (inHotStandby === 'on' || defaultRo === 'on') return true
      if (defaultRo === 'off' && inHotStandby === 'off') return false
      const res =
        signal !== undefined
          ? await client.query('SHOW transaction_read_only', [], { rowMode: 'array', signal })
          : await client.query('SHOW transaction_read_only', [], { rowMode: 'array' })
      return res.rawRows[0]?.[0] === 'on'
    }
    case 'primary': {
      // Fast path (PG 14+): ParameterStatus('in_hot_standby')
      if (inHotStandby === 'off') return true
      if (inHotStandby === 'on') return false
      const res =
        signal !== undefined
          ? await client.query('SELECT pg_is_in_recovery()', [], { rowMode: 'array', signal })
          : await client.query('SELECT pg_is_in_recovery()', [], { rowMode: 'array' })
      return res.rawRows[0]?.[0] === false
    }
    case 'standby': {
      if (inHotStandby === 'on') return true
      if (inHotStandby === 'off') return false
      const res =
        signal !== undefined
          ? await client.query('SELECT pg_is_in_recovery()', [], { rowMode: 'array', signal })
          : await client.query('SELECT pg_is_in_recovery()', [], { rowMode: 'array' })
      return res.rawRows[0]?.[0] === true
    }
  }
}

async function tryHostsPass(
  config: ResolvedClientConfig,
  required: 'any' | Exclude<TargetSessionAttrs, 'any' | 'prefer-standby'>,
  connectHost: HostConnector,
  signal: AbortSignal | undefined,
  registry: TypeRegistry | undefined,
  lastErr: { value: Error | undefined },
): Promise<PgClient | undefined> {
  for (let i = 0; i < config.hosts.length; i++) {
    if (signal !== undefined && signal.aborted) {
      throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Connection canceled by AbortSignal', 0)
    }

    let client: PgClient | undefined = undefined
    try {
      client = await connectHost(config, i, signal, registry)
      if (signal !== undefined && signal.aborted) {
        await safeCloseClient(client)
        throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Connection canceled by AbortSignal', 0)
      }
      if (required === 'any') {
        return client
      }
      const matched = await verifySessionAttrs(client, required, signal)
      if (matched) {
        return client
      }
      await safeCloseClient(client)
    } catch (err) {
      if (client !== undefined) {
        await safeCloseClient(client)
      }
      if (signal !== undefined && signal.aborted) {
        throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Connection canceled by AbortSignal', 0)
      }
      lastErr.value = unknownToError(err)
    }
  }
  return undefined
}

export async function connectWithHa(
  config: ResolvedClientConfig,
  signal?: AbortSignal,
  connector?: HostConnector,
  registry?: TypeRegistry,
): Promise<PgClient> {
  if (signal !== undefined && signal.aborted) {
    throw pgTimeoutError(PG_ERR_QUERY_CANCELED, 'Connection canceled by AbortSignal', 0)
  }

  const connectHost: HostConnector =
    connector !== undefined ? connector : defaultHostConnector
  const lastErr: { value: Error | undefined } = { value: undefined }
  const mode = config.targetSessionAttrs

  if (mode === 'prefer-standby') {
    const standby = await tryHostsPass(config, 'standby', connectHost, signal, registry, lastErr)
    if (standby !== undefined) {
      return standby
    }
    const fallback = await tryHostsPass(config, 'any', connectHost, signal, registry, lastErr)
    if (fallback !== undefined) {
      return fallback
    }
  } else {
    const matched = await tryHostsPass(config, mode, connectHost, signal, registry, lastErr)
    if (matched !== undefined) {
      return matched
    }
  }

  const endpoints = formatEndpointList(config.hosts)
  throw pgConnectionError(
    PG_ERR_NO_MATCHING_HOST,
    `No PostgreSQL host matched targetSessionAttrs='${mode}'${lastErr.value !== undefined ? `: ${lastErr.value.message}` : ''}`,
    endpoints.length > 0 ? endpoints : undefined,
    lastErr.value !== undefined ? { cause: lastErr.value } : undefined,
  )
}
