// Instance-owned LRU prepared statement cache with monotonic statement naming.
// Zero module-level heap state.

import type { PreparedStatementsConfig } from '../config.ts'
import type { TypeCodec, TypeRegistry } from '../types/registry.ts'
import type { PgFieldDescription, PgFormatCode } from '../wire/messages.ts'

export interface CachedStatement {
  readonly name: string
  readonly sql: string
  readonly paramKey: string
  readonly paramOids: readonly number[]
  readonly fields: readonly PgFieldDescription[]
  resultFormats: readonly PgFormatCode[]
  columnCodecs: readonly (TypeCodec | undefined)[]
  registryVersion: number
}

export function buildStatementCacheKey(sql: string, inferredOids: readonly number[]): string {
  return `${sql.length}:${sql}:${inferredOids.join(',')}`
}

export function computeResultFormats(
  fields: readonly PgFieldDescription[],
  registry: TypeRegistry,
): readonly PgFormatCode[] {
  const formats: PgFormatCode[] = []
  for (let i = 0; i < fields.length; i++) {
    const field = fields[i]
    if (field === undefined) continue
    formats.push(registry.hasBinaryDecoder(field.typeOid) ? 1 : 0)
  }
  return formats
}

export function refreshCachedStatementCodecs(
  entry: CachedStatement,
  registry: TypeRegistry,
): void {
  if (entry.registryVersion !== registry.version) {
    entry.resultFormats = computeResultFormats(entry.fields, registry)
    entry.columnCodecs = registry.resolveColumnCodecs(entry.fields)
    entry.registryVersion = registry.version
  }
}

export class PreparedStatementCache {
  private readonly config: PreparedStatementsConfig
  private readonly entries = new Map<string, CachedStatement>()
  private seq = 0

  constructor(config: PreparedStatementsConfig) {
    this.config = config
  }

  get enabled(): boolean {
    return this.config.kind === 'lru'
  }

  get max(): number {
    return this.config.kind === 'lru' ? this.config.max : 0
  }

  get size(): number {
    return this.entries.size
  }

  nextStatementName(): string {
    this.seq += 1
    return `_hpg_${this.seq}`
  }

  get(key: string): CachedStatement | undefined {
    if (this.config.kind !== 'lru') {
      return undefined
    }
    const existing = this.entries.get(key)
    if (existing === undefined) {
      return undefined
    }
    // Promote hit to MRU
    this.entries.delete(key)
    this.entries.set(key, existing)
    return existing
  }

  put(entry: CachedStatement): CachedStatement | undefined {
    if (this.config.kind !== 'lru') {
      return undefined
    }
    if (this.entries.has(entry.paramKey)) {
      this.entries.delete(entry.paramKey)
    }
    this.entries.set(entry.paramKey, entry)
    if (this.entries.size > this.config.max) {
      const oldest = this.entries.keys().next()
      if (!oldest.done) {
        const evicted = this.entries.get(oldest.value)
        this.entries.delete(oldest.value)
        return evicted
      }
    }
    return undefined
  }

  deleteByKey(key: string): CachedStatement | undefined {
    const existing = this.entries.get(key)
    if (existing !== undefined) {
      this.entries.delete(key)
    }
    return existing
  }

  clear(): void {
    this.entries.clear()
  }
}
