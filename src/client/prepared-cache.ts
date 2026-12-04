// Instance-owned LRU prepared statement cache with monotonic statement naming.
// Zero module-level heap state.

import type { PreparedStatementsConfig } from '../config.ts'
import type { TypeCodec, TypeRegistry } from '../types/registry.ts'
import type { PgParam } from '../types/values.ts'
import type { PgFieldDescription, PgFormatCode } from '../wire/messages.ts'

export interface CachedStatement {
  readonly name: string
  readonly sql: string
  readonly paramKey: string
  readonly keyOids: readonly number[]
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
  private readonly bySqlFirst = new Map<string, CachedStatement>()
  private mruKey: string | undefined = undefined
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
    if (key !== this.mruKey) {
      this.entries.delete(key)
      this.entries.set(key, existing)
      this.mruKey = key
      this.bySqlFirst.set(existing.sql, existing)
    }
    return existing
  }

  getFast(
    sql: string,
    params: readonly PgParam[],
    registry: TypeRegistry,
  ): CachedStatement | undefined {
    if (this.config.kind !== 'lru') {
      return undefined
    }
    const cand = this.bySqlFirst.get(sql)
    if (cand === undefined || cand.keyOids.length !== params.length) {
      return undefined
    }
    for (let i = 0; i < params.length; i++) {
      const p = params[i]
      if (registry.inferParamOid(p === undefined ? null : p) !== cand.keyOids[i]) {
        return undefined
      }
    }
    if (cand.paramKey !== this.mruKey) {
      this.entries.delete(cand.paramKey)
      this.entries.set(cand.paramKey, cand)
      this.mruKey = cand.paramKey
    }
    return cand
  }

  put(entry: CachedStatement): CachedStatement | undefined {
    if (this.config.kind !== 'lru') {
      return undefined
    }
    if (this.entries.has(entry.paramKey)) {
      this.entries.delete(entry.paramKey)
    }
    this.entries.set(entry.paramKey, entry)
    this.mruKey = entry.paramKey
    this.bySqlFirst.set(entry.sql, entry)
    if (this.entries.size > this.config.max) {
      const oldest = this.entries.keys().next()
      if (!oldest.done) {
        const evicted = this.entries.get(oldest.value)
        this.entries.delete(oldest.value)
        if (evicted !== undefined) {
          if (this.mruKey === evicted.paramKey) {
            this.mruKey = undefined
          }
          if (this.bySqlFirst.get(evicted.sql) === evicted) {
            this.bySqlFirst.delete(evicted.sql)
          }
        }
        return evicted
      }
    }
    return undefined
  }

  deleteByKey(key: string): CachedStatement | undefined {
    const existing = this.entries.get(key)
    if (existing !== undefined) {
      this.entries.delete(key)
      if (this.mruKey === key) {
        this.mruKey = undefined
      }
      if (this.bySqlFirst.get(existing.sql) === existing) {
        this.bySqlFirst.delete(existing.sql)
      }
    }
    return existing
  }

  clear(): void {
    this.entries.clear()
    this.bySqlFirst.clear()
    this.mruKey = undefined
  }
}
