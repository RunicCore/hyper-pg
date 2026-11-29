// Optional HyperTS DI integration (subpath: hyper-pg/di).
// Imports @hyperts/di only; zero decorators, zero bind<T>.

import {
  Module,
  OnApplicationShutdown,
  describeClass,
  type DynamicModule,
} from '@hyperts/di'
import type { PgPoolConfig } from './config.ts'
import { PgPool } from './pool/pool.ts'

export const PG_POOL: symbol = Symbol.for('hyper-pg:pool')

export class ManagedPgLifecycle implements OnApplicationShutdown {
  private readonly pool: PgPool

  constructor(pool: PgPool) {
    this.pool = pool
  }

  async onApplicationShutdown(): Promise<void> {
    await this.pool.close()
  }
}

describeClass(ManagedPgLifecycle, {
  params: [PG_POOL],
  provides: [OnApplicationShutdown],
})

export class PgModule {
  static forRoot(config: PgPoolConfig): DynamicModule {
    return {
      module: PgModule,
      providers: [
        { provide: PG_POOL, useFactory: () => new PgPool(config) },
        ManagedPgLifecycle,
      ],
      exports: [PG_POOL],
    }
  }
}

Module({})(PgModule)
