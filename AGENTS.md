# hyper-pg: agent rules

`hyper-pg` is a full-featured PostgreSQL wire v3.0 client written in strict TypeScript for Node.js 24+ and native TypeScript runtimes, with zero runtime npm dependencies.

## Hard constraints

- **Strict TypeScript only:** Zero `any`, zero `as T` casts, zero `enum`, zero `namespace`, zero `Proxy`, zero decorators, and zero non-null assertions (`!`).
- **Dual typecheck & standalone Node build:** `tsconfig.json`, `tsconfig.node.json`, and `tsconfig.build.json` (standalone `dist/` build with zero optional peer packages) must pass with zero errors.
- **Zero module-level mutable state in core (`src/` outside subpaths):** No module-level `let` bindings and no module-level heap constants (`Uint8Array`, `Map`, `Set`, object/array literals). Registries, buffers, decoders, and timers live on instances.
- **Pay only for what you reach:** Core (`src/index.ts` and everything it imports) and `./sql` (`src/sql-driver.ts`) import zero symbols from optional peer packages. Optional integrations live strictly under `./realms`, `./di`, and `./schema`.
- **No ad-hoc regexes for structured syntax:** Multi-host libpq URIs, PostgreSQL text arrays, bytea escapes, and identifier quoting use character-by-character scanners.
- **Host imports & crypto:** Import host capabilities only via package `#` subpaths (`#net`, `#tls`, `#crypto`, `#url`, `#buffer`, `#simd`), never directly from `node:*` in shared core files. SCRAM-SHA-256 uses `createHmac` and `pbkdf2Sync` from `#crypto`.

## Commands

- `npm run build` — standalone Node `dist/` ESM JS + `.d.ts` build.
- `npm run typecheck` — strict typecheck (`tsconfig.json` and `tsconfig.node.json`).
- `npm test` — unit tests under Node 24 (`node --test "test/unit/**/*.test.ts"`).
- `npm run test:conformance` — offline conformance suite.
- `npm run test:integration` — Docker PostgreSQL 17 integration suite.

## Worktrees

- Work on a branch in a git worktree under `.worktrees/<name>`. Keep `main` clean.
