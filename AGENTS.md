# hyper-pg: agent rules

`hyper-pg` is a private, full-featured PostgreSQL wire v3.0 client written in strict TypeScript for HyperTS native and Node.js 24+.

## Hard constraints

- **Strict mode only:** Every file compiles under `@hyperts/compiler` `strict` mode with zero `//! level: checked` exceptions, zero `any`, zero `as T` casts, zero `enum`, zero `namespace`, zero `Proxy`, zero decorators under `cli.ts`, and zero non-null assertions (`!`).
- **Dual typecheck:** Both `tsconfig.json` (`customConditions: ["native"]`) and `tsconfig.node.json` (Node 24+) must pass with zero errors.
- **Zero module-level heap state in core (`src/` outside subpaths):** No module-level `let` bindings and no module-level heap constants (`Uint8Array`, `Map`, `Set`, object/array literals). Registries, buffers, decoders, and timers live on instances so core passes multi-realm `serve()` without `threads:module-state-realm` refusals.
- **Pay only for what you reach:** Core (`src/index.ts` and everything it imports) imports zero symbols from `@hyperts/threads`, `@hyperts/di`, or `@hyperts/schema`. Optional integrations live strictly under `./realms`, `./di`, and `./schema`.
- **No ad-hoc regexes for structured syntax:** Multi-host libpq URIs, PostgreSQL text arrays, bytea escapes, and identifier quoting use character-by-character scanners.
- **HyperTS builtin, stream & compiler contracts (updated for `~/Projects/hyperts` `main` `cde7c9bcb`, Plan P-32):**
  - **Lifted on `hyperts` `main` (`cde7c9bcb`):** `new TextDecoder('utf-8', { fatal, ignoreBOM })`, `Number.{NaN,POSITIVE_INFINITY,NEGATIVE_INFINITY,MIN_VALUE}`, `TypedArray.prototype.copyWithin` (native `memmove`), local `self` inside `async`/generator methods, 2-arg `socket.write(chunk, cb)` and 1-arg `socket.end(cb)` on `Socket`/`TLSSocket` (plus 2-arg `write`/`end(chunk?, cb?)` on `Writable`/`Duplex`), `serve({ realms })` + `PgRealmHandle` with `@hyperts/sys` sockets & indirect callbacks (0 refusals), non-plain `TypedArray` `.slice()`/`.subarray()` overrides (inline base-shape fast path + same-kind `memcpy`), generic `async` wrapper methods returning `Awaited<T>` (e.g. `runTransaction<T>`) + `super(msg, { cause })` plain-literal options, and concrete non-generic class-union method receivers.
  - **Still enforced in strict mode:** `TextDecoder.decode(bytes)` takes 1 complete UTF-8 slice (no `{ stream: true }`); `Error` subclasses passing `ErrorOptions` to `super(message, options)` never declare an uninitialized `cause` field (`class:error-cause-field-with-options`); use a `class` instead of object-literal `get prop()` accessors (`syntax:object-member:GetAccessor`); use `async function*` generators instead of hand-rolled `AsyncIterableIterator` classes.
  - `@hyperts/sys/crypto` exports `createHash` and `randomBytes` (no `createHmac` / `pbkdf2Sync`); HMAC-SHA-256 and PBKDF2-SHA-256 are implemented in pure strict TypeScript on top of `createHash('sha256')`.
  - Import host capabilities only via package `#` subpaths (`#net`, `#tls`, `#crypto`, `#url`, `#buffer`), never directly from `node:*` or `@hyperts/sys/*` in shared core files.

## Commands

- `npm run typecheck` — dual strict check (`tsconfig.json` native + `tsconfig.node.json` Node).
- `npm test` — unit tests under Node 24 (`node --test "test/unit/**/*.test.ts"`).
- `npm run test:integration` — Docker PostgreSQL 17 integration suite.
- Native strict build check: `HEAVY_WEIGHT=2 ~/Projects/hyperts/tools/heavy.sh node ~/Projects/hyperts/packages/compiler/core/cli.ts build <tsconfig> --check`

## Worktrees & dependencies

- Work on a branch in a git worktree under `.worktrees/<name>`. Keep `main` clean.
- Link local workspace dependencies into `node_modules` (`@hyperts/{compiler,di,schema,sys,threads}`, `@types/node`, `typescript`) from `~/Projects/hyperts` via `scripts/link-deps.sh`.
