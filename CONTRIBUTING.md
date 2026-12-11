# Contributing to authkit

`authkit` is a small, dependency-free V library: password hashing, single-use tokens, sessions and
CSRF for applications that own their HTTP layer. The process is deliberately lightweight — no CLA,
no issue template, no review board — just a green gate and a boundary that stays intact.

Read `README.md` before changing behaviour: it is the public contract. `ROADMAP.md` is the plan and
defines the non-goals. This file is the process.

## Requirements

- V 0.5.3 or newer (`v version`).
- No dependencies. Every package imports only the V standard library: the root uses
  `crypto.argon2`, `crypto.hmac`, `crypto.rand`, `crypto.sha256`, `crypto.subtle`,
  `encoding.base64`, `json2`, `strconv`, `sync`, `time`, plus `os` in tests; `sqlstore` adds
  `authkit` and `json2`;
  `sqlite_store` adds `db.sqlite`, and `pg_store` adds `db.pg` and `strconv`. `db.pg` links libpq,
  so building `pg_store` needs the libpq development package (`brew install libpq`,
  `libpq-dev`). A new dependency needs the author's decision before any code is written.

## Before you send a change

Run the gate from the repository root:

```sh
v run make.vsh check
```

`make.vsh` is the source of truth for the flows and their order; `v run make.vsh help` lists them.
A single flow can be rerun on its own, for example `v run make.vsh test`. `check` runs:

- `no-thread-state` — fails on `__global`, `@[thread_local]` and `-enable-globals` in the tree.
  State belongs to a value, not to the process or the thread that happens to run it.
- `check-md` — fails on a markdown code block that does not compile or a line longer than 100
  characters. `README.md` is skipped through `.vcheckignore` because of its API table rows.
- `fmt` — `v fmt -verify .`; run `v fmt -w .` first.
- `vet` — `v vet -W .`: warnings are errors, so a public symbol without a doc comment fails the
  gate.
- `test` — `v test .` with `@vlib` on the path. `v test .` is recursive and the only correct form;
  `v test ./...` is rejected (`Unrecognized test file '...'`). `db.pg` needs libpq at build time and
  V cannot compile a package conditionally, so when libpq is missing the flow leaves `pg_store`
  out, prints a skip notice and runs the remaining test files by path.
- `examples` — runs every `examples/*/main.v` with the module path, so an example that stops
  compiling or running fails the gate.

Two checks are deliberately outside the gate:

- `v run make.vsh prod-test` runs the same suite with `-prod`, so library `assert`s are
  stripped. Tests keep theirs, so an invariant that only exists as an `assert` in non-test code is
  a bug this run would miss — do not write one.
- `env AUTHKIT_PG_DSN=... v run make.vsh test` runs the PostgreSQL tests against a live server.
  Without the variable they skip; with a bad one they fail. CI runs them in a separate job with a
  `postgres:18` service.
- `env AUTHKIT_BENCH=1 v -prod test csrf_bench_test.v` is the opt-in CSRF benchmark.

`v build .` fails by design on a library root (`project must include a main module`). There is no
program to build yet; `v doc -m -f md -o bin/docs .` is what proves the public surface renders.

## Boundary

The library ships logic, not an application. Out of scope, permanently:

- HTTP, cookies, routes, HTML, translations, status codes.
- User model, account states, migrations.
- Rate limiting and lockout: they need shared state the library cannot assume.

Each of those differs per consumer, and shipping one shape would force it on every consumer. If a
proposal needs to know what a cookie, header or form field is, it belongs in the application or in a
sibling module (see *Non-goals* in `ROADMAP.md`).

Errors are machine-readable for the same reason: `ErrorKind` is mapped to text by the application,
never by this package.

## Module layout

`v.mod` says `name: 'authkit'`, and the repository is five packages:

- `authkit` at the root: the ports, the policy and `MemoryStore`. Sources are flat root files that
  say `module authkit`.
- `sqlstore/`: shared SQL helpers, `module sqlstore`, imported as `authkit.sqlstore`. It imports
  `authkit` and `json2`, and only adapters import it.
- `sqlite_store/`: the SQLite adapter, `module sqlite_store`, imported as `authkit.sqlite_store`.
  It imports `authkit`, `authkit.sqlstore` and `db.sqlite`.
- `pg_store/`: the PostgreSQL adapter, `module pg_store`, imported as `authkit.pg_store`. It imports
  `authkit`, `authkit.sqlstore`, `db.pg` and `strconv`.
- `storetest/`: the shared store contract suite, `module storetest`. It holds no library code, is
  imported by nobody, and is compiled only by `v test .`.

Imports point one way: adapters import `authkit` and `authkit.sqlstore`, `sqlstore` imports
`authkit`, and `authkit` never imports either. That keeps a driver out of a consumer that does not
use it. A submodule's name is its directory name, so `authkit/sqlite_store/` is
`authkit.sqlite_store`, not `authkit.sqlite_store.store`.

A new file that belongs to the core is another root file. Split into a package only when a file
pulls in a backend or two adapters need the same helper; put it in its own directory as a submodule.
Shared SQL helpers belong in `sqlstore`; backend-specific code stays in the adapter.

Because a package is flat, its tests reach private helpers directly. That is a convenience, not a
licence: keep a helper private unless a consumer outside the package needs it.

`examples/` is not a module of the library: each directory is a separate `module main` that imports
`authkit` and is compiled and run by the `examples` flow. It holds no library code.

## Formatting

- `v fmt -w .` on every `.v` file; tabs, LF endings, no manual alignment. `.editorconfig` states
  the same.
- Markdown is checked, not formatted: `check-md` fails on a line longer than 100 characters and
  on a code block that does not compile. Match the wrapping of the surrounding file.

## Naming

- Follow the standard library for everything else; a new name that has a stdlib equivalent uses it.
- Constructors are `new_<thing>` (`new_argon2_hasher`, `new_memory_store`, `new_sessions`). In an
  adapter package the thing is the package, so it is `sqlite_store.new_store`. A variant that
  injects a dependency is `new_<thing>_with_<dep>` (`new_sessions_with_clock`), so the plain name
  keeps the production default.
- A boolean predicate reads as a question: `found()`, `matches_email()`, `is_fresh()`,
  `needs_rehash()`, `csrf_verify()`.
- Free functions that depend on time take `now time.Time` as their last argument; facades take the
  clock in the constructor. Do not read the system clock deep inside a helper — it is what makes
  the tests deterministic.

## Public API

- Every `pub fn`, `pub struct`, `pub const` and `pub enum` needs a doc comment that starts with its
  name. Doc comments are the input of `v doc -m -f md -o bin/docs .`.
- A doc comment states the contract and its invariants — what the caller may rely on and what the
  function will not do. Two sentences unless the contract is genuinely complex.
- `Token` and `NewToken` are a frozen core for 0.x. Their field set is the `TokenStore` contract, so
  adding a field breaks every custom store. New application-specific data goes into `metadata`,
  which needs no interface change.
- Anything that becomes `pub` is listed under *Public API* in the phase that adds it in
  `ROADMAP.md`.

## Errors and absence

Two channels, never merged:

- `!` means the store or the derivation could not answer. The caller decides how to render it.
- Absence is a **value**: `SessionLookup.miss` (`SessionMiss.malformed`, `.expired`, `.unknown`) and
  `MaybeToken.token` being none. A stale or malformed cookie is normal traffic, not an error.

An outage must never be reported as a wrong password or a dead link, and a missing row must never be
reported as an outage. That rule is why `TokenStore.find` returns `!MaybeToken` instead of `?Token`:
V has no `!?T`, so the option travels inside the result.

- `Error` carries an `ErrorKind` and an optional detail; it is the only error type this module
  returns. Classify with `kind_of`, which reports `.unknown` for a foreign error.
- Never put user-facing text in an error. The application maps the kind.
- Log with `err.msg()`, never `'${err}'`: `IError.str()` appends `; code: N` and ignores the
  concrete `str()`, so the line would depend on the code channel.
- No panics on user input. The library itself has none: `generate_salt` returns a result, and a
  store or RNG failure travels on the error channel. Test helpers may panic on an unexpected
  failure; production code may not.
- A library invariant is an explicit check that returns an error, never an `assert`: asserts are
  stripped in `-prod`. Tests are the exception.

## Security invariants

A change touching any of these needs a test that fails without it:

- Only the SHA-256 digest of a token is persisted in `Token.value`; no raw bearer token reaches a
  store. `metadata` is application data and may hold the CSRF token and API-key scopes.
- `csrf_verify` is a constant-time comparison, and an empty expected value never matches, so a store
  that did not persist `metadata` fails closed.
- `authenticate` and `Argon2Hasher.verify` always run the full derivation, so an unknown account and
  a wrong password cost the same time.
- Single-use tokens are consumed with `TokenStore.take`, which removes and returns the row in one
  operation; find-then-delete is a race, not a single-use guarantee. E-mail tokens are also scoped
  by context and bound to `sent_to`.
- Session rotation takes the old row and inserts a new one, preserving the authentication instant,
  the absolute expiry and the application metadata. The caller's unit of work makes the pair
  atomic.
- Expiry is recorded at issue, not recomputed from the config at read time.
- Randomness comes from `crypto.rand` only. Never `rand`, never a timestamp as entropy.

## Concurrency and stores

- No global mutable state. Per-process state belongs to the application; per-request state
  belongs to the caller.
- A `TokenStore` instance belongs to one unit of work and is used by one thread at a time. The
  interface does not promise thread safety: an operation like rotation spans a delete and an insert
  that must be atomic together, which is the transaction's job, not a lock's.
- `sqlite_store.SqliteStore` borrows the caller's connection and never opens, closes or commits
  anything. Pool applications build one store at startup and rebind it with `with_db`, so the
  schema probe runs once.
- `pg_store.PgStore` borrows the caller's `db.pg` pool. The pool checks a connection out for the
  duration of one query, so a store is not tied to a single physical connection; a unit of work
  that must be atomic uses the caller's transaction and a store built on that transaction's pool.
- `MemoryStore` guards its rows with a `sync.RwMutex` because it is the store a single-process,
  multi-threaded application picks. It is the documented exception, not the pattern to copy.
- A new adapter runs the shared contract suite: add a factory to `storetest/store_contract_test.v`
  and call `run_store_contract`. What is specific to the adapter — schema probing, a legacy table,
  concurrency — stays in the adapter's own test file.

## Tests

- New behaviour needs a test; a test must assert something meaningful. If the test still passes with
  the change reverted, it is not testing the change.
- Tests live next to the sources as `<file>_test.v`, in the package's own module (`module authkit`,
  `module sqlstore`, `module sqlite_store`, `module pg_store`, `module storetest`); `v test .` is
  recursive and picks them all up.
- Deterministic time: a session test injects a clock through `new_sessions_with_clock` and a fixed
  `test_start` constant; the free functions take `now` as an argument. Tests never read the real
  clock, and no test sleeps.
- Stores: the SQLite adapter's test helper opens `:memory:` (`sqlite_store/store_test.v`). The
  PostgreSQL tests need a live server and run only when `AUTHKIT_PG_DSN` is set; an unset variable
  skips them, a set one that cannot connect fails. They create and drop tables named
  `authkit_test_*`, so point the variable at a scratch database. There is no socket, no network and
  no fixture database beyond that; the data files are `sqlite_store/schema.sql` and
  `pg_store/schema.sql`, which the schema tests execute.
- Assert messages state the case first, then what was expected: `'table name "${name}" was
  accepted'`, `'a consumed token was accepted twice: ${second.user_id}'`.
- A test that proves absence (no rotation, no write, no revocation) needs a counter or an
  observation — `MemoryStore.len()`, a store double that records calls — not a comment.

## Benchmarks

- A benchmark is a `*_bench_test.v` gated by `AUTHKIT_BENCH`, so `v test .` compiles it and returns
  without measuring. There is no `benchmarks/` directory; the CSRF cost lives in
  `csrf_bench_test.v`.
- A benchmark is never a reason to make a symbol `pub`.
- Warm up before measuring and report nanoseconds per operation. A number that changes a decision
  goes into `README.md` with the exact command, as the CSRF section does.
- No performance claim without a number.

## Commits

- One commit = one logical change.
- Message style: `area: short imperative summary`, for example
  `session: reject a token whose expiry is in the past`.
- Do not commit binaries (`bin/`), editor metadata or `.env` files.
- Do not push to `main` directly; work on a branch.

## Releases

- `v.mod` holds the version. A release updates it together with the *Versioning* section of
  `README.md`, which is where a breaking signature change is recorded with its reason.
- The `LICENSE` file is Apache-2.0 and matches `v.mod`.
- A release that breaks a signature or an interface is batched, not dripped out: every custom store
  has to be updated once.

## Checklist

- [ ] `v run make.vsh check` passes
- [ ] `v run make.vsh prod-test` passes (asserts stripped from library code)
- [ ] `v run make.vsh docs` renders
- [ ] new public symbols have doc comments
- [ ] the change stays inside the boundary (no HTTP, cookies, user model, rate limiting)
- [ ] `README.md` is updated when public behaviour changes
- [ ] the corresponding `ROADMAP.md` item is checked off when a phase item is done
- [ ] a security invariant that was touched has a test that fails without the change
