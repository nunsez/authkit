# AGENTS.md

For AI coding agents working on `authkit`. Human contributors read `CONTRIBUTING.md`; it owns the
gate, style, tests and commits. This file does not repeat them — it adds the rules an agent gets
wrong and the invariants that are easy to break.

## Role

- `authkit` is a dependency-free V library: password hashing, single-use tokens, sessions, CSRF.
  It ships logic, not an application.
- The boundary is part of the design. No HTTP, cookies, routes, HTML, translations, rate limiting,
  migrations or user model: those differ per consumer and live in the application or in a sibling
  module (see *Non-goals* in `ROADMAP.md`). A task that needs to know what a cookie, header or
  status code is does not belong here — say so instead of implementing it.
- The author makes product decisions. API shape, a new port method, a new dependency and a
  changed signature are the author's call: ask instead of inventing.

## Where to look

| Source | Use it for |
| --- | --- |
| `README.md` | the public contract, quickstart, security notes, versioning |
| `ROADMAP.md` | the plan, the non-goals, the definition of done |
| `CONTRIBUTING.md` | gate commands, formatting, tests, commits |
| `store.v` | the port and the row types every adapter implements |
| `sqlstore/` | shared SQL helpers both adapters use |
| `sqlite_store/` | the SQLite adapter and its reference schema |
| `pg_store/` | the PostgreSQL adapter and its reference schema |
| `storetest/` | the store contract suite an adapter runs |
| doc comments | the per-symbol contract; `v run make.vsh docs` renders them |

Keep a fact in one place. If a rule lives in `CONTRIBUTING.md` or `README.md`, link to it rather
than copying it here.

## Boundaries

- Do not commit or push. `git commit` only on an explicit direct request; `git push` never.
- Do not delete files that existed before the task without confirmation.
- Do not add speculative types, fields, options or abstractions. Every public addition needs a
  named consumer in the current task.
- `Token` and `NewToken` are a frozen core for 0.x: their field set is the `TokenStore` contract,
  so a new field breaks every custom store. Application-specific data goes into `metadata`.
- Never change a test to hide a failure. If a test fails for a reason unrelated to the change,
  report it and leave the code alone.
- Do not leave debug output, commented-out code or unused imports.

## Architecture you must preserve

- **Five packages, one import direction.** `authkit` at the root holds the ports, the policy and
  `MemoryStore`; `sqlstore/` holds the helpers both SQL adapters share; `sqlite_store/` is the
  SQLite adapter; `pg_store/` is the PostgreSQL adapter; `storetest/` is the shared store contract
  suite and holds no library code. Imports point one way only: an adapter imports `authkit` and
  `authkit.sqlstore`, `sqlstore` imports `authkit`, and `authkit` never imports either. That is
  what keeps `db.sqlite` and `db.pg` out of a consumer that only uses the in-memory store. A
  submodule is imported as `authkit.sqlite_store`, and its module name is the directory name.
- **The root package stays flat.** A new library file is another root file. Split into a package
  only when a file pulls in a backend — a driver, a protocol — or when two adapters need the
  same helper. A shared SQL helper belongs in `sqlstore`, which imports `authkit` and is imported
  only by adapters. `storetest` is the exception in the other direction: it is a test-only
  package, imported by nobody, that runs the contract against every adapter.
- **Two interfaces, one callback port.** `Hasher` (password hashing), `TokenStore` (persistence)
  and `PasswordPolicy.breach_check` are the only extension points. Policy lives above them,
  storage below: a store never hashes, compares or decides.
- **vlib only.** The root imports `crypto.argon2`, `crypto.hmac`, `crypto.rand`, `crypto.sha256`,
  `crypto.subtle`, `encoding.base64`, `json2`, `strconv`, `sync`, `time` and, in tests, `os`;
  `sqlstore` adds `authkit` and `json2`; `sqlite_store` adds `db.sqlite`; `pg_store` adds
  `db.pg` and `strconv`. A new dependency needs the author's decision first.
- **Two channels, never merged.** A failure the caller must handle is an `Error` carrying an
  `ErrorKind`; absence is a value — `SessionLookup.miss` (`SessionMiss`), `MaybeToken.token`,
  `MaybeCredential.credential` or `MaybeUserId.user_id` being none. A malformed, expired or
  unknown cookie is normal traffic, not an error; `!` is reserved for a store, lookup or
  derivation that could not answer. Folding one channel into the other is a regression: it turns
  an outage into a wrong password or a silent logout.
- **`find` and `take` return `!MaybeToken`, not `?Token`.** V has no `!?T` — a return type is
  either an option or a result — so the option travels inside the result. Do not "simplify" it.
  `take` removes and returns the row in one operation; single-use flows must use it instead of
  find-then-delete, which lets two consumers both succeed.
- **`insert` returns `!Token`.** The returned row carries the assigned id, so a caller never has
  to look up what it just wrote.
- **Digest-only token values.** Only `hash_token`'s SHA-256 digest reaches `Token.value`; a raw
  bearer token never does. `metadata` is ordinary application data and may hold the CSRF token
  and API-key scopes, which are not bearer credentials.
- **Expiry is fixed at issue.** `expires_at` is recorded when the token is created, never
  recomputed from the config at read time: raising `validity_days` must not resurrect old rows and
  lowering it must not kill live ones. A row without the column falls back to
  `inserted_at + window`.
- **Uniform login timing.** `authenticate` runs the hasher even for an unknown address, and
  `Argon2Hasher` derives a decoy verifier at construction. Removing either leaks account existence
  through response time. `Hasher.verify` returns `!bool`; a lookup or hasher failure is an error,
  never a wrong-password result.
- **A store instance is one unit of work, one thread.** The `TokenStore` interface does not promise
  thread safety and an internal lock could not provide it: rotation spans a delete and an insert
  that must be atomic together. `MemoryStore` is the documented exception and keeps its own
  `sync.RwMutex`. Do not add locking to `sqlite_store.SqliteStore`: it borrows the caller's
  connection and never commits.
- **Timestamps are fixed-width UTC strings.** `now_iso` writes ISO-8601 with microseconds and
  `parse_timestamp` reads it back, so stored timestamps compare correctly as strings. Do not
  introduce a second format.
- **No global mutable state.** There is no `__global` and no `@[thread_local]`; keep it that way.

## Gate

`v run make.vsh check` must pass before you finish. The flows, their order and the two checks that
stay outside the gate are described in `CONTRIBUTING.md` under *Before you send a change*; do not
restate them here.

## V idioms and verified pitfalls

Every item below was checked against V 0.5.3.

- **An Option cannot be propagated with `!`** inside a function that returns a result
  (`to propagate a Result, the call must also return a Result type`). Unpack it with `or {}`.
- **`string.int()` is silently lossy**: `'12abc'.int()` is 12 and an overflowing value clamps to
  `max_i64`. `'abc'.u32()` is 0. Use `strconv.parse_int` when the input can be untrusted. In a
  verifier string, a zero parameter already means "rehash needed", so the clamp is harmless — do
  not copy that reasoning elsewhere.
- **`json` is gone in 0.5.3**; use `json2.decode[T]` / `json2.encode`, as `store_sqlite.v` does.
- **Closures list their captures explicitly**: `fn [now] () time.Time`. The implicit form does not
  compile.
- **`assert` is stripped in `-prod`**; a library invariant written as an assert disappears in
  production. Tests are the exception.
- **Log an error with `err.msg()`.** `'${err}'` goes through `IError.str()`, which appends
  `; code: N` and ignores the concrete type, so the line would depend on the code channel.
- **`kind_of` classifies by `err is Error` and unwraps `Wrapped` first**, so `wrap` keeps the
  original kind and code. A new wrapper must unwrap too, or it reports `.unknown`.

## Debugging

Verified flags: `-keepc` (keep generated C), `-showcc` (print the C compiler command), `-g` (debug
info), `-show-timings` (per-stage compile time) and `-printfn main__main -o out.c file.v` (print one
generated C function). Remove every temporary flag before finishing.

## Before finishing

1. Format, then run the gate from `CONTRIBUTING.md`. Report the exact commands and their results.
2. Self-review the diff: correctness, edge cases, names, imports, no leftover debugging.
3. Confirm touched paths with `git status` — do not include unrelated files.
4. Report: what changed, what was run, what was skipped and why, and any behaviour change. Be
   concise; do not restate the diff.
