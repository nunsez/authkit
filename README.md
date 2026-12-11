# authkit

Backend-agnostic password hashing, single-use tokens and sessions for V
applications. Part of the auth story, deliberately not all of it.

## What this is

Two interfaces (`Hasher`, `TokenStore`), an optional breach-lookup callback and the logic that sits on top of them:

| Concern | API |
| --- | --- |
| Password hashing | `new_argon2_hasher`, `Hasher.hash`, `Hasher.verify`, `Argon2Hasher.needs_rehash` |
| Credential check | `authenticate`, `Credential` |
| Password policy | `validate_password`, `PasswordPolicy` |
| Token primitives | `random_token`, `encode_token`, `decode_token`, `hash_token` |
| Storage | `TokenStore`, `TokenPatch`, `StoreCapabilities`, `new_memory_store`, `sqlite_store.new_store`, `pg_store.new_store` |
| Sessions | `Sessions.start`, `Sessions.validate`, `Sessions.validate_and_rotate`, `Sessions.rotate`, `Sessions.end`, `Sessions.revoke_all`, `Sessions.is_fresh`, `Sessions.purge_expired` |
| Client binding | `hash_client` |
| E-mail tokens | `issue_email_token`, `peek_email_token`, `consume_email_token` |
| Remember me | `issue_remember_token`, `consume_remember_token`, `revoke_remember_tokens` |
| API keys | `issue_api_key`, `verify_api_key`, `revoke_api_key`, `revoke_api_keys` |
| CSRF | `SessionState.csrf_token`, `csrf_verify`, `csrf_mint`, `csrf_check` |
| Secret comparison | `secure_compare` |
| Errors | `Error`, `ErrorKind`, `kind_of`, `code_of`, `wrap`, `Wrapped` |

## What this is not

No HTTP, no cookies, no routes, no HTML, no translations, no rate limiting, no
database migrations, no user model. Those belong to the application: cookie
flags, page markup, translated messages and throttling policy differ per project,
and shipping them here would force every consumer into one shape.

Errors carry a machine-readable `ErrorKind`, never a user-facing string. A
missing, malformed or expired value is not an error — it is a `SessionLookup`
with a `miss` — so the error channel stays reserved for a store that could not
answer:

```v
lookup := sessions.validate(cookie) or {
	// The store failed: answer 503, do not log the user out.
	eprintln(err.msg())
	return ctx.server_error('temporarily unavailable')
}
state := lookup.state or { return ctx.redirect('/log-in') }
```

## Errors

`ErrorKind` classifies a failure and `kind_of` reads it from any error. For a
caller that keeps only an integer — a log line, a metric label, a wire code —
`code_of` returns the numeric channel. authkit reserves `0..999` for its own
kinds; a downstream layer starts at `code_application_base` (1000), so its codes
never collide with a kind this module adds later:

```v
match authkit.code_of(err) {
	int(authkit.ErrorKind.expired_token) { /* the link is stale */ }
	authkit.code_application_base + 1 { /* the layer above: account locked */ }
	else { /* unclassified */ }
}
```

`Error.code()` returns the kind as an int, so a downstream error type joins the
same channel by implementing `code() int` — V's `IError` already requires it.

Wrapping keeps the classification: `wrap(inner, detail)` returns a `Wrapped` that
prepends the detail to the message, and `kind_of`/`code_of` traverse it, so a
layer that adds its own context still reports the original kind.

## Install

```sh
v install <git-url>
```

Or drop the directory into `~/.vmodules/authkit` for local work.

## Examples

Runnable, headless programs live in `examples/`. `v run make.vsh examples`
compiles and runs all of them, and the gate does the same on every change, so an
example cannot silently stop working:

- `examples/basic/` — memory store, session, CSRF check, logout.
- `examples/sqlite/` — `authkit.sqlite_store`, listing a user's sessions, a
  context-scoped revocation that keeps a pending reset link.
- `examples/email-token/` — issue, peek, consume, and the single-use failure.

Each one is a separate `module main` that imports `authkit`; the flow passes the
module path, so a local checkout works without `v install`.

## Ports

`Hasher` is the password-hashing port. `Argon2Hasher` is the default
implementation; supply your own when existing data is bcrypt or PBKDF2:

```v
pub interface Hasher {
	hash(password string) !string
	verify(verifier string, password string) !bool
}
```

`verify` with an empty verifier always returns false **after** running the full
derivation. `Argon2Hasher` derives a decoy verifier from its own cost parameters
at construction, so an unknown account and a wrong password take the same time.
A failure that is not a password mismatch — an unreachable remote hasher, a
broken key store — travels on the error channel, so the caller can answer with
an outage instead of rejecting the password.

`TokenStore` is the persistence port. It only moves rows; hashing and policy live
above it, so the same code runs on SQLite, Postgres or memory. `find` is
non-mut, the rest are not, and a lookup reports absence as a value rather than as
an error:

```v
pub struct MaybeToken {
pub:
	token ?Token
}

pub interface TokenStore {
	find(value string, context string) !MaybeToken
	list(user_id string, context string) ![]Token
	capabilities() StoreCapabilities
mut:
	insert(t NewToken) !Token
	take(value string, context string) !MaybeToken
	update(id int, patch TokenPatch) !MaybeToken
	delete(value string, context string) !
	delete_all(user_id string, context string) !
	delete_all_contexts(user_id string) !
	delete_expired(before string) !
}
```

`insert` returns the stored row with the id the database assigned, so a caller
does not need a second lookup to update what it just wrote. `take` is the atomic
counterpart of `find`: it removes the row and returns it in one operation, so two
concurrent consumers cannot both receive the same single-use token. A missing row
is none, not an error.

`list` returns a user's rows newest first; an empty context matches every
context, so an "active sessions / devices" view filters by
`authkit.session_context` while an admin view passes `''`.

`delete_all` requires a context and refuses an empty one. Revoking a user's
sessions must not kill a pending password reset or e-mail change, so the scope
is always explicit — a missing argument would silently widen the delete to every
flow. `Sessions.revoke_all` passes `session_context`.

`delete_all_contexts` is the explicit "revoke everything" operation: it removes
all rows of a user across every flow. A password change or an account wipe uses
it; the separate name keeps an empty context from widening a scoped delete by
accident.

`update` patches a row in place, which is what sliding expiry and last-seen
metadata need — no delete-and-insert, so the row keeps its id:

```v
pub struct TokenPatch {
pub:
	expires_at       ?string
	authenticated_at ?string
	metadata         ?map[string]string
}
```

A field that is none is left alone; a field that is set replaces the stored
value, and `metadata` is replaced rather than merged, so a caller that patches
one key reads the row first. Patching an id that no longer exists returns
`MaybeToken{}` — absence is a value here too, not an error. The SQLite adapter
refuses a patch that names a column the table does not have instead of dropping
the write.

`capabilities()` reports the optional columns the backing table can persist, so
an upper layer adapts instead of inferring support from empty values:

```v
pub struct StoreCapabilities {
pub:
	expires_at       bool
	metadata         bool
	sent_to          bool
	authenticated_at bool
}
```

A store pointed at a table created before one of these columns reports it as
false; a table that does not exist yet reports every field, because
`create_table` would create it. The helpers adapt: an e-mail token is refused
with `.unsupported_schema` when `sent_to` is missing, an API key when `metadata`
is missing, and a session without `authenticated_at` reports `fresh` as false.
Reading, listing and scoped deletion are part of the port, so they are not
capabilities — every implementation supports them. A consumer that requires a
column should check `capabilities()` at startup and refuse to serve rather than
discover a silent fallback on the first request.

### Growing the port

The port grows as one interface, not as optional side interfaces. V has no
default methods, so a `ListableStore` or `UpdatableStore` would force a type
assertion at every call site and let an adapter silently omit an operation; one
`TokenStore` keeps every implementation complete by construction. The price is
that adding a method breaks every custom store, so port changes are batched into
one release: the current batch carries `take`, the `!Token` result of `insert`,
the four capability fields, and the earlier `list`, `update`, context-scoped
`delete_all`, `delete_all_contexts` and `capabilities`. A custom store is updated
once per batch, not
once per method.

The row is an option inside a struct rather than a bare `?Token`, because the
two channels cannot be merged: a plain option would fold "no such row" and "the
database is down" into the same `none`, and the session and e-mail-token helpers
would report an outage as a wrong password or a dead link. V has no `!?T` — a
return type is either an option or a result — so the option travels inside the
result. Unpacking stays checked: reading the row requires an `or` block, so a
caller cannot fall through to a zero value by accident.

```v
found := store.find(digest, authkit.session_context)!
token := found.token or { return no_such_token() }
```

A store instance belongs to one unit of work and is used by one thread at a time:
it is normally bound to a single connection or transaction, and the caller rebinds
it per unit. The interface does not require thread safety, and a lock inside a
store could not provide it anyway — rotating a session spans a delete and an
insert that must be atomic together, which is the transaction's job. `MemoryStore`
is the exception: it guards its rows with a read-write lock, because a
single-process application is still a multi-threaded server.

```v
import authkit
import authkit.sqlite_store
import db.sqlite

mut db := sqlite.connect(path)!
mut store := sqlite_store.new_store(db, 'auth_tokens')!
store.create_table()!

mut port := authkit.TokenStore(store)
```

The adapter is its own package, `authkit.sqlite_store`, and it is the only one
that imports `db.sqlite`. The root `authkit` never imports an adapter, so a
consumer that uses `MemoryStore` does not compile or link the SQLite driver. The
module name is the directory name, which is why it is `sqlite_store` and not
`sqlite` — that keeps it from colliding with `db.sqlite` in an import block.

Both SQL adapters share column, metadata and identifier helpers through
`authkit.sqlstore`. That package imports `authkit` and is imported only by the
adapters; it is not part of the application API.

`sqlite_store.SqliteStore.with_db` returns the same store bound to another
connection, keeping the probed column list. Applications that lease a connection
per unit of work build one store at startup and rebind it per request, so the
schema probe runs once:

```v
mut unit := repo.read()!
mut store := state.tokens.with_db(unit.db)
mut port := authkit.TokenStore(store)
```

PostgreSQL is the second adapter, `authkit.pg_store`, and it wraps a `db.pg` pool
the same way:

```v
import authkit
import authkit.pg_store
import db.pg

mut db := pg.connect_with_conninfo(dsn, pg.PoolConfig{})!
mut store := pg_store.new_store(db, 'auth_tokens')!
store.create_table()!

mut port := authkit.TokenStore(store)
```

`db.pg` links libpq, so the package needs it at build time: `brew install libpq`
on macOS, `libpq-dev` on Debian and Ubuntu. A consumer that does not import
`authkit.pg_store` does not need it. The store borrows the pool and checks a
connection out for the duration of one query. The repository's own gate skips the
PostgreSQL tests when libpq is missing, and skips them when `AUTHKIT_PG_DSN` is
unset even where libpq is present.

`Token` has four optional columns beyond the minimum: `sent_to`,
`authenticated_at`, `expires_at` and `metadata` (whatever a custom store needs —
ip, user agent, CSRF token, API-key scopes). The SQLite adapter probes the table
on construction and on `create_table`, then writes only the columns that exist,
so it can be pointed at a table that predates any of them.
Reads of a missing column yield an empty value, and the session and e-mail-token
helpers fall back to the configured window in that case.

The reference schemas are `sqlite_store/schema.sql` and `pg_store/schema.sql`: the
table, the unique `(context, token)` index, and the `user_id` and `expires_at`
indexes. Each adapter's `create_table` creates the same shape, and a test executes
the file and compares the result, so a migration or another adapter can start
from it without guessing.

## User ids

Every `user_id` in this package is a `string`. An integer id is stringified at the
call site (`user.id.str()`) and parsed back when the application needs a number.
That keeps the package usable with uuid, ulid and integer keys without a generic
type parameter threaded through every signature, and it matches what the
ecosystem does (JWT `sub`, Lucia `userId`, better-auth `userId`). Stores persist
the value as text; SQLite column affinity converts a stringified integer on an
`INTEGER` column on its own, so an existing schema keeps working.

## Credentials

```v
result := authkit.authenticate(hasher, fn [mut tx] (email string) !authkit.MaybeCredential {
	user := find_user(mut tx.db, email) or { return authkit.MaybeCredential{} }
	return authkit.MaybeCredential{
		credential: authkit.Credential{
			user_id:  user.id.str()
			verifier: user.hashed_password
		}
	}
}, email, password) or { return unavailable() }
id := result.user_id or { return bad_credentials() }
```

The lookup callback keeps the decoy rule inside the library: the hasher always
runs, including for unknown addresses and password-less (magic-link) accounts, so
the endpoint does not leak which accounts exist through its response time. A
lookup that fails returns an error, not an empty `MaybeCredential`, so a database
outage is never reported as a wrong password.

When cost parameters are raised, upgrade stored verifiers after a successful
login — that is the only moment the plaintext is available:

```v
if hasher.needs_rehash(user.hashed_password or { '' }) {
	update_password_hash(mut tx.db, user.id, hasher.hash(password)!)!
}
```

## Password policy

`validate_password` is the length check every application writes, plus an
optional breach port. It returns the first failure as an `ErrorKind` and never
puts the password in the detail, so the error is safe to log:

```v
policy := authkit.PasswordPolicy{
	min_length:   12
	breach_check: fn (password string) !bool {
		return breach_service.is_known(password)
	}
}
authkit.validate_password(password, policy) or {
	// map kind_of(err) to a message; a port failure is .unknown, not a password
}
```

Lengths count runes, not bytes, so a non-ASCII password is not accepted on its
byte length. The breach hook is a port: an error it returns is propagated, so an
unreachable service is an outage the caller handles, not a rejected password.
Composition rules are deliberately absent — they are the application's policy
and they push users towards predictable substitutions.

## Sessions

`Sessions` binds a store, a configuration and a clock, so call sites neither pass
four arguments nor reimplement the renewal rule. `validate` and
`validate_and_rotate` return a `SessionLookup`, whose `state` is an option:
reading it requires an `or` block, so a caller cannot use a zero value as if it
were a session. `miss` says why there is none — `.malformed`, `.expired` or
`.unknown` — which is what an audit or a metric wants, and `found()` is the
shorthand check:

```v
mut port := authkit.TokenStore(store)
mut sessions := authkit.new_sessions(mut port, authkit.default_session_config)!

// login
state := sessions.start(user.id.str())!
ctx.set_cookie(name: 'session', value: state.renewed_token,
	http_only: true, same_site: .same_site_lax_mode, max_age: state.max_age_seconds)

// every request
lookup := sessions.validate_and_rotate(cookie) or { return unavailable() }
state := lookup.state or { return anonymous() }
if state.renewed_token != '' {
	// an aged session was rotated: write the new value back
	ctx.set_cookie(name: 'session', value: state.renewed_token, ...)
}
if !state.fresh {
	// sudo window expired, ask for the password again
}

// logout / password change
sessions.end(cookie)!
sessions.revoke_all(user.id.str())!
```

`SessionState` fields:

- `session` — `id` (the store row), `user_id` (a string, see below),
  `inserted_at`, `authenticated_at`, `expires_at`; never the raw token.
- `renewed_token` — empty while the cookie is current, the new raw value when the
  session was rotated. `validate_and_rotate` rotates transparently at
  `reissue_after_days`, which invalidates a stolen cookie on the owner's next
  request; `validate` only reports `renew_due` and never writes.
- `fresh` — authenticated within `cfg.sudo_minutes` (default 20). For another
  window use `sessions.is_fresh(session, minutes)`.
- `expires_at`, `max_age_seconds` — the same instant in two shapes, so the cookie
  cannot outlive the row. `max_age_seconds` counts down from the recorded expiry.
- `csrf_token` — the token a form of this session carries; see below.

The expiry is fixed when the token is issued, not computed from the config at
read time. That is deliberate: raising `validity_days` must not resurrect old
sessions, and lowering it must not kill live ones. A store that cannot persist
`expires_at` (a table with its own schema) falls back to
`inserted_at + validity_days`.

A rotation replaces the token, not the session: the new row keeps the original
authentication instant, absolute expiry and application metadata, so it neither
extends the lifetime nor reopens the sudo window.

When the rotation has to be atomic with the application's own statements,
`validate` reports `renew_due` without writing, and `rotate` performs it inside
whatever unit of work the caller opened:

```v
lookup := sessions.validate(cookie) or { return anonymous() }
state := lookup.state or { return anonymous() }
if state.renew_due {
	mut unit := repo.write()!
	rotated := sessions_in_unit.rotate(cookie)!
	unit.commit()!
	ctx.set_cookie(name: 'session', value: rotated.renewed_token, ...)
}
```

`new_sessions_with_clock` injects the clock; tests use it to step through days.
`purge_expired` is conservative by design: it drops rows whose expiry is older
than the validity window, so a row carrying a longer explicit expiry is never
removed early.

Optional device binding uses `hash_client`: store the fingerprint in the
session's `metadata` at issue and compare it on a request. It is a deterministic,
truncated digest of the user agent and IP, not a secret, and enforcing it is the
application's policy — a changed IP is normal for a mobile client, so binding
every session to it locks users out.

## Observability

`SessionConfig.observer` receives lifecycle events. Every callback is optional;
the zero value observes nothing:

```v
pub struct SessionObserver {
pub:
	on_start       ?fn (user_id string)
	on_rotate      ?fn (user_id string)
	on_end         ?fn (user_id string)
	on_miss        ?fn (miss SessionMiss)
	on_store_error ?fn (err IError)
}
```

`on_start` fires when a session is issued, `on_rotate` when an aged session is
replaced, `on_end` when `end` deletes one, `on_miss` when validation rejects a
value (the `SessionMiss` says why), and `on_store_error` whenever a store call
fails. The error still reaches the caller unchanged, so observation never turns
an outage into an anonymous visitor.

The guarantee, and what it does not promise:

- A callback runs **synchronously**, inside the caller's unit of work, before the
  method returns.
- A callback **must not change a result**. It cannot see or alter what the method
  returns, and it must not write to the same store: a transaction is the
  caller's.
- A callback **may be called more than once**. If the caller retries the whole
  unit of work — a rolled-back transaction, a retried request — every event of
  the attempt is delivered again, so an observer that counts must be idempotent
  or keyed by the event it counts.
- `revoke_all` reports nothing per session: a bulk revocation is not one logout,
  and firing `on_end` once would misattribute it. `purge_expired` reports
  nothing either. `end` reads the row before deleting it, because `on_end`
  carries the user id.
- No observer means no callbacks: each event is one nil check, and the hot path
  allocates nothing for observation.

## CSRF

The token is a random value stored in the session row's `metadata`, so it is
issued once, costs nothing per request, and lives exactly as long as the session:
logging in and rotating the session both replace it, ending the session kills it.
`csrf_verify` is the constant-time check, and an empty expected value never
matches, so a store that did not persist the metadata fails closed. The
comparison itself is `secure_compare`, exported for a consumer that compares its
own secret — an API key, a reset token, a signature — instead of `==`, which
stops at the first differing byte and leaks the matching prefix through timing:

```v
// render a form
<input type="hidden" name="_csrf" value="${state.csrf_token}">

// an unsafe request
submitted := ctx.req.header_custom('X-CSRF-Token')
if !authkit.csrf_verify(state.csrf_token, submitted) {
	return ctx.fail(status: 403, message: 'invalid csrf token')
}
```

Nothing here knows what a form, a header or a 403 is: which unsafe methods to
guard, where the token travels and how the rejection is rendered are the
application's decisions, and the same policy differs between a server-rendered
form and a JSON client. A token is not rotated on a timer, only with the session
it belongs to, so a form stays valid for as long as the session behind it does.

This token is session-bound by design. A form rendered before login has no
session row to carry it, so anonymous CSRF protection — a token bound to its own
cookie — stays in the application. `csrf_mint` and `csrf_check` below are the
stateless primitives for that case.

For that anonymous case, `csrf_mint` and `csrf_check` provide a stateless
double-submit pair. `csrf_mint` returns a signed, expiring value; the application
stores it in its own cookie and embeds the same value in the form. `csrf_check`
verifies the signature, the expiry and that the submitted value equals the
cookie, so a token minted for another browser is rejected:

```v
secret := app.secret_key_base // at least 32 random bytes

token := authkit.csrf_mint(secret, 30, time.now())!
ctx.set_cookie(name: 'csrf', value: token, http_only: true, secure: true,
	same_site: .same_site_lax_mode, max_age: 30 * 60)

// an unsafe request
submitted := ctx.req.header_custom('X-CSRF-Token')
if !authkit.csrf_check(secret, submitted, ctx.req.cookie('csrf'), time.now()) {
	return ctx.fail(status: 403, message: 'invalid csrf token')
}
```

The cookie must be `HttpOnly`, `Secure` and host-only, with `SameSite=Lax` or
stricter. The signature gives expiry and integrity; the cookie comparison is what
binds the token to the browser. A signature check without it would accept a
token the attacker minted for their own browser.

Storing the token rather than deriving it is a measured choice
(`env AUTHKIT_BENCH=1 v -prod -stats test csrf_bench_test.v`, three runs,
macOS arm64): the check costs **91–107 ns**, while deriving the token per request
would cost **1 812–1 834 ns** with HMAC or **574–591 ns** with a plain SHA-256.
A derivation runs on every validated request; the stored token is written once,
when the session is issued.

## E-mail tokens

Contexts isolate flows: a value issued for `login` cannot open a session or
change an address. Preconfigured flows ship as constants —
`login_token_config`, `update_email_token_config`, `reset_password_token_config`.

```v
issued := authkit.issue_email_token(mut store, user.id.str(), user.email,
	authkit.reset_password_token_config, time.now())!
send_mail(user.email, '/users/reset-password/' + issued.token)

// confirmation page: read without consuming
token := authkit.peek_email_token(mut store, url_value,
	authkit.reset_password_token_config, now)!
// form submission: consume
token = authkit.consume_email_token(mut store, url_value,
	authkit.reset_password_token_config, now)!
if !token.matches_email(user.email) {
	// the address changed after the link was sent
}
```

`sent_to` is bound to the token, so a link mailed to an old address stops
working after an address change. `consume_email_token` deletes the row in the
same call, which is what makes magic links and reset links single use.

## Remember me

A persistent token is separate from the session cookie, so "remember me" does
not extend the session's lifetime: the session still expires on schedule, and
the persistent token only lets the application issue a fresh one later. It lives
in its own context, so revoking sessions or a pending reset link leaves it alone
and vice versa.

```v
// after a successful login, if the user ticked the box
remember := authkit.issue_remember_token(mut store, user.id.str(),
	authkit.default_remember_config, time.now())!
ctx.set_cookie(name: 'remember', value: remember.token, http_only: true,
	same_site: .same_site_lax_mode, max_age: 30 * 24 * 60 * 60)

// on a request with no session but a remember cookie
user_id := authkit.consume_remember_token(mut store, cookie,
	authkit.default_remember_config, time.now()) or { return anonymous() }
state := sessions.start(user_id)!
remembered := authkit.issue_remember_token(mut store, user_id,
	authkit.default_remember_config, time.now())!
// write the rotated value back; the consumed one is dead
```

Consumption is single use: the row is deleted in the same call, so a stolen
cookie stops working after the owner's next visit. `revoke_remember_tokens`
deletes every persistent token of a user; a password change that must kill every
flow calls `TokenStore.delete_all_contexts` instead. The lifetime is recorded at
issue, like every other token in this package.

## API keys

An API key is a token in its own context with a scope list in `metadata`. Only
the digest is persisted, so the raw key is shown once and a leaked table exposes
nothing usable:

```v
issued := authkit.issue_api_key(mut store, user.id.str(), ['read', 'write'],
	authkit.default_api_key_config, time.now())!
show_once(issued.token)

// on a request that carries a key
key := authkit.verify_api_key(mut store, header_value,
	authkit.default_api_key_config, time.now()) or { return unauthorized() }
if 'write' !in key.scopes {
	return forbidden()
}
```

Scopes are opaque strings: this package carries them and never decides what they
mean, so authorization stays above the boundary. A key is reusable until it is
revoked or expires; `revoke_api_key` kills one, `revoke_api_keys` kills all of a
user's. A store that did not persist metadata yields no scopes, which denies
rather than grants.

## Tokens

A raw token is 32 random bytes, base64url-encoded, 43 characters. Only its
SHA-256 digest is persisted, so a leaked table does not expose live sessions or
working magic links. `decode_token` rejects anything that does not round-trip to
32 bytes, so malformed input never reaches a lookup.

## Timestamps

`now_iso(t)` formats ISO-8601 UTC with microseconds. The session facade takes the
clock from its constructor; the free functions take `now` as an argument. Either
way a request handles one consistent instant and tests are deterministic.

## API reference

Every public symbol has a doc comment, and `v run make.vsh docs` renders them to
`bin/docs/authkit.md` (gitignored). That output is the reference: it is generated
from the code, so it cannot drift from it.

## Versioning

`Token` and `NewToken` are a frozen core for 0.x: the field set is part of the
`TokenStore` contract, so adding a field breaks every custom store. New
application-specific data goes into `metadata`, which needs no interface change.
Anything else waits for 1.0.

The current port breaks several signatures on purpose, all to stop an outage from
being reported as a wrong password or a dead link: `TokenStore.find` returns
`!MaybeToken` instead of `?Token`, `TokenStore.insert` returns `!Token` instead of
`!`, `Sessions.validate` returns `!SessionLookup` instead of `?SessionState`,
and `Hasher.verify` returns `!bool` instead of `bool`. `Sessions.validate` is
now the read-only lookup; the transparent rotation moved to
`Sessions.validate_and_rotate`, and `validate_deferred` was removed. A caller
that relied on `validate` writing must switch to `validate_and_rotate`.

### Updating a custom store

The port gained `take`, and `insert` now returns the stored row. A custom store
needs the full interface once; the rest of the package is unchanged:

- `insert(t NewToken) !Token` — store the row and return it with the assigned id.
- `take(value string, context string) !MaybeToken` — remove and return the row in
  one operation; return `MaybeToken{}` for a missing row.
- `list(user_id string, context string) ![]Token` — return the user's rows newest
  first, and treat an empty context as "every context".
- `update(id int, patch TokenPatch) !MaybeToken` — apply the fields that are set,
  leave the rest alone, and return `MaybeToken{}` for a missing id.
- `delete_all(user_id string, context string) !` — the context is required;
  return `.wrong_context` for an empty one instead of deleting every flow.
- `delete_all_contexts(user_id string) !` — remove every row of the user across
  all contexts; this is the password-change and account-wipe operation.
- `capabilities() StoreCapabilities` — report every optional column the backing
  table can persist: `expires_at`, `metadata`, `sent_to`, `authenticated_at`.

The shared contract suite in `storetest/store_contract.v` is the definition of
correct: add a factory and run it against the new adapter before trusting it.

## Security notes

- Verifiers are Argon2id PHC strings, compatible with `argon2_elixir`.
- Token values are digests only; no raw session, link or API-key token reaches
  the database. Session metadata may hold the CSRF token and API-key scopes,
  which are not bearer credentials.
- Uniform login timing through the decoy verifier and `authenticate`.
- Single-use e-mail tokens with per-context isolation and expiry.
- Session rotation invalidates a stolen cookie at the owner's next request.
- CSRF tokens are random per session, compared in constant time and fail closed
  when the store did not persist them. Stateless tokens from `csrf_mint` are
  HMAC-signed, expiring and checked in constant time against both the signature
  and the caller's cookie.
- Rate limiting and lockout are the application's job: they need shared state the
  library cannot assume.
