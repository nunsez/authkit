module authkit

import time

// SessionObserver receives session lifecycle events. Every callback is optional:
// a zero value does nothing and costs one nil check per event, so an application
// that does not observe pays no allocation on the hot path. Callbacks run
// synchronously inside the caller's unit of work and must not change a result;
// see the README for what that permits.
pub struct SessionObserver {
pub:
	on_start       ?fn (user_id string)
	on_rotate      ?fn (user_id string)
	on_end         ?fn (user_id string)
	on_miss        ?fn (miss SessionMiss)
	on_store_error ?fn (err IError)
}

// SessionConfig controls session lifetime and the sudo window.
pub struct SessionConfig {
pub:
	// validity_days is the absolute lifetime of a session, counted from the
	// moment it was first issued. Rotation does not extend it.
	validity_days int = 14
	// reissue_after_days is the age at which a session token is rotated. Zero
	// disables rotation.
	reissue_after_days int = 7
	// sudo_minutes is how long after authentication a session may perform
	// sensitive actions without re-authenticating.
	sudo_minutes int = 20
	// observer receives lifecycle events. The zero value observes nothing.
	observer SessionObserver
}

// default_session_config is the configuration most applications want.
pub const default_session_config = SessionConfig{}

// Session is an authenticated session. The raw token is never part of it: the
// caller owns the cookie. `id` is the store row, so a caller can patch the row
// it just read without a second lookup.
pub struct Session {
pub:
	id               int
	user_id          string
	inserted_at      string
	authenticated_at ?string
	expires_at       string
}

// SessionMiss is the reason a raw cookie value did not resolve to a session.
// It is a value, not an error: a malformed or stale cookie is normal traffic,
// while a store that cannot answer is an error the caller must see.
pub enum SessionMiss {
	none      // the value resolved to a live session
	malformed // not a token this package issues
	expired
	unknown // no such row
}

// SessionLookup is the result of validate and validate_and_rotate. `state` is an
// option, so reading it requires an `or` block: a caller cannot use a zero value
// as if it were a session. `miss` says why there is none, and is `.none` exactly
// when `state` holds one.
pub struct SessionLookup {
pub:
	miss  SessionMiss
	state ?SessionState
}

// found reports whether the lookup produced a live session.
pub fn (l SessionLookup) found() bool {
	return l.state != none
}

// SessionState is what every session operation returns. `renewed_token` is
// empty while the caller's cookie is still current and must be written back when
// it is not; `expires_at` and `max_age_seconds` describe the same instant, so
// the cookie and the row cannot drift.
pub struct SessionState {
pub:
	session         Session
	renewed_token   string
	fresh           bool
	expires_at      string
	max_age_seconds int
	// csrf_token is the token a form of this session carries. It is a random
	// value stored with the session row, so it lives exactly as long as the
	// session and is replaced when the session is rotated. An empty value means
	// the store did not persist the row's metadata, and a caller that protects
	// forms must then refuse the request instead of accepting it.
	csrf_token string
	// renew_due is set by validate when the session has aged past
	// reissue_after_days. Call validate_and_rotate or rotate to act on it.
	renew_due bool
}

// Sessions is the session facade: it binds a store, a configuration and a clock,
// so call sites neither pass four arguments nor reimplement the renewal rule.
pub struct Sessions {
pub:
	cfg SessionConfig
mut:
	store TokenStore
	clock fn () time.Time @[required]
}

// new_sessions builds a facade that reads the system clock.
pub fn new_sessions(mut store TokenStore, cfg SessionConfig) !Sessions {
	return new_sessions_with_clock(mut store, cfg, time.now)
}

// new_sessions_with_clock builds a facade with an injected clock, which is what
// tests and simulations use.
pub fn new_sessions_with_clock(mut store TokenStore, cfg SessionConfig, clock fn () time.Time) !Sessions {
	validate_session_config(cfg)!
	return Sessions{
		cfg:   cfg
		store: store
		clock: clock
	}
}

fn validate_session_config(cfg SessionConfig) ! {
	if cfg.validity_days <= 0 {
		return IError(Error{
			kind:   .invalid_config
			detail: 'SessionConfig.validity_days must be positive'
		})
	}
	if cfg.reissue_after_days < 0 {
		return IError(Error{
			kind:   .invalid_config
			detail: 'SessionConfig.reissue_after_days must not be negative'
		})
	}
	if cfg.sudo_minutes < 0 {
		return IError(Error{
			kind:   .invalid_config
			detail: 'SessionConfig.sudo_minutes must not be negative'
		})
	}
}

// start issues a session for a user. The returned `renewed_token` is the raw
// value for the cookie and `csrf_token` is the value a form of this session
// carries. The expiry is fixed here, so raising or lowering cfg.validity_days
// later only affects sessions issued after the change.
pub fn (mut s Sessions) start(user_id string) !SessionState {
	now := s.clock()
	caps := s.store.capabilities()
	expires_at := now_iso(now.add_days(s.cfg.validity_days))
	auth_at := if caps.authenticated_at { opt_str(now_iso(now)) } else { ?string(none) }
	state := s.issue(user_id, auth_at, expires_at, map[string]string{}, now)!
	s.notify_start(user_id)
	return state
}

// issue writes a new session row and returns its state. start and rotate share it
// so that a rotation reports on_rotate rather than a second on_start. The caller
// supplies the authentication instant and the absolute expiry, which is how a
// rotation keeps the original session lifetime and sudo window.
fn (mut s Sessions) issue(user_id string, authenticated_at ?string, expires_at string, base_metadata map[string]string, now time.Time) !SessionState {
	caps := s.store.capabilities()
	raw := random_token()!
	csrf := if caps.metadata { encode_token(random_token()!) } else { '' }
	mut metadata := map[string]string{}
	if caps.metadata {
		metadata = base_metadata.clone()
		for key, value in csrf_metadata(csrf) {
			metadata[key] = value
		}
	}
	mut expires_field := ?string(none)
	if caps.expires_at {
		expires_field = expires_at
	}
	mut auth_field := ?string(none)
	if caps.authenticated_at {
		auth_field = authenticated_at
	}
	stored := s.store.insert(NewToken{
		user_id:          user_id
		value:            hash_token(raw)
		context:          session_context
		authenticated_at: auth_field
		inserted_at:      now_iso(now)
		expires_at:       expires_field
		metadata:         metadata
	}) or { return s.store_failed(err) }
	return s.state(Session{
		id:               stored.id
		user_id:          user_id
		inserted_at:      stored.inserted_at
		authenticated_at: auth_field
		expires_at:       expires_at
	}, encode_token(raw), false, csrf, now)
}

// validate resolves a raw cookie value to a live session without writing. A
// malformed, expired or unknown value is a `SessionLookup` with a `miss`, never
// an error; a store that cannot answer is an error, so a broken lookup is not
// reported as an anonymous visitor. `renew_due` reports that the session has
// aged past `reissue_after_days`; act on it with `validate_and_rotate`, or with
// `rotate` inside the caller's own write unit.
pub fn (mut s Sessions) validate(raw_token string) !SessionLookup {
	raw := decode_token(raw_token) or {
		s.notify_miss(.malformed)
		return SessionLookup{ miss: .malformed }
	}
	found := s.store.find(hash_token(raw), session_context) or { return s.store_failed(err) }
	token := found.token or {
		s.notify_miss(.unknown)
		return SessionLookup{ miss: .unknown }
	}
	now := s.clock()
	inserted := parse_timestamp(token.inserted_at) or {
		s.notify_miss(.malformed)
		return SessionLookup{ miss: .malformed }
	}
	// A recorded expiry wins; a row written before the field existed keeps the
	// configured window.
	expires_at := token.expires_at or { now_iso(inserted.add_days(s.cfg.validity_days)) }
	expires := parse_timestamp(expires_at) or {
		s.notify_miss(.malformed)
		return SessionLookup{ miss: .malformed }
	}
	if expires.unix() <= now.unix() {
		s.notify_miss(.expired)
		return SessionLookup{ miss: .expired }
	}
	session := Session{
		id:               token.id
		user_id:          token.user_id
		inserted_at:      token.inserted_at
		authenticated_at: token.authenticated_at
		expires_at:       expires_at
	}
	return SessionLookup{
		state: s.state(session, '', s.needs_reissue(inserted, now), token.metadata[csrf_metadata_key] or { '' },
			now)
	}
}

// validate_and_rotate resolves a session and, when it has aged past
// `reissue_after_days`, rotates it transparently. The rotation is a write, so a
// caller that composes its own units of work uses `validate` and `rotate`
// instead. The caller must store `renewed_token` when it is set.
pub fn (mut s Sessions) validate_and_rotate(raw_token string) !SessionLookup {
	found := s.validate(raw_token)!
	state := found.state or { return found }
	if !state.renew_due {
		return found
	}
	rotated := s.rotate(raw_token) or {
		match kind_of(err) {
			.invalid_token { return SessionLookup{ miss: .unknown } }
			.expired_token { return SessionLookup{ miss: .expired } }
			else { return err }
		}
	}
	return SessionLookup{
		state: rotated
	}
}

// rotate replaces the session behind a raw cookie value with a fresh one. The
// old row is taken atomically, so a token that was revoked or already rotated
// cannot be turned into a live session; the new row keeps the original
// authentication instant, expiry and metadata. The caller's unit of work makes
// the take and the insert atomic together.
pub fn (mut s Sessions) rotate(raw_token string) !SessionState {
	raw := decode_token(raw_token) or {
		return IError(Error{
			kind: .invalid_token
		})
	}
	value := hash_token(raw)
	taken := s.store.take(value, session_context) or { return s.store_failed(err) }
	token := taken.token or {
		return IError(Error{
			kind: .invalid_token
		})
	}
	now := s.clock()
	inserted := parse_timestamp(token.inserted_at) or { return err }
	expires_at := token.expires_at or { now_iso(inserted.add_days(s.cfg.validity_days)) }
	expires := parse_timestamp(expires_at) or { return err }
	if expires.unix() <= now.unix() {
		return IError(Error{
			kind: .expired_token
		})
	}
	state := s.issue(token.user_id, token.authenticated_at, expires_at, token.metadata, now)!
	s.notify_rotate(token.user_id)
	return state
}

// end deletes the session behind a raw cookie value. Unknown values are ignored:
// logging out must be idempotent. The row is taken atomically, so the observer
// sees the user id of the row this call actually removed.
pub fn (mut s Sessions) end(raw_token string) ! {
	raw := decode_token(raw_token) or { return }
	value := hash_token(raw)
	taken := s.store.take(value, session_context) or { return s.store_failed(err) }
	token := taken.token or { return }
	s.notify_end(token.user_id)
}

// revoke_all ends every session of a user and leaves their other tokens alone:
// a pending password reset or e-mail change survives a "log out everywhere" and a
// password change. A bulk revocation reports no on_end: it is not a per-session
// event, and the observer cannot tell one from a single logout.
pub fn (mut s Sessions) revoke_all(user_id string) ! {
	s.store.delete_all(user_id, session_context) or { return s.store_failed(err) }
}

// is_fresh reports whether a session authenticated within `minutes`, which is
// the sudo check. `SessionState.fresh` already applies cfg.sudo_minutes; use
// this for a different window.
pub fn (s &Sessions) is_fresh(session Session, minutes int) bool {
	return s.is_fresh_at(session, minutes, s.clock())
}

fn (s &Sessions) is_fresh_at(session Session, minutes int, now time.Time) bool {
	stamp := session.authenticated_at or { return false }
	auth_time := parse_timestamp(stamp) or { return false }
	return auth_time.unix() > now.unix() - i64(minutes) * 60
}

// purge_expired drops expired rows. It is deliberately conservative: rows are
// removed once their expiry is older than the session validity window, so a row
// that carries a longer explicit expiry is never dropped early. Applications run
// it from whatever scheduler they already have.
pub fn (mut s Sessions) purge_expired() ! {
	now := s.clock()
	oldest := now.add_days(-s.cfg.validity_days)
	s.store.delete_expired(now_iso(oldest)) or { return s.store_failed(err) }
}

fn (s &Sessions) notify_start(user_id string) {
	if callback := s.cfg.observer.on_start {
		callback(user_id)
	}
}

fn (s &Sessions) notify_rotate(user_id string) {
	if callback := s.cfg.observer.on_rotate {
		callback(user_id)
	}
}

fn (s &Sessions) notify_end(user_id string) {
	if callback := s.cfg.observer.on_end {
		callback(user_id)
	}
}

fn (s &Sessions) notify_miss(miss SessionMiss) {
	if callback := s.cfg.observer.on_miss {
		callback(miss)
	}
}

// store_failed reports a store failure to the observer and hands the same error
// back, so observation never changes the result the caller sees.
fn (s &Sessions) store_failed(err IError) IError {
	if callback := s.cfg.observer.on_store_error {
		callback(err)
	}
	return err
}

fn (s &Sessions) state(session Session, renewed_token string, renew_due bool, csrf_token string, now time.Time) SessionState {
	expires := parse_timestamp(session.expires_at) or { now }
	remaining := expires.unix() - now.unix()
	return SessionState{
		session:         session
		renewed_token:   renewed_token
		fresh:           s.is_fresh_at(session, s.cfg.sudo_minutes, now)
		expires_at:      session.expires_at
		max_age_seconds: if remaining > 0 { int(remaining) } else { 0 }
		csrf_token:      csrf_token
		renew_due:       renew_due
	}
}

fn (s &Sessions) needs_reissue(inserted time.Time, now time.Time) bool {
	if s.cfg.reissue_after_days <= 0 {
		return false
	}
	return inserted.unix() <= now.unix() - i64(s.cfg.reissue_after_days) * 24 * 60 * 60
}
