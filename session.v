module authkit

import time

// SessionConfig controls session lifetime and the sudo window.
pub struct SessionConfig {
pub:
	validity_days int = 14
	// reissue_after_days is the age at which a session token is rotated. Zero
	// disables rotation.
	reissue_after_days int = 7
	// sudo_minutes is how long after authentication a session may perform
	// sensitive actions without re-authenticating.
	sudo_minutes int = 20
}

// default_session_config is the configuration most applications want.
pub const default_session_config = SessionConfig{}

// Session is an authenticated session. The raw token is never part of it: the
// caller owns the cookie.
pub struct Session {
pub:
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

// SessionLookup is the result of validate and validate_deferred. `state` is an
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
	// renew_due is set by validate_deferred when the session has aged past
	// reissue_after_days. Call rotate to act on it.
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
pub fn new_sessions(mut store TokenStore, cfg SessionConfig) Sessions {
	return new_sessions_with_clock(mut store, cfg, time.now)
}

// new_sessions_with_clock builds a facade with an injected clock, which is what
// tests and simulations use.
pub fn new_sessions_with_clock(mut store TokenStore, cfg SessionConfig, clock fn () time.Time) Sessions {
	return Sessions{
		cfg:   cfg
		store: store
		clock: clock
	}
}

// start issues a session for a user. The returned `renewed_token` is the raw
// value for the cookie and `csrf_token` is the value a form of this session
// carries. The expiry is fixed here, so raising or lowering cfg.validity_days
// later only affects sessions issued after the change.
pub fn (mut s Sessions) start(user_id string) !SessionState {
	raw := random_token()!
	csrf := encode_token(random_token()!)
	now := s.clock()
	stamp := now_iso(now)
	expires_at := now_iso(now.add_days(s.cfg.validity_days))
	s.store.insert(NewToken{
		user_id:          user_id
		value:            hash_token(raw)
		context:          session_context
		authenticated_at: stamp
		inserted_at:      stamp
		expires_at:       expires_at
		metadata:         csrf_metadata(csrf)
	})!
	return s.state(Session{
		user_id:          user_id
		inserted_at:      stamp
		authenticated_at: stamp
		expires_at:       expires_at
	}, encode_token(raw), false, csrf)
}

// validate resolves a raw cookie value to a live session. A malformed, expired
// or unknown value is a `SessionLookup` with a `miss`, never an error; a store
// that cannot answer is an error, so a broken lookup is not reported as an
// anonymous visitor. An aged session is rotated transparently, the caller only
// has to store `renewed_token` when it is set.
pub fn (mut s Sessions) validate(raw_token string) !SessionLookup {
	found := s.validate_deferred(raw_token)!
	state := found.state or { return found }
	if !state.renew_due {
		return found
	}
	rotated := s.rotate(raw_token, state.session)!
	return SessionLookup{
		state: rotated
	}
}

// validate_deferred resolves a session like validate but never writes: it
// reports `renew_due` instead of rotating. Applications that need the rotation to
// be atomic with their own statements call this inside a read unit and then
// rotate inside a write unit.
pub fn (mut s Sessions) validate_deferred(raw_token string) !SessionLookup {
	raw := decode_token(raw_token) or { return SessionLookup{ miss: .malformed } }
	found := s.store.find(hash_token(raw), session_context)!
	token := found.token or { return SessionLookup{ miss: .unknown } }
	now := s.clock()
	inserted := parse_timestamp(token.inserted_at) or { return SessionLookup{ miss: .malformed } }
	// A recorded expiry wins; a row written before the field existed keeps the
	// configured window.
	expires_at := token.expires_at or { now_iso(inserted.add_days(s.cfg.validity_days)) }
	expires := parse_timestamp(expires_at) or { return SessionLookup{ miss: .malformed } }
	if expires.unix() <= now.unix() {
		return SessionLookup{ miss: .expired }
	}
	session := Session{
		user_id:          token.user_id
		inserted_at:      token.inserted_at
		authenticated_at: token.authenticated_at
		expires_at:       expires_at
	}
	return SessionLookup{
		state: s.state(session, '', s.needs_reissue(inserted, now), token.metadata[csrf_metadata_key] or { '' })
	}
}

// rotate replaces the session behind a raw cookie value with a fresh one. The
// old row is deleted first, so the caller's unit of work makes both steps atomic.
pub fn (mut s Sessions) rotate(raw_token string, session Session) !SessionState {
	raw := decode_token(raw_token) or {
		return IError(Error{
			kind: .invalid_token
		})
	}
	s.store.delete(hash_token(raw), session_context)!
	return s.start(session.user_id)!
}

// end deletes the session behind a raw cookie value. Unknown values are ignored:
// logging out must be idempotent.
pub fn (mut s Sessions) end(raw_token string) ! {
	raw := decode_token(raw_token) or { return }
	s.store.delete(hash_token(raw), session_context)!
}

// revoke_all ends every session of a user and leaves their other tokens alone:
// a pending password reset or e-mail change survives a "log out everywhere" and a
// password change.
pub fn (mut s Sessions) revoke_all(user_id string) ! {
	s.store.delete_all(user_id, session_context)!
}

// is_fresh reports whether a session authenticated within `minutes`, which is
// the sudo check. `SessionState.fresh` already applies cfg.sudo_minutes; use
// this for a different window.
pub fn (s &Sessions) is_fresh(session Session, minutes int) bool {
	stamp := session.authenticated_at or { return false }
	auth_time := parse_timestamp(stamp) or { return false }
	return auth_time.unix() > s.clock().unix() - i64(minutes) * 60
}

// purge_expired drops expired rows. It is deliberately conservative: rows are
// removed once their expiry is older than the session validity window, so a row
// that carries a longer explicit expiry is never dropped early. Applications run
// it from whatever scheduler they already have.
pub fn (mut s Sessions) purge_expired() ! {
	oldest := s.clock().add_days(-s.cfg.validity_days)
	s.store.delete_expired(now_iso(oldest))!
}

fn (s &Sessions) state(session Session, renewed_token string, renew_due bool, csrf_token string) SessionState {
	now := s.clock()
	expires := parse_timestamp(session.expires_at) or { now }
	remaining := expires.unix() - now.unix()
	return SessionState{
		session:         session
		renewed_token:   renewed_token
		fresh:           s.is_fresh(session, s.cfg.sudo_minutes)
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

// now_iso formats a timestamp the way the store persists it: ISO-8601 UTC with
// microseconds.
pub fn now_iso(t time.Time) string {
	return t.local_to_utc().format_rfc3339_micro()
}

// parse_timestamp accepts the RFC3339/ISO-8601 forms found in stored rows.
pub fn parse_timestamp(s string) !time.Time {
	if s == '' {
		return error('empty timestamp')
	}
	normalized := s.replace(' ', 'T')
	if normalized.ends_with('Z') || normalized.contains('+') {
		return time.parse_rfc3339(normalized)
	}
	return time.parse_iso8601(normalized)
}
