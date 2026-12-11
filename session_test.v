module authkit

import time

const test_start = i64(1767225600) // 2026-01-01T00:00:00Z
const day = i64(24)

fn new_test_time(offset_hours i64) time.Time {
	return time.unix(test_start + offset_hours * 3600)
}

fn new_test_store() MemoryStore {
	return new_memory_store()
}

fn new_test_sessions(mut store TokenStore, cfg SessionConfig, now time.Time) Sessions {
	return new_sessions_with_clock(mut store, cfg, fn [now] () time.Time {
		return now
	}) or { panic(err.msg()) }
}

fn test_new_sessions_rejects_invalid_configuration() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	for cfg in [
		SessionConfig{ validity_days: 0 },
		SessionConfig{ validity_days: -1 },
		SessionConfig{ reissue_after_days: -1 },
		SessionConfig{ sudo_minutes: -1 },
	] {
		if _ := new_sessions_with_clock(mut port, cfg, fn () time.Time {
			return new_test_time(0)
		}) {
			assert false, 'invalid session config was accepted: ${cfg}'
		} else {
			assert kind_of(err) == .invalid_config
		}
	}
}

// lookup resolves a raw value and fails the test on a store failure, so the
// assertions below speak only about the miss reason.
fn lookup(mut sessions Sessions, raw_token string) SessionLookup {
	return sessions.validate(raw_token) or {
		panic('unexpected store failure: ${err.msg()}')
	}
}

// state_of is the state of a live lookup, or a failed test.
fn state_of(mut sessions Sessions, raw_token string) SessionState {
	return lookup(mut sessions, raw_token).state or { panic('no session for ${raw_token}') }
}

// miss_of is the reason a raw value does not open a session.
fn miss_of(mut sessions Sessions, raw_token string) SessionMiss {
	return lookup(mut sessions, raw_token).miss
}

fn lookup_deferred(mut sessions Sessions, raw_token string) SessionLookup {
	return sessions.validate_deferred(raw_token) or {
		panic('unexpected store failure: ${err.msg()}')
	}
}

fn deferred_state_of(mut sessions Sessions, raw_token string) SessionState {
	return lookup_deferred(mut sessions, raw_token).state or {
		panic('no session for ${raw_token}')
	}
}

fn test_start_returns_the_raw_token_and_stores_only_its_digest() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut sessions := new_test_sessions(mut port, default_session_config, new_test_time(0))
	state := sessions.start('42')!
	assert state.session.user_id == '42'
	assert state.renewed_token.len > 0
	assert state.fresh
	assert state.max_age_seconds == 14 * 24 * 60 * 60
	assert state.expires_at.starts_with('2026-01-15')
	raw := decode_token(state.renewed_token) or { panic('token is not decodable') }
	row := store.find(hash_token(raw), session_context)!.token or { panic('row not found') }
	assert row.user_id == '42'
	assert row.value != state.renewed_token
	assert row.sent_to == none
}

fn test_validate_accepts_live_sessions_without_renewal() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut at_start := new_test_sessions(mut port, default_session_config, new_test_time(0))
	started := at_start.start('42')!
	mut later := new_test_sessions(mut port, default_session_config, new_test_time(day * 6))
	state := state_of(mut later, started.renewed_token)
	assert state.session.user_id == '42'
	assert state.renewed_token == ''
	assert state.fresh == false
}

fn test_validate_rejects_expired_tokens() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut at_start := new_test_sessions(mut port, default_session_config, new_test_time(0))
	started := at_start.start('42')!
	mut after_expiry := new_test_sessions(mut port, default_session_config, new_test_time(day * 15))
	assert miss_of(mut after_expiry, started.renewed_token) == .expired
}

fn test_validate_rejects_unknown_and_malformed_tokens() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut sessions := new_test_sessions(mut port, default_session_config, new_test_time(0))
	assert miss_of(mut sessions, '') == .malformed
	assert miss_of(mut sessions, 'garbage') == .malformed
	assert miss_of(mut sessions, encode_token(random_token()!)) == .unknown
}

fn test_validate_rejects_a_login_token() {
	// Contexts are isolated: a magic-link value must never open a session.
	mut store := new_test_store()
	raw := random_token()!
	store.insert(NewToken{
		user_id:     '42'
		value:       hash_token(raw)
		context:     login_context
		inserted_at: now_iso(new_test_time(0))
	})!
	mut port := TokenStore(store)
	mut sessions := new_test_sessions(mut port, default_session_config, new_test_time(0))
	assert miss_of(mut sessions, encode_token(raw)) == .unknown
}

fn test_validate_rotates_aged_sessions_transparently() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut at_start := new_test_sessions(mut port, default_session_config, new_test_time(0))
	started := at_start.start('42')!
	mut at_reissue := new_test_sessions(mut port, default_session_config, new_test_time(day * 7))
	state := state_of(mut at_reissue, started.renewed_token)
	assert state.renewed_token != ''
	assert state.renewed_token != started.renewed_token
	assert state.session.user_id == '42'
	// The rotated value is the one that works from now on.
	mut again_at_reissue := new_test_sessions(mut port, default_session_config, new_test_time(day * 7))
	assert miss_of(mut again_at_reissue, started.renewed_token) == .unknown
	mut rotated_check := new_test_sessions(mut port, default_session_config, new_test_time(day * 7))
	again := state_of(mut rotated_check, state.renewed_token)
	assert again.renewed_token == ''
	assert store.len() == 1
}

fn test_rotation_can_be_disabled() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	cfg := SessionConfig{
		reissue_after_days: 0
	}
	mut at_start := new_test_sessions(mut port, cfg, new_test_time(0))
	started := at_start.start('42')!
	mut later := new_test_sessions(mut port, cfg, new_test_time(day * 10))
	state := state_of(mut later, started.renewed_token)
	assert state.renewed_token == ''
}

fn test_end_is_idempotent() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut at_start := new_test_sessions(mut port, default_session_config, new_test_time(0))
	started := at_start.start('42')!
	mut sessions := new_test_sessions(mut port, default_session_config, new_test_time(0))
	sessions.end(started.renewed_token)!
	assert store.len() == 0
	assert miss_of(mut sessions, started.renewed_token) == .unknown
	sessions.end(started.renewed_token)!
	sessions.end('garbage')!
}

fn test_revoke_all_ends_every_session_of_a_user() {
	mut store := new_test_store()
	store.insert(NewToken{
		user_id:     '1'
		value:       'pending-reset'
		context:     reset_password_context
		inserted_at: now_iso(new_test_time(0))
	})!
	mut port := TokenStore(store)
	mut sessions := new_test_sessions(mut port, default_session_config, new_test_time(0))
	first := sessions.start('1')!
	second := sessions.start('1')!
	other := sessions.start('2')!
	sessions.revoke_all('1')!
	assert miss_of(mut sessions, first.renewed_token) == .unknown
	assert miss_of(mut sessions, second.renewed_token) == .unknown
	assert lookup(mut sessions, other.renewed_token).found()
	assert store.find('pending-reset', reset_password_context)!.token != none, 'revoking sessions killed a pending reset token'
}

fn test_fresh_reflects_the_sudo_window() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut at_start := new_test_sessions(mut port, default_session_config, new_test_time(0))
	started := at_start.start('42')!
	mut now := new_test_sessions(mut port, default_session_config, new_test_time(0))
	immediately := state_of(mut now, started.renewed_token)
	assert immediately.fresh
	// Default sudo window is 20 minutes.
	mut in_an_hour := new_test_sessions(mut port, default_session_config, new_test_time(1))
	late := state_of(mut in_an_hour, started.renewed_token)
	assert !late.fresh
	assert now.is_fresh(immediately.session, 10)
	assert !in_an_hour.is_fresh(immediately.session, 10)
}

fn test_expiry_is_derived_from_the_original_insertion() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut at_start := new_test_sessions(mut port, default_session_config, new_test_time(0))
	started := at_start.start('42')!
	mut in_two_days := new_test_sessions(mut port, default_session_config, new_test_time(day * 2))
	state := state_of(mut in_two_days, started.renewed_token)
	// The cookie must expire with the row, not 14 days after the last request.
	assert state.expires_at.starts_with('2026-01-15')
}

fn test_purge_expired_drops_only_old_rows() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut at_start := new_test_sessions(mut port, default_session_config, new_test_time(0))
	old := at_start.start('1')!
	mut in_ten_days := new_test_sessions(mut port, default_session_config, new_test_time(day * 10))
	fresh := in_ten_days.start('2')!
	mut sessions := new_test_sessions(mut port, default_session_config, new_test_time(day * 20))
	sessions.purge_expired()!
	assert miss_of(mut sessions, old.renewed_token) == .expired
	assert lookup(mut sessions, fresh.renewed_token).found()
}

fn test_live_sessions_keep_the_expiry_they_were_issued_with() {
	// The window is a policy at issue time, not at read time: raising it must not
	// resurrect old sessions and lowering it must not kill live ones.
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut at_start := new_test_sessions(mut port, default_session_config, new_test_time(0))
	started := at_start.start('42')!
	mut raised := new_test_sessions(mut port, SessionConfig{
		validity_days: 60
	}, new_test_time(day * 15))
	assert miss_of(mut raised, started.renewed_token) == .expired
	mut lowered := new_test_sessions(mut port, SessionConfig{
		validity_days: 1
	}, new_test_time(day * 2))
	assert lookup(mut lowered, started.renewed_token).found()
}

fn test_max_age_counts_down_from_the_recorded_expiry() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut at_start := new_test_sessions(mut port, default_session_config, new_test_time(0))
	started := at_start.start('42')!
	assert started.max_age_seconds == 14 * 24 * 60 * 60
	mut in_two_days := new_test_sessions(mut port, default_session_config, new_test_time(day * 2))
	state := state_of(mut in_two_days, started.renewed_token)
	assert state.max_age_seconds == 12 * 24 * 60 * 60
}

fn test_validate_deferred_reports_rotation_without_writing() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut at_start := new_test_sessions(mut port, default_session_config, new_test_time(0))
	started := at_start.start('42')!
	mut aged := new_test_sessions(mut port, default_session_config, new_test_time(day * 8))
	state := deferred_state_of(mut aged, started.renewed_token)
	assert state.renew_due
	assert state.renewed_token == ''
	// Nothing was written: the old row is still there and still valid.
	assert store.len() == 1
	assert lookup_deferred(mut aged, started.renewed_token).found()
	rotated := aged.rotate(started.renewed_token)!
	assert rotated.renewed_token != ''
	assert rotated.session.user_id == '42'
	assert !rotated.renew_due
	// Rotation keeps the absolute lifetime and the authentication instant, so it
	// neither extends the session nor reopens the sudo window.
	assert rotated.expires_at == started.expires_at
	assert rotated.session.authenticated_at == started.session.authenticated_at
	assert !rotated.fresh, 'rotation must not make an old session fresh again'
	assert rotated.csrf_token != started.csrf_token, 'rotation must replace the CSRF token'
	assert store.len() == 1
	assert !lookup_deferred(mut aged, started.renewed_token).found()
}

fn test_rotate_preserves_application_metadata() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	raw := random_token()!
	start := new_test_time(0)
	expiry := now_iso(start.add_days(14))
	store.insert(NewToken{
		user_id:          '42'
		value:            hash_token(raw)
		context:          session_context
		authenticated_at: now_iso(start)
		inserted_at:      now_iso(start)
		expires_at:       expiry
		metadata:         {
			'ip': '127.0.0.1'
		}
	})!
	mut sessions := new_test_sessions(mut port, default_session_config, new_test_time(day * 8))
	rotated := sessions.rotate(encode_token(raw))!
	assert rotated.session.authenticated_at or { '' } == now_iso(start)
	assert rotated.expires_at == expiry
	rows := store.list('42', session_context)!
	assert rows.len == 1
	assert rows[0].metadata['ip'] == '127.0.0.1', 'rotation lost application metadata'
	assert rows[0].expires_at or { '' } == expiry
}

fn test_validate_deferred_does_not_report_a_fresh_session() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut at_start := new_test_sessions(mut port, default_session_config, new_test_time(0))
	started := at_start.start('42')!
	state := deferred_state_of(mut at_start, started.renewed_token)
	assert !state.renew_due
}

fn test_rotate_rejects_a_malformed_token() {
	mut store := new_test_store()
	mut sessions := new_test_sessions(mut TokenStore(store), default_session_config, new_test_time(0))
	if _ := sessions.rotate('garbage') {
		assert false, 'a malformed token must not rotate'
	} else {
		assert kind_of(err) == .invalid_token
	}
}

// FailingStore is a TokenStore whose every operation fails, which is what a
// database outage looks like to the facade.
struct FailingStore {}

pub fn (s &FailingStore) find(value string, context string) !MaybeToken {
	return IError(Error{
		kind:   .store_failure
		detail: 'connection closed'
	})
}

pub fn (s &FailingStore) list(user_id string, context string) ![]Token {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (s &FailingStore) capabilities() StoreCapabilities {
	return StoreCapabilities{}
}

pub fn (mut s FailingStore) insert(t NewToken) !Token {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (mut s FailingStore) take(value string, context string) !MaybeToken {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (mut s FailingStore) update(id int, patch TokenPatch) !MaybeToken {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (mut s FailingStore) delete(value string, context string) ! {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (mut s FailingStore) delete_all(user_id string, context string) ! {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (mut s FailingStore) delete_all_contexts(user_id string) ! {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (mut s FailingStore) delete_expired(before string) ! {
	return IError(Error{
		kind: .store_failure
	})
}

fn test_validate_reports_a_store_failure() {
	// A broken lookup must not authenticate anyone, and it must not look like an
	// anonymous visitor either: the caller has to be able to answer 503.
	mut store := FailingStore{}
	mut port := TokenStore(store)
	mut sessions := new_test_sessions(mut port, default_session_config, new_test_time(0))
	if _ := sessions.validate(encode_token(random_token()!)) {
		assert false, 'a store failure must not resolve to a session'
	} else {
		assert kind_of(err) == .store_failure
	}
}

fn test_validate_deferred_reports_a_store_failure() {
	mut store := FailingStore{}
	mut port := TokenStore(store)
	mut sessions := new_test_sessions(mut port, default_session_config, new_test_time(0))
	if _ := sessions.validate_deferred(encode_token(random_token()!)) {
		assert false, 'a store failure must not resolve to a session'
	} else {
		assert kind_of(err) == .store_failure
	}
}

fn test_start_issues_a_csrf_token_that_lives_with_the_session() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut sessions := new_test_sessions(mut port, default_session_config, new_test_time(0))
	started := sessions.start('42')!
	assert started.csrf_token != ''
	assert csrf_verify(started.csrf_token, started.csrf_token)
	assert !csrf_verify(started.csrf_token, started.csrf_token + 'x')
	assert !csrf_verify(started.csrf_token, '')
	assert !csrf_verify('', started.csrf_token)

	// The token is stored with the row, so a later lookup returns the same one.
	mut later := new_test_sessions(mut port, default_session_config, new_test_time(day))
	assert state_of(mut later, started.renewed_token).csrf_token == started.csrf_token

	// Two sessions of one user do not share a token.
	other := sessions.start('42')!
	assert other.csrf_token != started.csrf_token
}

fn test_csrf_token_is_replaced_when_the_session_is_rotated() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut at_start := new_test_sessions(mut port, default_session_config, new_test_time(0))
	started := at_start.start('42')!
	mut at_reissue := new_test_sessions(mut port, default_session_config, new_test_time(day * 7))
	rotated := state_of(mut at_reissue, started.renewed_token)
	assert rotated.renewed_token != ''
	assert rotated.csrf_token != ''
	assert rotated.csrf_token != started.csrf_token
}

fn test_csrf_token_is_empty_when_the_store_drops_metadata() {
	// A table without the metadata column persists no token. The facade reports
	// that as an empty value, and csrf_verify fails closed on it.
	mut store := new_test_store()
	raw := random_token()!
	store.insert(NewToken{
		user_id:     '42'
		value:       hash_token(raw)
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
		expires_at:  now_iso(new_test_time(0).add_days(14))
	})!
	mut port := TokenStore(store)
	mut sessions := new_test_sessions(mut port, default_session_config, new_test_time(0))
	state := state_of(mut sessions, encode_token(raw))
	assert state.csrf_token == ''
	assert !csrf_verify(state.csrf_token, 'anything')
}

// ObserverLog collects lifecycle events so a test can assert their order.
@[heap]
struct ObserverLog {
mut:
	events []string
}

fn (mut l ObserverLog) record(event string) {
	l.events << event
}

fn new_recording_config(mut log ObserverLog) SessionConfig {
	return SessionConfig{
		observer: SessionObserver{
			on_start:       fn [mut log] (user_id string) { log.record('start:${user_id}') }
			on_rotate:      fn [mut log] (user_id string) { log.record('rotate:${user_id}') }
			on_end:         fn [mut log] (user_id string) { log.record('end:${user_id}') }
			on_miss:        fn [mut log] (miss SessionMiss) { log.record('miss:${miss.str()}') }
			on_store_error: fn [mut log] (err IError) {
				log.record('store_error:${kind_of(err).str()}')
			}
		}
	}
}

fn test_observer_records_the_session_lifecycle() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut log := ObserverLog{}
	cfg := new_recording_config(mut log)
	mut at_start := new_sessions_with_clock(mut port, cfg, fn () time.Time {
		return new_test_time(0)
	})!
	started := at_start.start('1')!
	mut aged := new_sessions_with_clock(mut port, cfg, fn () time.Time {
		return new_test_time(24 * 8)
	})!
	rotated := aged.validate(started.renewed_token)!.state or { panic('session not found') }
	assert rotated.renewed_token != '', 'an aged session must rotate'
	aged.end(rotated.renewed_token)!
	assert !aged.validate(rotated.renewed_token)!.found()
	assert log.events == ['start:1', 'rotate:1', 'end:1', 'miss:unknown']
}

fn test_observer_reports_a_store_failure() {
	mut store := FailingStore{}
	mut log := ObserverLog{}
	cfg := new_recording_config(mut log)
	mut sessions := new_sessions_with_clock(mut store, cfg, fn () time.Time {
		return new_test_time(0)
	})!
	if _ := sessions.validate(encode_token(random_token()!)) {
		assert false, 'a store failure must not resolve a session'
	} else {
		assert kind_of(err) == .store_failure
	}
	assert log.events == ['store_error:store_failure']
}

fn test_zero_observer_is_silent() {
	// The default configuration observes nothing; a lifecycle must still work.
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut sessions := new_test_sessions(mut port, default_session_config, new_test_time(0))
	started := sessions.start('1')!
	sessions.end(started.renewed_token)!
	assert !sessions.validate(started.renewed_token)!.found()
}
