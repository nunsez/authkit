module authkit

import time

const test_start = i64(1767225600) // 2026-01-01T00:00:00Z

fn new_test_time(offset_hours i64) time.Time {
	return time.unix(test_start + offset_hours * 3600)
}

fn new_test_store() MemoryStore {
	return new_memory_store()
}

fn new_test_sessions(mut store TokenStore, cfg SessionConfig, now time.Time) Sessions {
	return new_sessions_with_clock(mut store, cfg, fn [now] () time.Time {
		return now
	})
}

fn test_remember_token_is_single_use() {
	mut store := new_test_store()
	issued := issue_remember_token(mut store, '42', new_test_time(0), default_remember_config)!
	user_id := consume_remember_token(mut store, issued.token, new_test_time(1),
		default_remember_config)!
	assert user_id == '42'
	mut reused := false
	consume_remember_token(mut store, issued.token, new_test_time(2), default_remember_config) or {
		reused = true
		assert kind_of(err) == .invalid_token
	}
	assert reused, 'a consumed remember token was accepted twice'
}

fn test_remember_token_expires() {
	mut store := new_test_store()
	issued := issue_remember_token(mut store, '42', new_test_time(0), default_remember_config)!
	mut expired := false
	consume_remember_token(mut store, issued.token, new_test_time(24 * 31),
		default_remember_config) or {
		expired = true
		assert kind_of(err) == .expired_token
	}
	assert expired, 'an expired remember token was accepted'
}

fn test_revoking_remember_tokens_kills_them() {
	mut store := new_test_store()
	issued := issue_remember_token(mut store, '42', new_test_time(0), default_remember_config)!
	revoke_remember_tokens(mut store, '42')!
	mut revoked := false
	consume_remember_token(mut store, issued.token, new_test_time(1), default_remember_config) or {
		revoked = true
		assert kind_of(err) == .invalid_token
	}
	assert revoked, 'a revoked remember token was accepted'
}

fn test_remember_token_cannot_open_a_session_by_itself() {
	// The persistent token is not a session token: contexts keep them apart.
	mut store := new_test_store()
	issued := issue_remember_token(mut store, '42', new_test_time(0), default_remember_config)!
	mut port := TokenStore(store)
	mut sessions := new_test_sessions(mut port, default_session_config, new_test_time(1))
	assert !sessions.validate(issued.token)!.found(), 'a remember token was accepted as a session'
}

fn test_remember_token_reissues_a_session_after_the_session_expired() {
	mut store := new_test_store()
	mut port := TokenStore(store)
	mut at_start := new_test_sessions(mut port, default_session_config, new_test_time(0))
	session := at_start.start('42')!
	remember := issue_remember_token(mut store, '42', new_test_time(0), default_remember_config)!
	mut later := new_test_sessions(mut port, default_session_config, new_test_time(24 * 20))
	assert !later.validate(session.renewed_token)!.found(), 'the session should have expired'
	user_id := consume_remember_token(mut store, remember.token, new_test_time(24 * 20),
		default_remember_config)!
	renewed := later.start(user_id)!
	assert renewed.session.user_id == '42'
	assert later.validate(renewed.renewed_token)!.found(), 'the reissued session does not resolve'
}
