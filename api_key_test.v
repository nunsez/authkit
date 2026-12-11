module authkit

import time

const test_start = i64(1767225600) // 2026-01-01T00:00:00Z

fn new_test_time(offset_hours i64) time.Time {
	return time.unix(test_start + offset_hours * 3600)
}

fn new_test_store() MemoryStore {
	return new_memory_store()
}

fn test_api_key_roundtrips_its_scopes() {
	mut store := new_test_store()
	issued := issue_api_key(mut store, '42', ['read', 'write'], new_test_time(0),
		default_api_key_config)!
	verified := verify_api_key(mut store, issued.token, new_test_time(1), default_api_key_config)!
	assert verified.user_id == '42'
	assert verified.scopes == ['read', 'write']
}

fn test_api_key_is_reusable() {
	mut store := new_test_store()
	issued := issue_api_key(mut store, '42', ['read'], new_test_time(0), default_api_key_config)!
	first := verify_api_key(mut store, issued.token, new_test_time(1), default_api_key_config)!
	second := verify_api_key(mut store, issued.token, new_test_time(2), default_api_key_config)!
	assert first.user_id == second.user_id
}

fn test_revoked_api_key_fails() {
	mut store := new_test_store()
	issued := issue_api_key(mut store, '42', ['read'], new_test_time(0), default_api_key_config)!
	revoke_api_key(mut store, issued.token)!
	mut revoked := false
	verify_api_key(mut store, issued.token, new_test_time(1), default_api_key_config) or {
		revoked = true
		assert kind_of(err) == .invalid_token
	}
	assert revoked, 'a revoked api key was accepted'
}

fn test_expired_api_key_fails() {
	mut store := new_test_store()
	issued := issue_api_key(mut store, '42', ['read'], new_test_time(0), default_api_key_config)!
	mut expired := false
	verify_api_key(mut store, issued.token, new_test_time(24 * 366), default_api_key_config) or {
		expired = true
		assert kind_of(err) == .expired_token
	}
	assert expired, 'an expired api key was accepted'
}

fn test_api_key_is_persisted_as_a_digest_only() {
	mut store := new_test_store()
	issued := issue_api_key(mut store, '42', ['read'], new_test_time(0), default_api_key_config)!
	rows := store.list('42', '')!
	assert rows.len == 1
	assert rows[0].value != issued.token, 'the raw key reached the store'
	assert rows[0].value == hash_token(decode_token(issued.token) or { panic('issued token does not decode') })
}

fn test_api_key_rejects_a_non_positive_lifetime() {
	mut store := new_test_store()
	if _ := issue_api_key(mut store, '42', ['read'], new_test_time(0), ApiKeyConfig{
		validity_days: 0
	}) {
		assert false, 'a non-positive lifetime was accepted'
	} else {
		assert kind_of(err) == .wrong_context
	}
}
