module authkit

import time

const test_start = i64(1767225600) // 2026-01-01T00:00:00Z

fn new_test_time(offset_minutes i64) time.Time {
	return time.unix(test_start + offset_minutes * 60)
}

fn new_test_store() MemoryStore {
	return new_memory_store()
}

fn test_issue_email_token_stores_only_the_digest() {
	mut store := new_test_store()
	issued := issue_email_token(mut store, '42', 'user@example.com', login_token_config, new_test_time(0))!
	assert issued.token.len > 0
	assert issued.sent_to == 'user@example.com'
	raw := decode_token(issued.token) or { panic('token is not decodable') }
	row := store.find(hash_token(raw), login_context)!.token or { panic('row not found') }
	assert row.user_id == '42'
	assert row.sent_to or { '' } == 'user@example.com'
	assert row.authenticated_at == none
}

fn test_peek_keeps_the_token_usable() {
	mut store := new_test_store()
	issued := issue_email_token(mut store, '42', 'user@example.com', login_token_config, new_test_time(0))!
	token := peek_email_token(mut store, issued.token, login_token_config, new_test_time(1))!
	assert token.user_id == '42'
	assert token.matches_email('user@example.com')
	assert !token.matches_email('other@example.com')
	assert store.len() == 1
}

fn test_consume_email_token_is_single_use() {
	mut store := new_test_store()
	issued := issue_email_token(mut store, '42', 'user@example.com', login_token_config, new_test_time(0))!
	consume_email_token(mut store, issued.token, login_token_config, new_test_time(1))!
	assert store.len() == 0
	second := consume_email_token(mut store, issued.token, login_token_config, new_test_time(1)) or {
		assert kind_of(err) == .invalid_token
		return
	}
	assert false, 'a consumed token was accepted twice: ${second.user_id}'
}

fn test_email_token_expires() {
	mut store := new_test_store()
	issued := issue_email_token(mut store, '42', 'user@example.com', login_token_config, new_test_time(0))!
	assert peek_email_token(mut store, issued.token, login_token_config, new_test_time(14)) != none
	expired := peek_email_token(mut store, issued.token, login_token_config, new_test_time(16)) or {
		assert kind_of(err) == .expired_token
		return
	}
	assert false, 'an expired token was accepted for user ${expired.user_id}'
}

fn test_email_token_rejects_another_context() {
	mut store := new_test_store()
	issued := issue_email_token(mut store, '42', 'user@example.com', login_token_config, new_test_time(0))!
	assert peek_email_token(mut store, issued.token, update_email_token_config, new_test_time(1)) == none
	assert peek_email_token(mut store, issued.token, login_token_config, new_test_time(1)) != none
}

fn test_email_token_rejects_malformed_values() {
	mut store := new_test_store()
	assert peek_email_token(mut store, '', login_token_config, new_test_time(0)) == none
	assert peek_email_token(mut store, 'garbage', login_token_config, new_test_time(0)) == none
	assert peek_email_token(mut store, encode_token(random_token()!), login_token_config, new_test_time(0)) == none
}

fn test_issue_email_token_requires_a_context() {
	mut store := new_test_store()
	issued := issue_email_token(mut store, '42', 'user@example.com', EmailTokenConfig{}, new_test_time(0)) or {
		assert kind_of(err) == .wrong_context
		return
	}
	assert false, 'a token was issued without a context: ${issued.token}'
}

fn test_issue_email_token_rejects_a_non_positive_lifetime() {
	mut store := new_test_store()
	if _ := issue_email_token(mut store, '42', 'user@example.com', EmailTokenConfig{
		context:          login_context
		validity_minutes: 0
	}, new_test_time(0)) {
		assert false, 'a non-positive lifetime was accepted'
	} else {
		assert kind_of(err) == .invalid_config
	}
}

fn test_issue_email_token_requires_a_sent_to_column() {
	mut store := FailingEmailStore{}
	if _ := issue_email_token(mut store, '42', 'user@example.com', login_token_config, new_test_time(0)) {
		assert false, 'a store without sent_to accepted an e-mail token'
	} else {
		assert kind_of(err) == .unsupported_schema
	}
}

fn test_email_tokens_do_not_leak_between_users() {
	mut store := new_test_store()
	first := issue_email_token(mut store, '1', 'first@example.com', login_token_config, new_test_time(0))!
	second := issue_email_token(mut store, '2', 'second@example.com', login_token_config, new_test_time(0))!
	assert first.token != second.token
	consume_email_token(mut store, first.token, login_token_config, new_test_time(1))!
	remaining := peek_email_token(mut store, second.token, login_token_config, new_test_time(1))!
	assert remaining.user_id == '2'
}

fn test_live_email_tokens_keep_the_expiry_they_were_issued_with() {
	mut store := new_test_store()
	issued := issue_email_token(mut store, '42', 'user@example.com', login_token_config, new_test_time(0))!
	// A later deployment raises the window; the live token keeps its own expiry.
	longer := EmailTokenConfig{
		context:          login_context
		validity_minutes: 60
	}
	assert peek_email_token(mut store, issued.token, longer, new_test_time(30)) == none
	assert peek_email_token(mut store, issued.token, login_token_config, new_test_time(14)) != none
}

// FailingEmailStore answers every lookup with a store failure.
struct FailingEmailStore {}

pub fn (s &FailingEmailStore) find(value string, context string) !MaybeToken {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (s &FailingEmailStore) list(user_id string, context string) ![]Token {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (s &FailingEmailStore) capabilities() StoreCapabilities {
	return StoreCapabilities{}
}

pub fn (mut s FailingEmailStore) insert(t NewToken) !Token {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (mut s FailingEmailStore) take(value string, context string) !MaybeToken {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (mut s FailingEmailStore) update(id int, patch TokenPatch) !MaybeToken {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (mut s FailingEmailStore) delete(value string, context string) ! {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (mut s FailingEmailStore) delete_all(user_id string, context string) ! {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (mut s FailingEmailStore) delete_all_contexts(user_id string) ! {
	return IError(Error{
		kind: .store_failure
	})
}

pub fn (mut s FailingEmailStore) delete_expired(before string) ! {
	return IError(Error{
		kind: .store_failure
	})
}

fn test_peek_reports_a_store_failure() {
	// An outage must not be reported as an invalid link: the page has to answer
	// with a server error, not tell the user their link is wrong.
	mut store := FailingEmailStore{}
	if _ := peek_email_token(mut store, encode_token(random_token()!),
		login_token_config, new_test_time(0))
	{
		assert false, 'a store failure must not resolve to a token'
	} else {
		assert kind_of(err) == .store_failure
	}
}

fn test_consume_reports_a_store_failure() {
	mut store := FailingEmailStore{}
	if _ := consume_email_token(mut store, encode_token(random_token()!),
		login_token_config, new_test_time(0))
	{
		assert false, 'a store failure must not consume a token'
	} else {
		assert kind_of(err) == .store_failure
	}
}
