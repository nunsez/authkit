module storetest

import authkit
import time

// The store contract is one definition of correctness that every adapter runs.
// An adapter's own test file keeps what is specific to it (schema probing, a
// legacy table, concurrency); everything that any authkit.TokenStore must do
// lives here.
//
// This package holds no runtime code. The adapters that need no server run it
// from their own test package here; the PostgreSQL adapter imports it from
// pg_store, so `v test .` does not pull libpq into every package.

pub type ContractStoreFactory = fn () !authkit.TokenStore

const test_start = i64(1767225600) // 2026-01-01T00:00:00Z

fn new_test_time(offset_hours i64) time.Time {
	return time.unix(test_start + offset_hours * 3600)
}

pub fn run_store_contract(factory ContractStoreFactory) ! {
	contract_insert_and_find(factory)!
	contract_insert_returns_the_stored_row(factory)!
	contract_insert_rejects_a_duplicate(factory)!
	contract_take_consumes_the_row(factory)!
	contract_scopes_lookups_by_context(factory)!
	contract_keeps_sent_to(factory)!
	contract_keeps_metadata(factory)!
	contract_lists_a_users_rows_by_context(factory)!
	contract_lists_newest_first(factory)!
	contract_update_changes_only_the_patched_fields(factory)!
	contract_update_reports_a_missing_row(factory)!
	contract_delete_and_scoped_delete_all(factory)!
	contract_delete_all_rejects_an_empty_context(factory)!
	contract_delete_all_contexts(factory)!
	contract_delete_expired_uses_the_recorded_expiry(factory)!
	contract_reports_the_optional_columns(factory)!
}

fn contract_insert_and_find(factory ContractStoreFactory) ! {
	mut store := factory()!
	raw := authkit.random_token()!
	inserted := store.insert(authkit.NewToken{
		user_id:          '7'
		value:            authkit.hash_token(raw)
		context:          authkit.session_context
		authenticated_at: authkit.now_iso(new_test_time(0))
		inserted_at:      authkit.now_iso(new_test_time(0))
	})!
	found := store.find(authkit.hash_token(raw), authkit.session_context)!.token or {
		panic('row not found')
	}
	assert inserted.id == found.id
	assert found.user_id == '7'
	assert found.context == authkit.session_context
	assert found.sent_to == none
	assert found.authenticated_at or { '' } == authkit.now_iso(new_test_time(0))
	assert found.inserted_at == authkit.now_iso(new_test_time(0))
}

fn contract_insert_returns_the_stored_row(factory ContractStoreFactory) ! {
	mut store := factory()!
	raw := authkit.random_token()!
	value := authkit.hash_token(raw)
	inserted := store.insert(authkit.NewToken{
		user_id:     '7'
		value:       value
		context:     authkit.session_context
		sent_to:     'user@example.com'
		inserted_at: authkit.now_iso(new_test_time(0))
		metadata:    {
			'ip': '127.0.0.1'
		}
	})!
	assert inserted.id > 0, 'insert must return the assigned id'
	assert inserted.user_id == '7'
	assert inserted.value == value
	assert inserted.context == authkit.session_context
	assert inserted.sent_to or { '' } == 'user@example.com'
	assert inserted.metadata['ip'] == '127.0.0.1'
}

fn contract_insert_rejects_a_duplicate(factory ContractStoreFactory) ! {
	mut store := factory()!
	value := authkit.hash_token(authkit.random_token()!)
	token := authkit.NewToken{
		user_id:     '7'
		value:       value
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
	}
	store.insert(token)!
	if _ := store.insert(token) {
		assert false, 'a duplicate digest in one context was accepted'
	} else {
		assert authkit.kind_of(err) == .store_failure
	}
}

fn contract_take_consumes_the_row(factory ContractStoreFactory) ! {
	mut store := factory()!
	value := authkit.hash_token(authkit.random_token()!)
	store.insert(authkit.NewToken{
		user_id:     '7'
		value:       value
		context:     authkit.login_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	taken := store.take(value, authkit.login_context)!.token or { panic('row not taken') }
	assert taken.user_id == '7'
	assert store.find(value, authkit.login_context)!.token == none, 'take must remove the row'
	again := store.take(value, authkit.login_context)!
	assert again.token == none, 'take must not return the same row twice'
	missing := store.take(authkit.hash_token(authkit.random_token()!), authkit.login_context)!
	assert missing.token == none, 'a missing row must yield none'
}

fn contract_scopes_lookups_by_context(factory ContractStoreFactory) ! {
	mut store := factory()!
	value := authkit.hash_token(authkit.random_token()!)
	store.insert(authkit.NewToken{
		user_id:     '7'
		value:       value
		context:     authkit.login_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	assert store.find(value, authkit.session_context)!.token == none
	assert store.find(value, authkit.login_context)!.token != none
}

fn contract_keeps_sent_to(factory ContractStoreFactory) ! {
	mut store := factory()!
	value := authkit.hash_token(authkit.random_token()!)
	store.insert(authkit.NewToken{
		user_id:     '7'
		value:       value
		context:     authkit.update_email_context
		sent_to:     'new@example.com'
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	found := store.find(value, authkit.update_email_context)!.token or {
		panic('row not found')
	}
	assert found.sent_to or { '' } == 'new@example.com'
}

fn contract_keeps_metadata(factory ContractStoreFactory) ! {
	mut store := factory()!
	value := authkit.hash_token(authkit.random_token()!)
	store.insert(authkit.NewToken{
		user_id:     '7'
		value:       value
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
		metadata:    {
			'ip':         '127.0.0.1'
			'user_agent': 'test'
		}
	})!
	found := store.find(value, authkit.session_context)!.token or {
		panic('row not found')
	}
	assert found.metadata['ip'] == '127.0.0.1'
	assert found.metadata['user_agent'] == 'test'
}

fn contract_lists_a_users_rows_by_context(factory ContractStoreFactory) ! {
	mut store := factory()!
	for context in [authkit.session_context, authkit.session_context, authkit.update_email_context] {
		store.insert(authkit.NewToken{
			user_id:     '1'
			value:       authkit.hash_token(authkit.random_token()!)
			context:     context
			inserted_at: authkit.now_iso(new_test_time(0))
		})!
	}
	store.insert(authkit.NewToken{
		user_id:     '2'
		value:       authkit.hash_token(authkit.random_token()!)
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	sessions := store.list('1', authkit.session_context)!
	assert sessions.len == 2, 'context filter returned ${sessions.len} rows'
	for row in sessions {
		assert row.context == authkit.session_context
		assert row.user_id == '1'
	}
	all := store.list('1', '')!
	assert all.len == 3, 'an empty context must match every context, got ${all.len}'
	assert store.list('3', '')!.len == 0, 'an unknown user must yield an empty list'
}

fn contract_lists_newest_first(factory ContractStoreFactory) ! {
	mut store := factory()!
	first := authkit.hash_token(authkit.random_token()!)
	second := authkit.hash_token(authkit.random_token()!)
	store.insert(authkit.NewToken{
		user_id:     '1'
		value:       first
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	store.insert(authkit.NewToken{
		user_id:     '1'
		value:       second
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(1))
	})!
	rows := store.list('1', authkit.session_context)!
	assert rows.len == 2
	assert rows[0].value == second, 'the newest row must come first'
	assert rows[1].value == first
}

fn contract_update_changes_only_the_patched_fields(factory ContractStoreFactory) ! {
	mut store := factory()!
	value := authkit.hash_token(authkit.random_token()!)
	store.insert(authkit.NewToken{
		user_id:          '1'
		value:            value
		context:          authkit.session_context
		authenticated_at: authkit.now_iso(new_test_time(0))
		inserted_at:      authkit.now_iso(new_test_time(0))
		expires_at:       authkit.now_iso(new_test_time(1))
		metadata:         {
			'ip': '127.0.0.1'
		}
	})!
	row := store.find(value, authkit.session_context)!.token or { panic('row not found') }
	updated := store.update(row.id, authkit.TokenPatch{
		expires_at: authkit.now_iso(new_test_time(48))
		metadata:   {
			'last_seen': authkit.now_iso(new_test_time(48))
		}
	})!.token or { panic('row not found after update') }
	assert updated.id == row.id
	assert updated.expires_at or { '' } == authkit.now_iso(new_test_time(48))
	assert updated.authenticated_at or { '' } == authkit.now_iso(new_test_time(0)), 'an unpatched field changed'
	assert updated.metadata['last_seen'] != '', 'the patched metadata was lost'
	assert 'ip' !in updated.metadata, 'metadata must be replaced, not merged'
}

fn contract_update_reports_a_missing_row(factory ContractStoreFactory) ! {
	mut store := factory()!
	missing := store.update(999, authkit.TokenPatch{
		expires_at: authkit.now_iso(new_test_time(1))
	})!
	assert missing.token == none, 'a missing id must yield none, not an error'
	unchanged := store.update(999, authkit.TokenPatch{})!
	assert unchanged.token == none
}

fn contract_delete_and_scoped_delete_all(factory ContractStoreFactory) ! {
	mut store := factory()!
	first := authkit.hash_token(authkit.random_token()!)
	second := authkit.hash_token(authkit.random_token()!)
	store.insert(authkit.NewToken{
		user_id:     '1'
		value:       first
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	store.insert(authkit.NewToken{
		user_id:     '1'
		value:       second
		context:     authkit.login_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	store.insert(authkit.NewToken{
		user_id:     '2'
		value:       authkit.hash_token(authkit.random_token()!)
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	store.delete(first, authkit.session_context)!
	assert store.find(first, authkit.session_context)!.token == none
	assert store.find(second, authkit.login_context)!.token != none, 'delete removed another context'
	store.delete_all('1', authkit.login_context)!
	assert store.find(second, authkit.login_context)!.token == none
	assert store.list('2', '')!.len == 1, 'delete_all touched another user'
}

fn contract_delete_all_rejects_an_empty_context(factory ContractStoreFactory) ! {
	// "Log out everywhere" must not kill a pending reset or e-mail-change token.
	mut store := factory()!
	reset := authkit.hash_token(authkit.random_token()!)
	store.insert(authkit.NewToken{
		user_id:     '1'
		value:       reset
		context:     authkit.reset_password_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	if _ := store.delete_all('1', '') {
		assert false, 'an empty context must be rejected'
	} else {
		assert authkit.kind_of(err) == .wrong_context
	}
	assert store.find(reset, authkit.reset_password_context)!.token != none, 'a rejected delete_all must not remove anything'
}

fn contract_delete_all_contexts(factory ContractStoreFactory) ! {
	// A password change or an account wipe removes every flow, not one context.
	mut store := factory()!
	store.insert(authkit.NewToken{
		user_id:     '1'
		value:       authkit.hash_token(authkit.random_token()!)
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	store.insert(authkit.NewToken{
		user_id:     '1'
		value:       authkit.hash_token(authkit.random_token()!)
		context:     authkit.login_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	store.insert(authkit.NewToken{
		user_id:     '2'
		value:       authkit.hash_token(authkit.random_token()!)
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	store.delete_all_contexts('1')!
	assert store.list('1', '')!.len == 0, 'delete_all_contexts left a row of the user'
	assert store.list('2', '')!.len == 1, 'delete_all_contexts touched another user'
}

fn contract_delete_expired_uses_the_recorded_expiry(factory ContractStoreFactory) ! {
	mut store := factory()!
	// Inserted at the same time but valid for a week: the purge threshold alone
	// must not decide, the row's own expiry does.
	long_lived := authkit.hash_token(authkit.random_token()!)
	store.insert(authkit.NewToken{
		user_id:     '1'
		value:       long_lived
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
		expires_at:  authkit.now_iso(new_test_time(24))
	})!
	store.delete_expired(authkit.now_iso(new_test_time(1)))!
	assert store.find(long_lived, authkit.session_context)!.token != none, 'a live row was purged'
	store.delete_expired(authkit.now_iso(new_test_time(25)))!
	assert store.find(long_lived, authkit.session_context)!.token == none, 'an expired row survived the purge'
}

fn contract_reports_the_optional_columns(factory ContractStoreFactory) ! {
	store := factory()!
	caps := store.capabilities()
	assert caps.expires_at, 'a full table must support expires_at'
	assert caps.metadata, 'a full table must support metadata'
	assert caps.sent_to, 'a full table must support sent_to'
	assert caps.authenticated_at, 'a full table must support authenticated_at'
}
