module authkit

import sync
import time

const test_start = i64(1767225600) // 2026-01-01T00:00:00Z

fn new_test_time(offset_hours i64) time.Time {
	return time.unix(test_start + offset_hours * 3600)
}

fn new_test_store() MemoryStore {
	return new_memory_store()
}

fn test_memory_store_insert_and_find() {
	mut store := new_test_store()
	raw := random_token()!
	store.insert(NewToken{
		user_id:     '7'
		value:       hash_token(raw)
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
	})!
	found := store.find(hash_token(raw), session_context)!.token or { panic('row not found') }
	assert found.user_id == '7'
	assert found.context == session_context
	assert found.sent_to == none
	assert store.len() == 1
}

fn test_memory_store_scopes_lookups_by_context() {
	mut store := new_test_store()
	value := hash_token(random_token()!)
	store.insert(NewToken{
		user_id:     '7'
		value:       value
		context:     login_context
		inserted_at: now_iso(new_test_time(0))
	})!
	assert store.find(value, session_context)!.token == none
	assert store.find(value, login_context)!.token != none
}

fn test_memory_store_delete_and_delete_all() {
	mut store := new_test_store()
	first := hash_token(random_token()!)
	second := hash_token(random_token()!)
	store.insert(NewToken{
		user_id:     '1'
		value:       first
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
	})!
	store.insert(NewToken{
		user_id:     '1'
		value:       second
		context:     login_context
		inserted_at: now_iso(new_test_time(0))
	})!
	store.insert(NewToken{
		user_id:     '2'
		value:       hash_token(random_token()!)
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
	})!
	store.delete(first, session_context)!
	assert store.find(first, session_context)!.token == none
	assert store.len() == 2
	store.delete_all('1', login_context)!
	assert store.len() == 1
}

fn test_memory_store_delete_all_is_scoped_to_one_context() {
	// "Log out everywhere" must not kill a pending reset or e-mail-change token.
	mut store := new_test_store()
	reset := hash_token(random_token()!)
	store.insert(NewToken{
		user_id:     '1'
		value:       hash_token(random_token()!)
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
	})!
	store.insert(NewToken{
		user_id:     '1'
		value:       reset
		context:     reset_password_context
		inserted_at: now_iso(new_test_time(0))
	})!
	store.delete_all('1', session_context)!
	assert store.find(reset, reset_password_context)!.token != none, 'a reset token was revoked with the sessions'
	assert store.len() == 1
	if _ := store.delete_all('1', '') {
		assert false, 'an empty context must be rejected'
	} else {
		assert kind_of(err) == .wrong_context
	}
	assert store.len() == 1, 'a rejected delete_all must not remove anything'
}

fn test_memory_store_reports_full_capabilities() {
	store := new_test_store()
	caps := store.capabilities()
	assert caps.expires_at
	assert caps.metadata
}

fn test_memory_store_lists_a_users_rows_by_context() {
	mut store := new_test_store()
	for context in [session_context, session_context, update_email_context] {
		store.insert(NewToken{
			user_id:     '1'
			value:       hash_token(random_token()!)
			context:     context
			inserted_at: now_iso(new_test_time(0))
		})!
	}
	store.insert(NewToken{
		user_id:     '2'
		value:       hash_token(random_token()!)
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
	})!
	sessions := store.list('1', session_context)!
	assert sessions.len == 2, 'context filter returned ${sessions.len} rows'
	for row in sessions {
		assert row.context == session_context
		assert row.user_id == '1'
	}
	all := store.list('1', '')!
	assert all.len == 3, 'an empty context must match every context, got ${all.len}'
	assert store.list('3', '')!.len == 0, 'an unknown user must yield an empty list'
}

fn test_memory_store_lists_newest_first() {
	mut store := new_test_store()
	first := hash_token(random_token()!)
	second := hash_token(random_token()!)
	store.insert(NewToken{
		user_id:     '1'
		value:       first
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
	})!
	store.insert(NewToken{
		user_id:     '1'
		value:       second
		context:     session_context
		inserted_at: now_iso(new_test_time(1))
	})!
	rows := store.list('1', session_context)!
	assert rows.len == 2
	assert rows[0].value == second, 'the newest row must come first'
	assert rows[1].value == first
}

fn test_memory_store_update_changes_only_the_patched_fields() {
	mut store := new_test_store()
	value := hash_token(random_token()!)
	store.insert(NewToken{
		user_id:          '1'
		value:            value
		context:          session_context
		authenticated_at: now_iso(new_test_time(0))
		inserted_at:      now_iso(new_test_time(0))
		expires_at:       now_iso(new_test_time(1))
		metadata:         {
			'ip': '127.0.0.1'
		}
	})!
	row := store.find(value, session_context)!.token or { panic('row not found') }
	updated := store.update(row.id, TokenPatch{
		expires_at: now_iso(new_test_time(48))
		metadata:   {
			'last_seen': '2026-01-02T00:00:00.000000Z'
		}
	})!.token or { panic('row not found after update') }
	assert updated.id == row.id
	assert updated.expires_at or { '' } == now_iso(new_test_time(48))
	assert updated.authenticated_at or { '' } == now_iso(new_test_time(0)), 'an unpatched field changed'
	assert updated.metadata['last_seen'] != '', 'the patched metadata was lost'
	assert 'ip' !in updated.metadata, 'metadata must be replaced, not merged'
}

fn test_memory_store_update_reports_a_missing_row() {
	mut store := new_test_store()
	missing := store.update(999, TokenPatch{
		expires_at: now_iso(new_test_time(1))
	})!
	assert missing.token == none, 'a missing id must yield none, not an error'
	unchanged := store.update(999, TokenPatch{})!
	assert unchanged.token == none
}

fn test_memory_store_delete_expired() {
	mut store := new_test_store()
	old := hash_token(random_token()!)
	fresh := hash_token(random_token()!)
	store.insert(NewToken{
		user_id:     '1'
		value:       old
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
	})!
	store.insert(NewToken{
		user_id:     '1'
		value:       fresh
		context:     session_context
		inserted_at: now_iso(new_test_time(24))
	})!
	store.delete_expired(now_iso(new_test_time(1)))!
	assert store.find(old, session_context)!.token == none
	assert store.find(fresh, session_context)!.token != none
}

fn test_memory_store_is_shared_through_the_interface() {
	// Boxing a struct into an interface copies it; the store must still share
	// one dataset, otherwise revocations would be lost.
	mut store := new_test_store()
	mut port := TokenStore(store)
	port.insert(NewToken{
		user_id:     '3'
		value:       'value'
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
	})!
	assert store.len() == 1
	port.delete_all('3', session_context)!
	assert store.len() == 0
}

fn test_memory_store_keeps_metadata() {
	mut store := new_test_store()
	value := hash_token(random_token()!)
	store.insert(NewToken{
		user_id:     '7'
		value:       value
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
		metadata:    {
			'ip': '127.0.0.1'
		}
	})!
	found := store.find(value, session_context)!.token or { panic('row not found') }
	assert found.metadata['ip'] == '127.0.0.1'
}

fn test_memory_store_delete_expired_uses_the_recorded_expiry() {
	mut store := new_test_store()
	// Inserted a minute ago but valid for a week: the purge threshold alone must
	// not decide, the row's own expiry does.
	long_lived := hash_token(random_token()!)
	store.insert(NewToken{
		user_id:     '1'
		value:       long_lived
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
		expires_at:  now_iso(new_test_time(24))
	})!
	store.delete_expired(now_iso(new_test_time(1)))!
	assert store.find(long_lived, session_context)!.token != none
	store.delete_expired(now_iso(new_test_time(25)))!
	assert store.find(long_lived, session_context)!.token == none
}

fn test_memory_store_is_safe_for_concurrent_use() {
	// A single-process application is a multi-threaded server, so the store it
	// picks must not lose writes or read a slice another worker is resizing.
	mut store := new_memory_store()
	mut wg := sync.new_waitgroup()
	workers := 8
	per_worker := 200
	wg.add(workers)
	for worker in 0 .. workers {
		spawn fn [mut store, worker, per_worker, mut wg] () {
			for i in 0 .. per_worker {
				store.insert(NewToken{
					user_id:     '${worker}'
					value:       '${worker}-${i}'
					context:     session_context
					inserted_at: '2026-01-01T00:00:00.000000Z'
				}) or {}
				store.find('${worker}-${i}', session_context) or {}
			}
			wg.done()
		}()
	}
	wg.wait()
	assert store.len() == workers * per_worker
}
