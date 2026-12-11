module authkit

import db.sqlite
import os
import time

const test_start = i64(1767225600) // 2026-01-01T00:00:00Z
const day = i64(24)

fn new_test_time(offset_hours i64) time.Time {
	return time.unix(test_start + offset_hours * 3600)
}

fn new_test_sqlite_store() !(SqliteStore, sqlite.DB) {
	db := sqlite.connect(':memory:')!
	mut store := new_sqlite_store(db, '')!
	store.create_table()!
	return store, db
}

fn test_reference_schema_matches_create_table() {
	// The reference file is what a migration or another adapter copies, so it must
	// produce the same table create_table does.
	sql := os.read_file('schema/sqlite.sql') or {
		panic('cannot read the reference schema: ${err.msg()}')
	}
	mut body := ''
	for line in sql.split_into_lines() {
		if line.trim_space().starts_with('--') {
			continue
		}
		body += '${line}\n'
	}
	db := sqlite.connect(':memory:')!
	for statement in body.split(';') {
		if statement.trim_space() == '' {
			continue
		}
		db.exec(statement)!
	}
	from_file := new_sqlite_store(db, default_table)!
	from_create, _ := new_test_sqlite_store()!
	assert from_file.columns == from_create.columns, 'the reference schema and create_table disagree'
}

fn test_sqlite_store_create_table_is_idempotent() {
	mut store, _ := new_test_sqlite_store()!
	store.create_table()!
	assert store.table == default_table
}

fn test_sqlite_store_defaults_and_rejects_unsafe_table_names() {
	db := sqlite.connect(':memory:')!
	defaulted := new_sqlite_store(db, '')!
	assert defaulted.table == default_table
	for name in ['auth tokens', 'auth;drop table users', '1auth', 'auth-tokens', 'x'.repeat(65)] {
		mut rejected := false
		new_sqlite_store(db, name) or { rejected = true }
		assert rejected, 'table name "${name}" was accepted'
	}
}

fn test_sqlite_store_insert_and_find() {
	mut store, _ := new_test_sqlite_store()!
	raw := random_token()!
	store.insert(NewToken{
		user_id:          '7'
		value:            hash_token(raw)
		context:          session_context
		authenticated_at: now_iso(new_test_time(0))
		inserted_at:      now_iso(new_test_time(0))
	})!
	found := store.find(hash_token(raw), session_context)!.token or { panic('row not found') }
	assert found.user_id == '7'
	assert found.context == session_context
	assert found.sent_to == none
	assert found.authenticated_at != none
	assert found.inserted_at != ''
	assert found.id > 0
}

fn test_sqlite_store_scopes_lookups_by_context() {
	mut store, _ := new_test_sqlite_store()!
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

fn test_sqlite_store_keeps_sent_to() {
	mut store, _ := new_test_sqlite_store()!
	value := hash_token(random_token()!)
	store.insert(NewToken{
		user_id:     '7'
		value:       value
		context:     update_email_context
		sent_to:     'new@example.com'
		inserted_at: now_iso(new_test_time(0))
	})!
	found := store.find(value, update_email_context)!.token or { panic('row not found') }
	assert found.sent_to or { '' } == 'new@example.com'
}

fn test_sqlite_store_enforces_the_unique_context_token_index() {
	mut store, _ := new_test_sqlite_store()!
	value := hash_token(random_token()!)
	token := NewToken{
		user_id:     '7'
		value:       value
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
	}
	store.insert(token)!
	store.insert(token) or {
		assert kind_of(err) == .store_failure
		return
	}
	assert false, 'a duplicate token was inserted'
}

fn test_sqlite_store_delete_and_delete_all() {
	mut store, _ := new_test_sqlite_store()!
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
	store.delete_all('1', login_context)!
	assert store.find(second, login_context)!.token == none
	assert store.find(first, session_context)!.token == none
}

fn test_sqlite_store_delete_all_is_scoped_to_one_context() {
	// "Log out everywhere" must not kill a pending reset or e-mail-change token.
	mut store, _ := new_test_sqlite_store()!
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
	if _ := store.delete_all('1', '') {
		assert false, 'an empty context must be rejected'
	} else {
		assert kind_of(err) == .wrong_context
	}
	assert store.find(reset, reset_password_context)!.token != none, 'a rejected delete_all must not remove anything'
}

fn test_sqlite_store_counts_its_rows() {
	// Both adapters expose the same observation, so a test that proves revocation
	// does not depend on which store it runs against.
	mut store, _ := new_test_sqlite_store()!
	assert store.len()! == 0
	store.insert(NewToken{
		user_id:     '1'
		value:       hash_token(random_token()!)
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
	})!
	assert store.len()! == 1
}

fn test_sqlite_store_reports_its_capabilities() {
	mut store, _ := new_test_sqlite_store()!
	fresh := store.capabilities()
	assert fresh.expires_at, 'a fresh table must support expires_at'
	assert fresh.metadata, 'a fresh table must support metadata'
	db := sqlite.connect(':memory:')!
	db.exec('CREATE TABLE legacy_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id TEXT NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		inserted_at TEXT NOT NULL
	);')!
	legacy := new_sqlite_store(db, 'legacy_tokens')!.capabilities()
	assert !legacy.expires_at, 'a legacy table must report a missing expires_at'
	assert !legacy.metadata, 'a legacy table must report missing metadata'
}

fn test_sqlite_store_lists_a_users_rows_by_context() {
	mut store, _ := new_test_sqlite_store()!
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

fn test_sqlite_store_lists_newest_first() {
	mut store, _ := new_test_sqlite_store()!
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

fn test_sqlite_store_update_changes_only_the_patched_fields() {
	mut store, _ := new_test_sqlite_store()!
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

fn test_sqlite_store_update_reports_a_missing_row() {
	mut store, _ := new_test_sqlite_store()!
	missing := store.update(999, TokenPatch{
		expires_at: now_iso(new_test_time(1))
	})!
	assert missing.token == none, 'a missing id must yield none, not an error'
	unchanged := store.update(999, TokenPatch{})!
	assert unchanged.token == none
}

fn test_sqlite_store_update_refuses_a_missing_column() {
	// A store pointed at an old table must report the mismatch, not drop the write.
	db := sqlite.connect(':memory:')!
	db.exec('CREATE TABLE legacy_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id TEXT NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		inserted_at TEXT NOT NULL
	);')!
	mut store := new_sqlite_store(db, 'legacy_tokens')!
	store.insert(NewToken{
		user_id:     '1'
		value:       'digest'
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
	})!
	row := store.find('digest', session_context)!.token or { panic('row not found') }
	if _ := store.update(row.id, TokenPatch{
		expires_at: now_iso(new_test_time(1))
	}) {
		assert false, 'an update to a missing column was accepted'
	} else {
		assert kind_of(err) == .store_failure
	}
}

fn test_sqlite_store_delete_expired() {
	mut store, _ := new_test_sqlite_store()!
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

fn test_sqlite_store_backs_the_session_facade() {
	mut store, _ := new_test_sqlite_store()!
	mut port := TokenStore(store)
	mut at_start := new_sessions_with_clock(mut port, default_session_config, fn () time.Time {
		return new_test_time(0)
	})
	started := at_start.start('42')!
	mut in_an_hour := new_sessions_with_clock(mut port, default_session_config, fn () time.Time {
		return new_test_time(1)
	})
	state := in_an_hour.validate(started.renewed_token)!.state or {
		panic('session not found')
	}
	assert state.session.user_id == '42'
	in_an_hour.end(started.renewed_token)!
	assert !in_an_hour.validate(started.renewed_token)!.found()
}

fn test_sqlite_store_roundtrips_metadata() {
	mut store, _ := new_test_sqlite_store()!
	value := hash_token(random_token()!)
	store.insert(NewToken{
		user_id:     '7'
		value:       value
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
		metadata:    {
			'ip':         '127.0.0.1'
			'user_agent': 'test'
		}
	})!
	found := store.find(value, session_context)!.token or { panic('row not found') }
	assert found.metadata['ip'] == '127.0.0.1'
	assert found.metadata['user_agent'] == 'test'
}

fn test_sqlite_store_reads_a_table_without_the_metadata_column() {
	// A store can be pointed at a table that predates metadata: writes omit the
	// column when it is unused and reads fall back to an empty map.
	db := sqlite.connect(':memory:')!
	db.exec('CREATE TABLE legacy_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		sent_to TEXT,
		authenticated_at TEXT,
		inserted_at TEXT NOT NULL
	);')!
	mut store := new_sqlite_store(db, 'legacy_tokens')!
	value := hash_token(random_token()!)
	store.insert(NewToken{
		user_id:     '7'
		value:       value
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
	})!
	found := store.find(value, session_context)!.token or { panic('row not found') }
	assert found.user_id == '7'
	assert found.metadata.len == 0
}

fn test_sqlite_store_roundtrips_the_expiry() {
	mut store, _ := new_test_sqlite_store()!
	value := hash_token(random_token()!)
	store.insert(NewToken{
		user_id:     '7'
		value:       value
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
		expires_at:  now_iso(new_test_time(24))
	})!
	found := store.find(value, session_context)!.token or { panic('row not found') }
	assert found.expires_at or { '' } == now_iso(new_test_time(24))
	store.delete_expired(now_iso(new_test_time(1)))!
	assert store.find(value, session_context)!.token != none
	store.delete_expired(now_iso(new_test_time(25)))!
	assert store.find(value, session_context)!.token == none
}

fn test_sqlite_store_detects_columns_of_a_legacy_table() {
	db := sqlite.connect(':memory:')!
	db.exec('CREATE TABLE legacy_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		inserted_at TEXT NOT NULL
	);')!
	mut store := new_sqlite_store(db, 'legacy_tokens')!
	assert 'expires_at' !in store.columns
	assert 'metadata' !in store.columns
	assert 'sent_to' !in store.columns
	value := hash_token(random_token()!)
	store.insert(NewToken{
		user_id:     '7'
		value:       value
		context:     session_context
		sent_to:     'ignored@example.com'
		inserted_at: now_iso(new_test_time(0))
		expires_at:  now_iso(new_test_time(24))
	})!
	found := store.find(value, session_context)!.token or { panic('row not found') }
	assert found.user_id == '7'
	assert found.expires_at == none
	assert found.sent_to == none
}

fn test_rows_without_an_expiry_fall_back_to_the_configured_window() {
	// This is the case for an application that keeps its own table schema: the
	// adapter writes what the table has, and the session facade derives the
	// expiry from inserted_at instead.
	db := sqlite.connect(':memory:')!
	db.exec('CREATE TABLE legacy_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		authenticated_at TEXT,
		inserted_at TEXT NOT NULL
	);')!
	mut store := new_sqlite_store(db, 'legacy_tokens')!
	mut port := TokenStore(store)
	raw := random_token()!
	store.insert(NewToken{
		user_id:          '7'
		value:            hash_token(raw)
		context:          session_context
		authenticated_at: now_iso(new_test_time(0))
		inserted_at:      now_iso(new_test_time(0))
	})!
	mut at_day_six := new_sessions_with_clock(mut port, default_session_config, fn () time.Time {
		return new_test_time(day * 6)
	})
	assert at_day_six.validate(encode_token(raw))!.found()
	mut at_day_fifteen := new_sessions_with_clock(mut port, default_session_config, fn () time.Time {
		return new_test_time(day * 15)
	})
	assert !at_day_fifteen.validate(encode_token(raw))!.found()
}

fn test_string_ids_work_on_an_integer_column() {
	// SQLite column affinity converts a stringified integer on its own, so a
	// package that stores ids as text still works with an existing INTEGER
	// schema.
	db := sqlite.connect(':memory:')!
	db.exec('CREATE TABLE int_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		inserted_at TEXT NOT NULL
	);')!
	mut store := new_sqlite_store(db, 'int_tokens')!
	value := hash_token(random_token()!)
	store.insert(NewToken{
		user_id:     '42'
		value:       value
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
	})!
	found := store.find(value, session_context)!.token or { panic('row not found') }
	assert found.user_id == '42'
	store.delete_all('42', session_context)!
	assert store.find(value, session_context)!.token == none
}

fn test_with_db_reuses_the_probed_columns() {
	first, _ := new_test_sqlite_store()!
	other := sqlite.connect(':memory:')!
	other.exec('CREATE TABLE legacy_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id TEXT NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		inserted_at TEXT NOT NULL
	);')!
	legacy := new_sqlite_store(other, 'legacy_tokens')!
	rebound := first.with_db(other)
	assert rebound.table == first.table
	assert rebound.columns == first.columns
	// The rebound store keeps the first store's schema knowledge, not the new
	// connection's table, which is the point: a pooled app probes once.
	assert 'expires_at' in rebound.columns
	assert 'expires_at' !in legacy.columns
}
