module sqlite_store

import authkit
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
	mut store := new_store(db, '')!
	store.create_table()!
	return store, db
}

fn test_reference_schema_matches_create_table() {
	// The reference file is what a migration or another adapter copies, so it must
	// produce the same table create_table does.
	sql := os.read_file(os.join_path(os.dir(@FILE), 'schema.sql')) or {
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
	from_file := new_store(db, default_table)!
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
	defaulted := new_store(db, '')!
	assert defaulted.table == default_table
	for name in ['auth tokens', 'auth;drop table users', '1auth', 'auth-tokens', 'AuthTokens',
		'x'.repeat(65)] {
		mut rejected := false
		new_store(db, name) or { rejected = true }
		assert rejected, 'table name "${name}" was accepted'
	}
}

fn test_sqlite_store_enforces_the_unique_context_token_index() {
	mut store, _ := new_test_sqlite_store()!
	value := authkit.hash_token(authkit.random_token()!)
	token := authkit.NewToken{
		user_id:     '7'
		value:       value
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
	}
	store.insert(token)!
	store.insert(token) or {
		assert authkit.kind_of(err) == .store_failure
		return
	}
	assert false, 'a duplicate token was inserted'
}

fn test_sqlite_store_counts_its_rows() {
	// Both adapters expose the same observation, so a test that proves revocation
	// does not depend on which store it runs against.
	mut store, _ := new_test_sqlite_store()!
	assert store.len()! == 0
	store.insert(authkit.NewToken{
		user_id:     '1'
		value:       authkit.hash_token(authkit.random_token()!)
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	assert store.len()! == 1
}

fn test_sqlite_store_reports_its_capabilities() {
	mut store, _ := new_test_sqlite_store()!
	fresh := store.capabilities()
	assert fresh.expires_at, 'a fresh table must support expires_at'
	assert fresh.metadata, 'a fresh table must support metadata'
	assert fresh.sent_to, 'a fresh table must support sent_to'
	assert fresh.authenticated_at, 'a fresh table must support authenticated_at'
	db := sqlite.connect(':memory:')!
	db.exec('CREATE TABLE legacy_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id TEXT NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		inserted_at TEXT NOT NULL
	);')!
	mut legacy_store := new_store(db, 'legacy_tokens')!
	legacy := legacy_store.capabilities()
	assert !legacy.expires_at, 'a legacy table must report a missing expires_at'
	assert !legacy.metadata, 'a legacy table must report missing metadata'
	assert !legacy.sent_to, 'a legacy table must report missing sent_to'
	assert !legacy.authenticated_at, 'a legacy table must report missing authenticated_at'
	// A purge must fall back to inserted_at instead of naming a missing column.
	legacy_store.delete_expired(authkit.now_iso(new_test_time(1)))!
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
	mut store := new_store(db, 'legacy_tokens')!
	store.insert(authkit.NewToken{
		user_id:     '1'
		value:       'digest'
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	row := store.find('digest', authkit.session_context)!.token or { panic('row not found') }
	if _ := store.update(row.id, authkit.TokenPatch{
		expires_at: authkit.now_iso(new_test_time(1))
	}) {
		assert false, 'an update to a missing column was accepted'
	} else {
		assert authkit.kind_of(err) == .store_failure
	}
}

fn test_sqlite_store_backs_the_session_facade() {
	mut store, _ := new_test_sqlite_store()!
	mut port := authkit.TokenStore(store)
	mut at_start := authkit.new_sessions_with_clock(mut port, authkit.default_session_config, fn () time.Time {
		return new_test_time(0)
	})!
	started := at_start.start('42')!
	mut in_an_hour := authkit.new_sessions_with_clock(mut port, authkit.default_session_config, fn () time.Time {
		return new_test_time(1)
	})!
	state := in_an_hour.validate(started.renewed_token)!.state or {
		panic('session not found')
	}
	assert state.session.user_id == '42'
	in_an_hour.end(started.renewed_token)!
	assert !in_an_hour.validate(started.renewed_token)!.found()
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
	mut store := new_store(db, 'legacy_tokens')!
	value := authkit.hash_token(authkit.random_token()!)
	store.insert(authkit.NewToken{
		user_id:     '7'
		value:       value
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	found := store.find(value, authkit.session_context)!.token or { panic('row not found') }
	assert found.user_id == '7'
	assert found.metadata.len == 0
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
	mut store := new_store(db, 'legacy_tokens')!
	assert 'expires_at' !in store.columns
	assert 'metadata' !in store.columns
	assert 'sent_to' !in store.columns
	value := authkit.hash_token(authkit.random_token()!)
	store.insert(authkit.NewToken{
		user_id:     '7'
		value:       value
		context:     authkit.session_context
		sent_to:     'ignored@example.com'
		inserted_at: authkit.now_iso(new_test_time(0))
		expires_at:  authkit.now_iso(new_test_time(24))
	})!
	found := store.find(value, authkit.session_context)!.token or { panic('row not found') }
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
	mut store := new_store(db, 'legacy_tokens')!
	mut port := authkit.TokenStore(store)
	raw := authkit.random_token()!
	store.insert(authkit.NewToken{
		user_id:          '7'
		value:            authkit.hash_token(raw)
		context:          authkit.session_context
		authenticated_at: authkit.now_iso(new_test_time(0))
		inserted_at:      authkit.now_iso(new_test_time(0))
	})!
	mut at_day_six := authkit.new_sessions_with_clock(mut port, authkit.default_session_config, fn () time.Time {
		return new_test_time(day * 6)
	})!
	assert at_day_six.validate(authkit.encode_token(raw))!.found()
	mut at_day_fifteen := authkit.new_sessions_with_clock(mut port, authkit.default_session_config, fn () time.Time {
		return new_test_time(day * 15)
	})!
	assert !at_day_fifteen.validate(authkit.encode_token(raw))!.found()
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
	mut store := new_store(db, 'int_tokens')!
	value := authkit.hash_token(authkit.random_token()!)
	store.insert(authkit.NewToken{
		user_id:     '42'
		value:       value
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	found := store.find(value, authkit.session_context)!.token or { panic('row not found') }
	assert found.user_id == '42'
	store.delete_all('42', authkit.session_context)!
	assert store.find(value, authkit.session_context)!.token == none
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
	legacy := new_store(other, 'legacy_tokens')!
	rebound := first.with_db(other)
	assert rebound.table == first.table
	assert rebound.columns == first.columns
	// The rebound store keeps the first store's schema knowledge, not the new
	// connection's table, which is the point: a pooled app probes once.
	assert 'expires_at' in rebound.columns
	assert 'expires_at' !in legacy.columns
}
