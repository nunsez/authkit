module pg_store

import authkit
import authkit.storetest
import db.pg
import os
import time

const test_start = i64(1767225600) // 2026-01-01T00:00:00Z
const day = i64(24)
const dsn_env = 'AUTHKIT_PG_DSN'

// The adapter needs a live server, so the tests run only when AUTHKIT_PG_DSN
// points at a scratch database. An unset variable skips them; a set one that
// cannot connect is a failure, not a skip.
fn skip_without_dsn() bool {
	if os.getenv(dsn_env) == '' {
		eprintln('${dsn_env} is not set; skipping the PostgreSQL adapter tests')
		return true
	}
	return false
}

fn new_test_time(offset_hours i64) time.Time {
	return time.unix(test_start + offset_hours * 3600)
}

fn new_test_store(table string) !(PgStore, &pg.DB) {
	mut db := pg.connect_with_conninfo(os.getenv(dsn_env), pg.PoolConfig{})!
	db.exec('DROP TABLE IF EXISTS ${table};')!
	mut store := new_store(db, table)!
	store.create_table()!
	return store, db
}

// The shared contract lives in the storetest package, which pulls no driver, so
// this is the only place that runs it for PostgreSQL.
fn test_satisfies_the_contract() {
	if skip_without_dsn() {
		return
	}
	table := 'authkit_test_contract'
	mut db := pg.connect_with_conninfo(os.getenv(dsn_env), pg.PoolConfig{})!
	db.exec('DROP TABLE IF EXISTS ${table};')!
	defer {
		db.exec('DROP TABLE IF EXISTS ${table};') or {}
	}
	storetest.run_store_contract(fn [db, table] () !authkit.TokenStore {
		return contract_store(db, table)
	}) or { panic(err.msg()) }
}

fn contract_store(db &pg.DB, table string) !authkit.TokenStore {
	mut pool := unsafe { db }
	pool.exec('DROP TABLE IF EXISTS ${table};')!
	mut store := new_store(db, table)!
	store.create_table()!
	return authkit.TokenStore(store)
}

fn test_reference_schema_matches_create_table() {
	if skip_without_dsn() {
		return
	}
	// The reference file is what a migration copies, so it must produce the same
	// table create_table does. The table name is rewritten so the test never
	// touches a real table in the scratch database.
	table := 'authkit_schema_test'
	sql := os.read_file(os.join_path(os.dir(@FILE), 'schema.sql')) or {
		panic('cannot read the reference schema: ${err.msg()}')
	}
	mut body := ''
	for line in sql.replace('auth_tokens', table).split_into_lines() {
		if line.trim_space().starts_with('--') {
			continue
		}
		body += '${line}\n'
	}
	mut db := pg.connect_with_conninfo(os.getenv(dsn_env), pg.PoolConfig{})!
	db.exec('DROP TABLE IF EXISTS ${table};')!
	defer {
		db.exec('DROP TABLE IF EXISTS ${table};') or {}
		db.exec('DROP TABLE IF EXISTS authkit_create_test;') or {}
	}
	for statement in body.split(';') {
		if statement.trim_space() == '' {
			continue
		}
		db.exec(statement)!
	}
	from_file := new_store(db, table)!
	from_create, _ := new_test_store('authkit_create_test')!
	assert from_file.columns == from_create.columns, 'the reference schema and create_table disagree'
}

fn test_create_table_is_idempotent() {
	if skip_without_dsn() {
		return
	}
	mut store, db := new_test_store('authkit_idempotent_test')!
	defer {
		db.exec('DROP TABLE IF EXISTS authkit_idempotent_test;') or {}
	}
	store.create_table()!
	assert store.table == 'authkit_idempotent_test'
	defaulted := new_store(db, '')!
	assert defaulted.table == default_table
}

fn test_defaults_and_rejects_unsafe_table_names() {
	if skip_without_dsn() {
		return
	}
	mut db := pg.connect_with_conninfo(os.getenv(dsn_env), pg.PoolConfig{})!
	for name in ['auth tokens', 'auth;drop table users', '1auth', 'auth-tokens', 'AuthTokens',
		'x'.repeat(41), 'x'.repeat(64)] {
		mut rejected := false
		new_store(db, name) or { rejected = true }
		assert rejected, 'table name "${name}" was accepted'
	}
}

fn test_enforces_the_unique_context_token_index() {
	if skip_without_dsn() {
		return
	}
	mut store, db := new_test_store('authkit_unique_test')!
	defer {
		db.exec('DROP TABLE IF EXISTS authkit_unique_test;') or {}
	}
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

fn test_counts_its_rows() {
	if skip_without_dsn() {
		return
	}
	mut store, db := new_test_store('authkit_len_test')!
	defer {
		db.exec('DROP TABLE IF EXISTS authkit_len_test;') or {}
	}
	assert store.len()! == 0
	store.insert(authkit.NewToken{
		user_id:     '1'
		value:       authkit.hash_token(authkit.random_token()!)
		context:     authkit.session_context
		inserted_at: authkit.now_iso(new_test_time(0))
	})!
	assert store.len()! == 1
}

fn test_reports_its_capabilities() {
	if skip_without_dsn() {
		return
	}
	mut store, db := new_test_store('authkit_caps_test')!
	defer {
		db.exec('DROP TABLE IF EXISTS authkit_caps_test;') or {}
		db.exec('DROP TABLE IF EXISTS authkit_legacy_caps_test;') or {}
	}
	fresh := store.capabilities()
	assert fresh.expires_at, 'a fresh table must support expires_at'
	assert fresh.metadata, 'a fresh table must support metadata'
	assert fresh.sent_to, 'a fresh table must support sent_to'
	assert fresh.authenticated_at, 'a fresh table must support authenticated_at'
	db.exec('CREATE TABLE authkit_legacy_caps_test (
		id BIGSERIAL PRIMARY KEY,
		user_id TEXT NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		inserted_at TEXT NOT NULL
	);')!
	mut legacy_store := new_store(db, 'authkit_legacy_caps_test')!
	legacy := legacy_store.capabilities()
	assert !legacy.expires_at, 'a legacy table must report a missing expires_at'
	assert !legacy.metadata, 'a legacy table must report missing metadata'
	assert !legacy.sent_to, 'a legacy table must report missing sent_to'
	assert !legacy.authenticated_at, 'a legacy table must report missing authenticated_at'
	// A purge must fall back to inserted_at instead of naming a missing column.
	legacy_store.delete_expired(authkit.now_iso(new_test_time(1)))!
}

fn test_update_refuses_a_missing_column() {
	if skip_without_dsn() {
		return
	}
	// A store pointed at an old table must report the mismatch, not drop the write.
	mut db := pg.connect_with_conninfo(os.getenv(dsn_env), pg.PoolConfig{})!
	db.exec('DROP TABLE IF EXISTS authkit_legacy_update_test;')!
	defer {
		db.exec('DROP TABLE IF EXISTS authkit_legacy_update_test;') or {}
	}
	db.exec('CREATE TABLE authkit_legacy_update_test (
		id BIGSERIAL PRIMARY KEY,
		user_id TEXT NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		inserted_at TEXT NOT NULL
	);')!
	mut store := new_store(db, 'authkit_legacy_update_test')!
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

fn test_backs_the_session_facade() {
	if skip_without_dsn() {
		return
	}
	mut store, db := new_test_store('authkit_facade_test')!
	defer {
		db.exec('DROP TABLE IF EXISTS authkit_facade_test;') or {}
	}
	mut port := authkit.TokenStore(store)
	mut at_start := authkit.new_sessions_with_clock(mut port, authkit.default_session_config, fn () time.Time {
		return new_test_time(0)
	})!
	started := at_start.start('42')!
	mut in_an_hour := authkit.new_sessions_with_clock(mut port, authkit.default_session_config, fn () time.Time {
		return new_test_time(1)
	})!
	state := in_an_hour.validate(started.renewed_token)!.state or { panic('session not found') }
	assert state.session.user_id == '42'
	in_an_hour.end(started.renewed_token)!
	assert !in_an_hour.validate(started.renewed_token)!.found()
}

fn test_reads_a_table_without_the_metadata_column() {
	if skip_without_dsn() {
		return
	}
	// A store can be pointed at a table that predates metadata: writes omit the
	// column when it is unused and reads fall back to an empty map.
	mut db := pg.connect_with_conninfo(os.getenv(dsn_env), pg.PoolConfig{})!
	db.exec('DROP TABLE IF EXISTS authkit_no_metadata_test;')!
	defer {
		db.exec('DROP TABLE IF EXISTS authkit_no_metadata_test;') or {}
	}
	db.exec('CREATE TABLE authkit_no_metadata_test (
		id BIGSERIAL PRIMARY KEY,
		user_id TEXT NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		sent_to TEXT,
		authenticated_at TEXT,
		inserted_at TEXT NOT NULL
	);')!
	mut store := new_store(db, 'authkit_no_metadata_test')!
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

fn test_detects_columns_of_a_legacy_table() {
	if skip_without_dsn() {
		return
	}
	mut db := pg.connect_with_conninfo(os.getenv(dsn_env), pg.PoolConfig{})!
	db.exec('DROP TABLE IF EXISTS authkit_legacy_columns_test;')!
	defer {
		db.exec('DROP TABLE IF EXISTS authkit_legacy_columns_test;') or {}
	}
	db.exec('CREATE TABLE authkit_legacy_columns_test (
		id BIGSERIAL PRIMARY KEY,
		user_id TEXT NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		inserted_at TEXT NOT NULL
	);')!
	mut store := new_store(db, 'authkit_legacy_columns_test')!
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
	if skip_without_dsn() {
		return
	}
	// This is the case for an application that keeps its own table schema: the
	// adapter writes what the table has, and the session facade derives the
	// expiry from inserted_at instead.
	mut db := pg.connect_with_conninfo(os.getenv(dsn_env), pg.PoolConfig{})!
	db.exec('DROP TABLE IF EXISTS authkit_no_expiry_test;')!
	defer {
		db.exec('DROP TABLE IF EXISTS authkit_no_expiry_test;') or {}
	}
	db.exec('CREATE TABLE authkit_no_expiry_test (
		id BIGSERIAL PRIMARY KEY,
		user_id TEXT NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		authenticated_at TEXT,
		inserted_at TEXT NOT NULL
	);')!
	mut store := new_store(db, 'authkit_no_expiry_test')!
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
	if skip_without_dsn() {
		return
	}
	// PostgreSQL casts the text parameter to the column's integer type, so a
	// package that stores ids as text still works with an existing INTEGER
	// schema.
	mut db := pg.connect_with_conninfo(os.getenv(dsn_env), pg.PoolConfig{})!
	db.exec('DROP TABLE IF EXISTS authkit_int_id_test;')!
	defer {
		db.exec('DROP TABLE IF EXISTS authkit_int_id_test;') or {}
	}
	db.exec('CREATE TABLE authkit_int_id_test (
		id BIGSERIAL PRIMARY KEY,
		user_id INTEGER NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		inserted_at TEXT NOT NULL
	);')!
	mut store := new_store(db, 'authkit_int_id_test')!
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
	if skip_without_dsn() {
		return
	}
	first, _ := new_test_store('authkit_with_db_test')!
	mut other := pg.connect_with_conninfo(os.getenv(dsn_env), pg.PoolConfig{})!
	other.exec('DROP TABLE IF EXISTS authkit_other_legacy_test;')!
	defer {
		other.exec('DROP TABLE IF EXISTS authkit_with_db_test;') or {}
		other.exec('DROP TABLE IF EXISTS authkit_other_legacy_test;') or {}
	}
	other.exec('CREATE TABLE authkit_other_legacy_test (
		id BIGSERIAL PRIMARY KEY,
		user_id TEXT NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		inserted_at TEXT NOT NULL
	);')!
	legacy := new_store(other, 'authkit_other_legacy_test')!
	rebound := first.with_db(other)
	assert rebound.table == first.table
	assert rebound.columns == first.columns
	// The rebound store keeps the first store's schema knowledge, not the new
	// pool's table, which is the point: an app probes once.
	assert 'expires_at' in rebound.columns
	assert 'expires_at' !in legacy.columns
}
