module sqlite_store

import authkit
import db.sqlite as driver
import json2

// default_table is the table the adapter creates and queries.
pub const default_table = 'auth_tokens'

// SqliteStore is an authkit.TokenStore backed by a SQLite connection. The
// connection is owned by the caller: the store never opens, closes or commits
// anything, so it composes with whatever transaction the application is already
// in.
pub struct SqliteStore {
pub:
	table string
pub mut:
	// columns holds the table's column names as reported by SQLite. The adapter
	// uses it to write only the columns that exist, so it can also be pointed at
	// a table created before expires_at or metadata were added.
	columns []string
mut:
	db driver.DB
}

// new_store wraps an existing connection. An empty table name selects
// default_table.
pub fn new_store(db driver.DB, table string) !SqliteStore {
	name := if table == '' { default_table } else { table }
	if !valid_identifier(name) {
		return IError(authkit.Error{
			kind:   .store_failure
			detail: 'invalid table name "${name}"'
		})
	}
	mut store := SqliteStore{
		table: name
		db:    db
	}
	store.probe()
	return store
}

// probe refreshes the column list. A missing table yields an empty list, which
// is what a store looks like before create_table runs.
fn (mut s SqliteStore) probe() {
	s.columns = []
	rows := s.db.exec('PRAGMA table_info(${s.table});') or { return }
	for row in rows {
		name := row.get_string('name')
		if name != '' {
			s.columns << name
		}
	}
}

// capabilities reports the optional columns the probed table has. A table that
// does not exist yet reports every field, because create_table would create it.
pub fn (s &SqliteStore) capabilities() authkit.StoreCapabilities {
	return authkit.StoreCapabilities{
		expires_at:       s.has_column('expires_at')
		metadata:         s.has_column('metadata')
		sent_to:          s.has_column('sent_to')
		authenticated_at: s.has_column('authenticated_at')
	}
}

// has_column reports whether the table has a column. A store whose table does not
// exist yet assumes the full schema, so a missing table surfaces as an SQL error
// instead of silently dropping expires_at.
fn (s &SqliteStore) has_column(name string) bool {
	return s.columns.len == 0 || name in s.columns
}

// valid_identifier keeps the configured table name from injecting SQL; the name
// is configuration, not user input, but it is interpolated into every query.
fn valid_identifier(name string) bool {
	if name == '' || name.len > 64 {
		return false
	}
	for i, ch in name {
		if ch >= `A` && ch <= `Z` {
			return false
		}
		if ch.is_letter() || ch == `_` {
			continue
		}
		if i > 0 && ch.is_digit() {
			continue
		}
		return false
	}
	return true
}

// with_db returns a copy of the store bound to another connection, keeping the
// probed column list. Pool-based applications build one store at startup and
// rebind it to the connection they lease for a unit of work, so the schema probe
// does not run on every request.
pub fn (s &SqliteStore) with_db(db driver.DB) SqliteStore {
	return SqliteStore{
		table:   s.table
		columns: s.columns.clone()
		db:      db
	}
}

// create_table creates the table and its indexes when they are missing. It
// matches `schema.sql` in this directory, which is the reference a migration
// copies; a test executes that file and compares the result.
pub fn (mut s SqliteStore) create_table() ! {
	s.db.exec('CREATE TABLE IF NOT EXISTS ${s.table} (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id TEXT NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		sent_to TEXT,
		authenticated_at TEXT,
		inserted_at TEXT NOT NULL,
		expires_at TEXT,
		metadata TEXT
	);')!
	s.db.exec('CREATE UNIQUE INDEX IF NOT EXISTS ${s.table}_context_token_index ON ${s.table} (context, token);')!
	s.db.exec('CREATE INDEX IF NOT EXISTS ${s.table}_user_id_index ON ${s.table} (user_id);')!
	s.db.exec('CREATE INDEX IF NOT EXISTS ${s.table}_expires_at_index ON ${s.table} (expires_at);')!
	s.probe()
}

// insert writes a row, using only the columns the table has, so the store also
// works against a table created before expires_at or metadata were added. The
// returned row carries the id SQLite assigned to it.
pub fn (mut s SqliteStore) insert(t authkit.NewToken) !authkit.Token {
	// Only the columns the table actually has are written, so a store also works
	// against a table created before expires_at or metadata were added.
	mut columns := ['user_id', 'token', 'context', 'inserted_at']
	mut values := [t.user_id, t.value, t.context, t.inserted_at]
	if s.has_column('sent_to') {
		columns << 'sent_to'
		values << t.sent_to or { '' }
	}
	if s.has_column('authenticated_at') {
		columns << 'authenticated_at'
		values << t.authenticated_at or { '' }
	}
	if s.has_column('expires_at') {
		columns << 'expires_at'
		values << t.expires_at or { '' }
	}
	if s.has_column('metadata') && t.metadata.len > 0 {
		columns << 'metadata'
		values << json2.encode(t.metadata)
	}
	mut placeholders := []string{cap: columns.len}
	for _ in columns {
		placeholders << '?'
	}
	s.db.exec_param_many('INSERT INTO ${s.table}
		(${columns.join(', ')})
		VALUES (${placeholders.join(', ')});', values) or { return failure(err) }
	return authkit.Token{
		id:               int(s.db.last_insert_rowid())
		user_id:          t.user_id
		value:            t.value
		context:          t.context
		sent_to:          if s.has_column('sent_to') { opt_str(t.sent_to or { '' }) } else { none }
		authenticated_at: if s.has_column('authenticated_at') {
			opt_str(t.authenticated_at or { '' })
		} else {
			none
		}
		inserted_at:      t.inserted_at
		expires_at:       if s.has_column('expires_at') {
			opt_str(t.expires_at or { '' })
		} else {
			none
		}
		metadata:         if s.has_column('metadata') && t.metadata.len > 0 {
			t.metadata.clone()
		} else {
			map[string]string{}
		}
	}
}

// take removes and returns the row for a digest and a context in one statement.
// A missing row is none, not an error; two concurrent calls cannot both receive
// the same row.
pub fn (mut s SqliteStore) take(value string, context string) !authkit.MaybeToken {
	rows := s.db.exec_param_many('DELETE FROM ${s.table} WHERE token = ? AND context = ? RETURNING *;',
		[value, context]) or { return failure(err) }
	if rows.len == 0 {
		return authkit.MaybeToken{}
	}
	return authkit.MaybeToken{
		token: token_from_row(rows[0])
	}
}

// update applies a patch to a row and returns its new state. A patch that names
// a column the table does not have is an error rather than a silent drop, so a
// store pointed at an old table reports the mismatch instead of losing the write.
pub fn (mut s SqliteStore) update(id int, patch authkit.TokenPatch) !authkit.MaybeToken {
	mut assignments := []string{}
	mut values := []string{}
	if value := patch.expires_at {
		if !s.has_column('expires_at') {
			return missing_column(s.table, 'expires_at')
		}
		assignments << 'expires_at = ?'
		values << value
	}
	if value := patch.authenticated_at {
		if !s.has_column('authenticated_at') {
			return missing_column(s.table, 'authenticated_at')
		}
		assignments << 'authenticated_at = ?'
		values << value
	}
	if value := patch.metadata {
		if !s.has_column('metadata') {
			return missing_column(s.table, 'metadata')
		}
		assignments << 'metadata = ?'
		values << json2.encode(value)
	}
	if assignments.len == 0 {
		return s.find_by_id(id)!
	}
	values << id.str()
	s.db.exec_param_many('UPDATE ${s.table} SET ${assignments.join(', ')} WHERE id = ?;', values) or {
		return failure(err)
	}
	return s.find_by_id(id)!
}

// select_list names only the columns this table has, so a query does not fetch
// columns the adapter ignores.
fn (s &SqliteStore) select_list() []string {
	mut columns := ['id', 'user_id', 'token', 'context', 'inserted_at']
	if s.has_column('sent_to') {
		columns << 'sent_to'
	}
	if s.has_column('authenticated_at') {
		columns << 'authenticated_at'
	}
	if s.has_column('expires_at') {
		columns << 'expires_at'
	}
	if s.has_column('metadata') {
		columns << 'metadata'
	}
	return columns
}

// find_by_id returns the row with this id. An update reads it back, so the caller
// sees the stored state rather than the patch it asked for.
fn (s &SqliteStore) find_by_id(id int) !authkit.MaybeToken {
	cols := s.select_list()
	rows := s.db.exec_param_many('SELECT ${cols.join(', ')} FROM ${s.table} WHERE id = ? LIMIT 1;', [
		id.str(),
	]) or { return failure(err) }
	if rows.len == 0 {
		return authkit.MaybeToken{}
	}
	return authkit.MaybeToken{
		token: token_from_row(rows[0])
	}
}

fn missing_column(table string, column string) IError {
	return IError(authkit.Error{
		kind:   .store_failure
		detail: 'table "${table}" has no ${column} column'
	})
}

// len reports how many rows the table holds. Tests use it to assert revocation.
// Unlike authkit.MemoryStore.len it returns a result, because counting is a query
// that a broken connection can fail.
pub fn (s &SqliteStore) len() !int {
	rows := s.db.exec('SELECT COUNT(*) AS count FROM ${s.table};') or { return failure(err) }
	if rows.len == 0 {
		return 0
	}
	return rows[0].get_int('count')
}

// find returns the row for a digest and a context, or an empty `MaybeToken` when
// no row matches. A failed query is an error: an outage must not look like a
// missing token.
pub fn (s &SqliteStore) find(value string, context string) !authkit.MaybeToken {
	cols := s.select_list()
	rows := s.db.exec_param_many('SELECT ${cols.join(', ')} FROM ${s.table} WHERE token = ? AND context = ? LIMIT 1;',
		[value, context]) or { return failure(err) }
	if rows.len == 0 {
		return authkit.MaybeToken{}
	}
	return authkit.MaybeToken{
		token: token_from_row(rows[0])
	}
}

// list returns a user's rows, newest first. An empty context matches every
// context, so the filter is optional rather than a separate query.
pub fn (s &SqliteStore) list(user_id string, context string) ![]authkit.Token {
	cols := s.select_list()
	rows := if context == '' {
		s.db.exec_param_many('SELECT ${cols.join(', ')} FROM ${s.table} WHERE user_id = ? ORDER BY id DESC;', [
			user_id,
		]) or { return failure(err) }
	} else {
		s.db.exec_param_many('SELECT ${cols.join(', ')} FROM ${s.table}
			WHERE user_id = ? AND context = ? ORDER BY id DESC;', [user_id, context]) or {
			return failure(err)
		}
	}
	mut out := []authkit.Token{cap: rows.len}
	for row in rows {
		out << token_from_row(row)
	}
	return out
}

// delete removes the row for a digest and a context. A missing row is not an
// error, which keeps logout idempotent.
pub fn (mut s SqliteStore) delete(value string, context string) ! {
	s.db.exec_param_many('DELETE FROM ${s.table} WHERE token = ? AND context = ?;', [
		value,
		context,
	]) or { return failure(err) }
}

// delete_all removes a user's rows in one context and leaves the rest alone. An
// empty context is rejected, because it would silently wipe every flow.
pub fn (mut s SqliteStore) delete_all(user_id string, context string) ! {
	require_context(context, 'delete_all')!
	s.db.exec_param_many('DELETE FROM ${s.table} WHERE user_id = ? AND context = ?;', [
		user_id,
		context,
	]) or { return failure(err) }
}

// delete_expired removes rows that expired before `before`. A row without a
// recorded expiry compares its inserted_at.
pub fn (mut s SqliteStore) delete_expired(before string) ! {
	// A row without a recorded expiry expired when it was inserted.
	query := if s.has_column('expires_at') {
		"DELETE FROM ${s.table} WHERE COALESCE(NULLIF(expires_at, ''), inserted_at) < ?;"
	} else {
		'DELETE FROM ${s.table} WHERE inserted_at < ?;'
	}
	s.db.exec_param_many(query, [before]) or { return failure(err) }
}

fn token_from_row(row driver.Row) authkit.Token {
	return authkit.Token{
		id:               row.get_int('id')
		user_id:          row.get_string('user_id')
		value:            row.get_string('token')
		context:          row.get_string('context')
		sent_to:          opt_str(row.get_string('sent_to'))
		authenticated_at: opt_str(row.get_string('authenticated_at'))
		inserted_at:      row.get_string('inserted_at')
		expires_at:       opt_str(row.get_string('expires_at'))
		metadata:         decode_metadata(row.get_string('metadata'))
	}
}

// decode_metadata reads the metadata column, tolerating a table that has no such
// column and rows written before it existed.
fn decode_metadata(raw string) map[string]string {
	if raw == '' {
		return map[string]string{}
	}
	return json2.decode[map[string]string](raw) or { map[string]string{} }
}

// opt_str converts an empty SQL text value into none.
fn opt_str(s string) ?string {
	return if s == '' { none } else { s }
}

// failure wraps a driver error into a store failure, which is the only error kind
// an adapter reports. It mirrors authkit's own helper, which is private to that
// package.
fn failure(err IError) IError {
	return IError(authkit.Error{
		kind:   .store_failure
		detail: err.msg()
	})
}

// require_context rejects an empty context for an operation that writes. It
// mirrors authkit's private helper; an adapter must enforce the same rule.
fn require_context(context string, operation string) ! {
	if context == '' {
		return IError(authkit.Error{
			kind:   .wrong_context
			detail: '${operation} requires a context'
		})
	}
}
