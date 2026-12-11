module pg_store

import authkit
import db.pg
import json2
import strconv

// default_table is the table the adapter creates and queries.
pub const default_table = 'auth_tokens'

// PgStore is an authkit.TokenStore backed by a PostgreSQL pool. The pool is
// owned by the caller: the store never opens, closes or commits anything, so it
// composes with whatever transaction the application is already in. Each
// operation borrows a connection from the pool for the duration of one query.
pub struct PgStore {
pub:
	table string
pub mut:
	// columns holds the table's column names as reported by the catalog. The
	// adapter uses it to read and write only the columns that exist, so it can
	// also be pointed at a table created before expires_at or metadata were
	// added.
	columns []string
mut:
	db &pg.DB = unsafe { nil }
}

// new_store wraps an existing pool. An empty table name selects default_table.
pub fn new_store(db &pg.DB, table string) !PgStore {
	name := if table == '' { default_table } else { table }
	if !valid_identifier(name) {
		return IError(authkit.Error{
			kind:   .store_failure
			detail: 'invalid table name "${name}"'
		})
	}
	mut store := PgStore{
		table: name
		// The pool is owned by the caller and outlives the store, so the pointer
		// never dangles; V cannot prove that on its own.
		db:    unsafe { db }
	}
	store.probe()
	return store
}

// exec runs a statement without parameters.
fn (s &PgStore) exec(query string) ![]pg.Row {
	mut db := s.db
	return db.exec(query)
}

// exec_params runs a statement with `$1..$n` placeholders.
fn (s &PgStore) exec_params(query string, params []string) ![]pg.Row {
	mut db := s.db
	return db.exec_param_many(query, params)
}

// probe refreshes the column list. A missing table yields an empty list, which
// is what a store looks like before create_table runs.
fn (mut s PgStore) probe() {
	s.columns = []
	rows := s.exec_params('SELECT column_name FROM information_schema.columns
		WHERE table_name = $1 AND table_schema = current_schema()
		ORDER BY ordinal_position;', [s.table]) or { return }
	for row in rows {
		name := row.val(0)
		if name != '' {
			s.columns << name
		}
	}
}

// capabilities reports the optional columns the probed table has. A table that
// does not exist yet reports every field, because create_table would create it.
pub fn (s &PgStore) capabilities() authkit.StoreCapabilities {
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
fn (s &PgStore) has_column(name string) bool {
	return s.columns.len == 0 || name in s.columns
}

// select_list is the column order every read uses, so a row can be parsed by
// position. Only the columns the table has are selected.
fn (s &PgStore) select_list() []string {
	mut cols := ['id', 'user_id', 'token', 'context', 'inserted_at']
	if s.has_column('sent_to') {
		cols << 'sent_to'
	}
	if s.has_column('authenticated_at') {
		cols << 'authenticated_at'
	}
	if s.has_column('expires_at') {
		cols << 'expires_at'
	}
	if s.has_column('metadata') {
		cols << 'metadata'
	}
	return cols
}

// valid_identifier keeps the configured table name from injecting SQL; the name
// is configuration, not user input, but it is interpolated into every query.
fn valid_identifier(name string) bool {
	// PostgreSQL folds an unquoted identifier to lower case, and the index names
	// append a suffix to the table name, so a name has to be lower case and short
	// enough to leave room for that suffix inside PostgreSQL's 63-byte limit.
	if name == '' || name.len > 40 {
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

// with_db returns a copy of the store bound to another pool, keeping the probed
// column list. Applications that build one store at startup and hand it to a
// unit of work rebind it, so the catalog probe does not run on every request.
pub fn (s &PgStore) with_db(db &pg.DB) PgStore {
	return PgStore{
		table:   s.table
		columns: s.columns.clone()
		db:      unsafe { db }
	}
}

// create_table creates the table and its indexes when they are missing. It
// matches `schema.sql` in this directory, which is the reference a migration
// copies; a test executes that file and compares the result.
pub fn (mut s PgStore) create_table() ! {
	s.exec('CREATE TABLE IF NOT EXISTS ${s.table} (
		id BIGSERIAL PRIMARY KEY,
		user_id TEXT NOT NULL,
		token TEXT NOT NULL,
		context TEXT NOT NULL,
		sent_to TEXT,
		authenticated_at TEXT,
		inserted_at TEXT NOT NULL,
		expires_at TEXT,
		metadata TEXT
	);')!
	s.exec('CREATE UNIQUE INDEX IF NOT EXISTS ${s.table}_context_token_index ON ${s.table} (context, token);')!
	s.exec('CREATE INDEX IF NOT EXISTS ${s.table}_user_id_index ON ${s.table} (user_id);')!
	s.exec('CREATE INDEX IF NOT EXISTS ${s.table}_expires_at_index ON ${s.table} (expires_at);')!
	s.probe()
}

// insert writes a row, using only the columns the table has, so the store also
// works against a table created before expires_at or metadata were added. The
// returned row carries the id PostgreSQL assigned to it.
pub fn (mut s PgStore) insert(t authkit.NewToken) !authkit.Token {
	cols := s.select_list()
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
	rows := s.exec_params('INSERT INTO ${s.table}
		(${columns.join(', ')})
		VALUES (${placeholders(columns.len)}) RETURNING ${cols.join(', ')};', values) or {
		return failure(err)
	}
	if rows.len == 0 {
		return failure(error('insert returned no row'))
	}
	return token_from_row(rows[0], cols)
}

// take removes and returns the row for a digest and a context in one statement.
// A missing row is none, not an error; two concurrent calls cannot both receive
// the same row.
pub fn (mut s PgStore) take(value string, context string) !authkit.MaybeToken {
	cols := s.select_list()
	rows := s.exec_params('DELETE FROM ${s.table} WHERE token = $1 AND context = $2 RETURNING ${cols.join(', ')};',
		[value, context]) or { return failure(err) }
	if rows.len == 0 {
		return authkit.MaybeToken{}
	}
	return authkit.MaybeToken{
		token: token_from_row(rows[0], cols)
	}
}

// update applies a patch to a row and returns its new state. A patch that names
// a column the table does not have is an error rather than a silent drop, so a
// store pointed at an old table reports the mismatch instead of losing the write.
pub fn (mut s PgStore) update(id int, patch authkit.TokenPatch) !authkit.MaybeToken {
	mut assignments := []string{}
	mut values := []string{}
	if value := patch.expires_at {
		if !s.has_column('expires_at') {
			return missing_column(s.table, 'expires_at')
		}
		assignments << 'expires_at = $${values.len + 1}'
		values << value
	}
	if value := patch.authenticated_at {
		if !s.has_column('authenticated_at') {
			return missing_column(s.table, 'authenticated_at')
		}
		assignments << 'authenticated_at = $${values.len + 1}'
		values << value
	}
	if value := patch.metadata {
		if !s.has_column('metadata') {
			return missing_column(s.table, 'metadata')
		}
		assignments << 'metadata = $${values.len + 1}'
		values << json2.encode(value)
	}
	if assignments.len == 0 {
		return s.find_by_id(id)!
	}
	values << id.str()
	s.exec_params('UPDATE ${s.table} SET ${assignments.join(', ')} WHERE id = $${values.len};', values) or {
		return failure(err)
	}
	return s.find_by_id(id)!
}

// find_by_id returns the row with this id. An update reads it back, so the caller
// sees the stored state rather than the patch it asked for.
fn (s &PgStore) find_by_id(id int) !authkit.MaybeToken {
	cols := s.select_list()
	rows := s.exec_params('SELECT ${cols.join(', ')} FROM ${s.table} WHERE id = $1 LIMIT 1;', [
		id.str(),
	]) or { return failure(err) }
	if rows.len == 0 {
		return authkit.MaybeToken{}
	}
	return authkit.MaybeToken{
		token: token_from_row(rows[0], cols)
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
// that a broken pool can fail.
pub fn (s &PgStore) len() !int {
	rows := s.exec('SELECT COUNT(*) FROM ${s.table};') or { return failure(err) }
	if rows.len == 0 {
		return 0
	}
	return int_value(rows[0].val(0))
}

// find returns the row for a digest and a context, or an empty `MaybeToken` when
// no row matches. A failed query is an error: an outage must not look like a
// missing token.
pub fn (s &PgStore) find(value string, context string) !authkit.MaybeToken {
	cols := s.select_list()
	rows := s.exec_params('SELECT ${cols.join(', ')} FROM ${s.table}
		WHERE token = $1 AND context = $2 LIMIT 1;', [value, context]) or { return failure(err) }
	if rows.len == 0 {
		return authkit.MaybeToken{}
	}
	return authkit.MaybeToken{
		token: token_from_row(rows[0], cols)
	}
}

// list returns a user's rows, newest first. An empty context matches every
// context, so the filter is optional rather than a separate query.
pub fn (s &PgStore) list(user_id string, context string) ![]authkit.Token {
	cols := s.select_list()
	rows := if context == '' {
		s.exec_params('SELECT ${cols.join(', ')} FROM ${s.table}
			WHERE user_id = $1 ORDER BY id DESC;', [user_id]) or { return failure(err) }
	} else {
		s.exec_params('SELECT ${cols.join(', ')} FROM ${s.table}
			WHERE user_id = $1 AND context = $2 ORDER BY id DESC;', [user_id, context]) or {
			return failure(err)
		}
	}
	mut out := []authkit.Token{cap: rows.len}
	for row in rows {
		out << token_from_row(row, cols)
	}
	return out
}

// delete removes the row for a digest and a context. A missing row is not an
// error, which keeps logout idempotent.
pub fn (mut s PgStore) delete(value string, context string) ! {
	s.exec_params('DELETE FROM ${s.table} WHERE token = $1 AND context = $2;', [
		value,
		context,
	]) or { return failure(err) }
}

// delete_all removes a user's rows in one context and leaves the rest alone. An
// empty context is rejected, because it would silently wipe every flow.
pub fn (mut s PgStore) delete_all(user_id string, context string) ! {
	require_context(context, 'delete_all')!
	s.exec_params('DELETE FROM ${s.table} WHERE user_id = $1 AND context = $2;', [
		user_id,
		context,
	]) or { return failure(err) }
}

// delete_expired removes rows that expired before `before`. A row without a
// recorded expiry compares its inserted_at.
pub fn (mut s PgStore) delete_expired(before string) ! {
	// A row without a recorded expiry expired when it was inserted.
	query := if s.has_column('expires_at') {
		'DELETE FROM ${s.table} WHERE COALESCE(NULLIF(expires_at, \'\'), inserted_at) < $1;'
	} else {
		'DELETE FROM ${s.table} WHERE inserted_at < $1;'
	}
	s.exec_params(query, [before]) or { return failure(err) }
}

// placeholders builds the `$1, $2, ...` list for an INSERT of n values.
fn placeholders(n int) string {
	mut out := []string{cap: n}
	for i in 1 .. n + 1 {
		out << '$${i}'
	}
	return out.join(', ')
}

// token_from_row reads a row selected with `cols`. The column-to-index map is
// built once per row, so reading a field is a map lookup rather than a scan.
fn token_from_row(row pg.Row, cols []string) authkit.Token {
	mut index := map[string]int{}
	for i, col in cols {
		index[col] = i
	}
	return authkit.Token{
		id:               int_value(value_at(row, index, 'id'))
		user_id:          value_at(row, index, 'user_id')
		value:            value_at(row, index, 'token')
		context:          value_at(row, index, 'context')
		sent_to:          opt_str(value_at(row, index, 'sent_to'))
		authenticated_at: opt_str(value_at(row, index, 'authenticated_at'))
		inserted_at:      value_at(row, index, 'inserted_at')
		expires_at:       opt_str(value_at(row, index, 'expires_at'))
		metadata:         decode_metadata(value_at(row, index, 'metadata'))
	}
}

// value_at reads the value of a named column from a row selected with `cols`,
// yielding an empty string for a column the table does not have.
fn value_at(row pg.Row, index map[string]int, name string) string {
	if i := index[name] {
		return row.val(i)
	}
	return ''
}

// int_value parses an integer column. A malformed value yields zero rather than
// clamping to max_i64, which is what string.int() would do.
fn int_value(s string) int {
	return int(strconv.parse_int(s, 10, 64) or { 0 })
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
