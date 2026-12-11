module sqlstore

import authkit
import json2

// opt_str converts an empty SQL text value into none, which is what an optional
// column reads back as.
pub fn opt_str(s string) ?string {
	return if s == '' { none } else { s }
}

// decode_metadata reads the metadata column, tolerating a table that has no such
// column and rows written before it existed.
pub fn decode_metadata(raw string) map[string]string {
	if raw == '' {
		return map[string]string{}
	}
	return json2.decode[map[string]string](raw) or { map[string]string{} }
}

// encode_metadata serialises a metadata map for a text column.
pub fn encode_metadata(metadata map[string]string) string {
	return json2.encode(metadata)
}

// failure wraps a driver error into a store failure, which is the only error kind
// an adapter reports.
pub fn failure(err IError) IError {
	return IError(authkit.Error{
		kind:   .store_failure
		detail: err.msg()
	})
}

// missing_column reports a patch that names a column the table does not have.
pub fn missing_column(table string, column string) IError {
	return IError(authkit.Error{
		kind:   .store_failure
		detail: 'table "${table}" has no ${column} column'
	})
}

// require_context rejects an empty context for an operation that writes, so a
// missing argument can never widen a delete to every flow.
pub fn require_context(context string, operation string) ! {
	if context == '' {
		return IError(authkit.Error{
			kind:   .wrong_context
			detail: '${operation} requires a context'
		})
	}
}

// valid_identifier keeps the configured table name from injecting SQL. The name
// is configuration, not user input, but it is interpolated into every query.
// `max_len` is the dialect's limit: SQLite allows 64 bytes, PostgreSQL leaves
// room for the index suffixes inside its 63-byte limit.
pub fn valid_identifier(name string, max_len int) bool {
	if name == '' || name.len > max_len {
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

// select_list is the column order every read uses. Only the columns the table
// has are selected, so a row can be parsed by name without fetching the rest.
pub fn select_list(caps authkit.StoreCapabilities) []string {
	mut columns := ['id', 'user_id', 'token', 'context', 'inserted_at']
	if caps.sent_to {
		columns << 'sent_to'
	}
	if caps.authenticated_at {
		columns << 'authenticated_at'
	}
	if caps.expires_at {
		columns << 'expires_at'
	}
	if caps.metadata {
		columns << 'metadata'
	}
	return columns
}

// insert_columns builds the column and value lists for an INSERT. It writes only
// the columns the table has and omits an empty metadata map, so the SQL is NULL
// rather than the JSON text "{}".
pub fn insert_columns(t authkit.NewToken, caps authkit.StoreCapabilities) ([]string, []string) {
	mut columns := ['user_id', 'token', 'context', 'inserted_at']
	mut values := [t.user_id, t.value, t.context, t.inserted_at]
	if caps.sent_to {
		columns << 'sent_to'
		values << t.sent_to or { '' }
	}
	if caps.authenticated_at {
		columns << 'authenticated_at'
		values << t.authenticated_at or { '' }
	}
	if caps.expires_at {
		columns << 'expires_at'
		values << t.expires_at or { '' }
	}
	if caps.metadata && t.metadata.len > 0 {
		columns << 'metadata'
		values << encode_metadata(t.metadata)
	}
	return columns, values
}

// expired_query builds the purge statement. A table without expires_at compares
// inserted_at, which is the same fallback the session helpers use.
pub fn expired_query(table string, has_expires_at bool, placeholder string) string {
	if has_expires_at {
		return "DELETE FROM ${table} WHERE COALESCE(NULLIF(expires_at, ''), inserted_at) < ${placeholder};"
	}
	return 'DELETE FROM ${table} WHERE inserted_at < ${placeholder};'
}
