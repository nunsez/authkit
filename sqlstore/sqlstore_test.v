module sqlstore

import authkit

fn test_opt_str_maps_empty_to_none() {
	assert opt_str('') == none
	assert opt_str('value') or { '' } == 'value'
}

fn test_metadata_roundtrips() {
	raw := encode_metadata({
		'ip':   '127.0.0.1'
		'csrf': 'token'
	})
	decoded := decode_metadata(raw)
	assert decoded['ip'] == '127.0.0.1'
	assert decoded['csrf'] == 'token'
	assert decode_metadata('').len == 0
	assert decode_metadata('not json').len == 0
}

fn test_valid_identifier_rejects_unsafe_names() {
	assert valid_identifier('auth_tokens', 64)
	assert valid_identifier('auth2_tokens', 64)
	assert !valid_identifier('', 64)
	assert !valid_identifier('AuthTokens', 64)
	assert !valid_identifier('auth-tokens', 64)
	assert !valid_identifier('1auth', 64)
	assert !valid_identifier('x'.repeat(65), 64)
	assert valid_identifier('x'.repeat(64), 64)
	assert !valid_identifier('x'.repeat(41), 40)
}

fn test_select_list_follows_the_capabilities() {
	full := select_list(authkit.StoreCapabilities{
		expires_at:       true
		metadata:         true
		sent_to:          true
		authenticated_at: true
	})
	assert full == ['id', 'user_id', 'token', 'context', 'inserted_at', 'sent_to', 'authenticated_at',
		'expires_at', 'metadata']
	legacy := select_list(authkit.StoreCapabilities{})
	assert legacy == ['id', 'user_id', 'token', 'context', 'inserted_at']
}

fn test_insert_columns_skips_missing_and_empty_fields() {
	full := authkit.StoreCapabilities{
		expires_at:       true
		metadata:         true
		sent_to:          true
		authenticated_at: true
	}
	columns, values := insert_columns(authkit.NewToken{
		user_id:          '42'
		value:            'digest'
		context:          authkit.session_context
		sent_to:          'user@example.com'
		authenticated_at: '2026-01-01T00:00:00.000000Z'
		inserted_at:      '2026-01-01T00:00:00.000000Z'
		expires_at:       '2026-01-15T00:00:00.000000Z'
		metadata:         {
			'ip': '127.0.0.1'
		}
	}, full)
	assert columns == ['user_id', 'token', 'context', 'inserted_at', 'sent_to', 'authenticated_at',
		'expires_at', 'metadata']
	assert values.len == columns.len
	assert values[4] == 'user@example.com'
	assert values[7].contains('127.0.0.1')

	legacy_columns, legacy_values := insert_columns(authkit.NewToken{
		user_id:     '42'
		value:       'digest'
		context:     authkit.session_context
		inserted_at: '2026-01-01T00:00:00.000000Z'
		metadata:    {
			'ip': '127.0.0.1'
		}
	}, authkit.StoreCapabilities{})
	assert legacy_columns == ['user_id', 'token', 'context', 'inserted_at']
	assert legacy_values.len == legacy_columns.len
}

fn test_expired_query_falls_back_to_inserted_at() {
	with_expiry := expired_query('auth_tokens', true, '?')
	assert with_expiry.contains('expires_at')
	assert with_expiry.contains('inserted_at')
	assert expired_query('auth_tokens', false, '?') == 'DELETE FROM auth_tokens WHERE inserted_at < ?;'
	assert expired_query('auth_tokens', true, '$1').ends_with('< $1;')
}

fn test_failure_uses_the_store_failure_kind() {
	err := failure(error('connection closed'))
	assert authkit.kind_of(err) == .store_failure
	assert err.msg().contains('connection closed')
}

fn test_require_context_rejects_an_empty_context() {
	if _ := require_context('', 'delete_all') {
		assert false, 'an empty context was accepted'
	} else {
		assert authkit.kind_of(err) == .wrong_context
	}
	require_context(authkit.session_context, 'delete_all')!
}
