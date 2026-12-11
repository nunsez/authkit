module authkit

import json2
import time

// api_key_context isolates API keys from sessions and from the e-mail flows, so
// revoking a key never logs a user out and revoking a session never disables a key.
pub const api_key_context = 'api_key'

// api_key_scopes_key is the metadata key that carries the key's scopes.
pub const api_key_scopes_key = 'scopes'

// ApiKeyConfig describes an API key. Keys are long-lived by nature, so the
// default lifetime is a year; it is recorded at issue like every other expiry.
pub struct ApiKeyConfig {
pub:
	// validity_days is how long the key lives. A non-positive value would make it
	// expire immediately, so issue_api_key and verify_api_key reject one.
	validity_days int = 365
}

// default_api_key_config is the lifetime most applications want.
pub const default_api_key_config = ApiKeyConfig{}

// IssuedApiKey is the raw key. It is shown once; only its digest is persisted.
pub struct IssuedApiKey {
pub:
	token string
}

// ApiKey is a verified key: who it belongs to and what it may do.
pub struct ApiKey {
pub:
	user_id string
	scopes  []string
}

// issue_api_key stores a key with its scopes and returns the raw value. Scopes
// are opaque strings for the application; this package only carries them, so the
// authorization decision stays above the boundary.
pub fn issue_api_key(mut store TokenStore, user_id string, scopes []string, cfg ApiKeyConfig, now time.Time) !IssuedApiKey {
	if cfg.validity_days <= 0 {
		return IError(Error{
			kind:   .invalid_config
			detail: 'ApiKeyConfig.validity_days must be positive'
		})
	}
	if !store.capabilities().metadata {
		return IError(Error{
			kind:   .unsupported_schema
			detail: 'the token table has no metadata column for scopes'
		})
	}
	raw := random_token()!
	store.insert(NewToken{
		user_id:     user_id
		value:       hash_token(raw)
		context:     api_key_context
		inserted_at: now_iso(now)
		expires_at:  now_iso(now.add_days(cfg.validity_days))
		metadata:    {
			api_key_scopes_key: json2.encode(scopes)
		}
	})!
	return IssuedApiKey{
		token: encode_token(raw)
	}
}

// verify_api_key resolves a raw key and returns the user and scopes it carries.
// It does not consume the key: an API key is reusable until it is revoked or
// expires. A malformed, unknown, expired or revoked value is an ErrorKind, so a
// caller can answer 401 without an `or` block for absence.
pub fn verify_api_key(mut store TokenStore, raw_token string, cfg ApiKeyConfig, now time.Time) !ApiKey {
	if cfg.validity_days <= 0 {
		return IError(Error{
			kind:   .invalid_config
			detail: 'ApiKeyConfig.validity_days must be positive'
		})
	}
	token := resolve_scoped_token(mut store, raw_token, api_key_context, cfg.validity_days * 24 * 60,
		now, false)!
	return ApiKey{
		user_id: token.user_id
		scopes:  decode_scopes(token.metadata[api_key_scopes_key] or { '' })
	}
}

// revoke_api_key deletes one key. Revoking an unknown value is not an error,
// which keeps the call idempotent.
pub fn revoke_api_key(mut store TokenStore, raw_token string) ! {
	raw := decode_token(raw_token) or { return }
	store.delete(hash_token(raw), api_key_context)!
}

// revoke_api_keys deletes every key of a user.
pub fn revoke_api_keys(mut store TokenStore, user_id string) ! {
	store.delete_all(user_id, api_key_context)!
}

// decode_scopes reads the scope list from a row's metadata. A store that did not
// persist metadata yields no scopes, which denies rather than grants.
fn decode_scopes(raw string) []string {
	if raw == '' {
		return []string{}
	}
	return json2.decode[[]string](raw) or { []string{} }
}
