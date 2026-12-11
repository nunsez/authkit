module authkit

import time

// remember_context isolates the persistent remember-me token from the session and
// from the e-mail flows, so revoking one leaves the others alone.
pub const remember_context = 'remember'

// RememberConfig describes the persistent token behind "remember me". The token
// is separate from the session cookie, so remembering a user does not extend the
// session's lifetime; it only lets the application issue a fresh session later.
pub struct RememberConfig {
pub:
	// validity_days is how long the token lives. It is recorded when the token is
	// issued, so a later change affects only tokens issued after it.
	validity_days int = 30
}

// default_remember_config is the lifetime most applications want.
pub const default_remember_config = RememberConfig{}

// IssuedRememberToken is the raw value for the caller's cookie.
pub struct IssuedRememberToken {
pub:
	token string
}

// issue_remember_token stores a persistent token and returns the raw value. The
// cookie is the caller's: this package never sees a header.
pub fn issue_remember_token(mut store TokenStore, user_id string, cfg RememberConfig, now time.Time) !IssuedRememberToken {
	if cfg.validity_days <= 0 {
		return IError(Error{
			kind:   .invalid_config
			detail: 'RememberConfig.validity_days must be positive'
		})
	}
	raw := random_token()!
	store.insert(NewToken{
		user_id:     user_id
		value:       hash_token(raw)
		context:     remember_context
		inserted_at: now_iso(now)
		expires_at:  now_iso(now.add_days(cfg.validity_days))
	})!
	return IssuedRememberToken{
		token: encode_token(raw)
	}
}

// consume_remember_token resolves a persistent token, deletes it and returns the
// user id. It is single use by design: the caller starts a session and issues a
// new token, so a stolen cookie stops working after the owner's next visit.
pub fn consume_remember_token(mut store TokenStore, raw_token string, cfg RememberConfig, now time.Time) !string {
	if cfg.validity_days <= 0 {
		return IError(Error{
			kind:   .invalid_config
			detail: 'RememberConfig.validity_days must be positive'
		})
	}
	token := resolve_scoped_token(mut store, raw_token, remember_context, cfg.validity_days * 24 * 60,
		now, true)!
	return token.user_id
}

// revoke_remember_tokens deletes every persistent token of a user. A password
// change that must kill every flow calls TokenStore.delete_all_contexts instead;
// this helper is for a scoped revocation that leaves sessions alone.
pub fn revoke_remember_tokens(mut store TokenStore, user_id string) ! {
	store.delete_all(user_id, remember_context)!
}
