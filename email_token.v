module authkit

import time

// EmailTokenConfig describes one single-use e-mail token flow.
pub struct EmailTokenConfig {
pub:
	// context is stored with the row; a token issued for one flow is rejected by
	// another even if the value leaks across.
	context          string
	validity_minutes int = 15
}

// Preconfigured flows. Each one pins the context and the lifetime the
// corresponding feature is expected to use.
pub const login_token_config = EmailTokenConfig{
	context:          login_context
	validity_minutes: 15
}

pub const update_email_token_config = EmailTokenConfig{
	context:          update_email_context
	validity_minutes: 7 * 24 * 60
}

pub const reset_password_token_config = EmailTokenConfig{
	context:          reset_password_context
	validity_minutes: 15
}

// IssuedEmailToken is a raw token for a link plus the address it was sent to.
pub struct IssuedEmailToken {
pub:
	token   string
	sent_to string
}

// EmailToken is a live token resolved from a URL value.
pub struct EmailToken {
pub:
	user_id string
	sent_to string
}

// issue_email_token stores a token for an e-mail link and returns the raw value.
// `sent_to` is bound to the token so a link cannot be replayed against a changed
// address.
pub fn issue_email_token(mut store TokenStore, user_id string, sent_to string, cfg EmailTokenConfig, now time.Time) !IssuedEmailToken {
	if cfg.context == '' {
		return IError(Error{
			kind:   .wrong_context
			detail: 'EmailTokenConfig.context is required'
		})
	}
	raw := random_token()!
	store.insert(NewToken{
		user_id:     user_id
		value:       hash_token(raw)
		context:     cfg.context
		sent_to:     sent_to
		inserted_at: now_iso(now)
		expires_at:  now_iso(now.add_seconds(cfg.validity_minutes * 60))
	})!
	return IssuedEmailToken{
		token:   encode_token(raw)
		sent_to: sent_to
	}
}

// peek_email_token resolves a token without consuming it. Confirmation pages
// need this: the user opens the link, sees who it is for, and only the form
// submission consumes it.
pub fn peek_email_token(mut store TokenStore, raw_token string, cfg EmailTokenConfig, now time.Time) !EmailToken {
	return resolve_email_token(mut store, raw_token, cfg, now, false)!
}

// consume_email_token resolves a token and deletes it in the same call, which
// makes it single use.
pub fn consume_email_token(mut store TokenStore, raw_token string, cfg EmailTokenConfig, now time.Time) !EmailToken {
	return resolve_email_token(mut store, raw_token, cfg, now, true)!
}

fn resolve_email_token(mut store TokenStore, raw_token string, cfg EmailTokenConfig, now time.Time, consume bool) !EmailToken {
	raw := decode_token(raw_token) or {
		return IError(Error{
			kind: .invalid_token
		})
	}
	value := hash_token(raw)
	token := store.find(value, cfg.context)!.token or {
		return IError(Error{
			kind: .invalid_token
		})
	}
	inserted := parse_timestamp(token.inserted_at) or {
		return IError(Error{
			kind: .invalid_token
		})
	}
	// A recorded expiry wins; a row written before the field existed keeps the
	// configured window.
	expires_at := token.expires_at or { now_iso(inserted.add_seconds(cfg.validity_minutes * 60)) }
	expires := parse_timestamp(expires_at) or {
		return IError(Error{
			kind: .invalid_token
		})
	}
	if expires.unix() <= now.unix() {
		return IError(Error{
			kind: .expired_token
		})
	}
	if consume {
		store.delete(value, cfg.context)!
	}
	return EmailToken{
		user_id: token.user_id
		sent_to: token.sent_to or { '' }
	}
}

// matches_email reports whether a token was issued for the address the account
// currently has. A link sent before an address change must not be honoured.
pub fn (t EmailToken) matches_email(email string) bool {
	return t.sent_to != '' && t.sent_to == email
}
