module authkit

import time

// resolve_scoped_token is the one rule for a token that belongs to a single flow:
// decode it, take or find it in its context, reject it when expired, and return
// it. E-mail links, remember-me tokens and API keys share it, so they cannot
// drift apart.
//
// A consuming call uses `take`, so the row is removed in the same store
// operation that reads it and two concurrent requests cannot both succeed.
// `validity_minutes` is only the fallback for a row written before `expires_at`
// was persisted; a recorded expiry always wins.
fn resolve_scoped_token(mut store TokenStore, raw_token string, context string, validity_minutes int, now time.Time, consume bool) !Token {
	raw := decode_token(raw_token) or {
		return IError(Error{
			kind: .invalid_token
		})
	}
	value := hash_token(raw)
	mut token := Token{}
	if consume {
		taken := store.take(value, context)!
		token = taken.token or {
			return IError(Error{
				kind: .invalid_token
			})
		}
	} else {
		found := store.find(value, context)!
		token = found.token or {
			return IError(Error{
				kind: .invalid_token
			})
		}
	}
	inserted := parse_timestamp(token.inserted_at) or {
		return IError(Error{
			kind: .invalid_token
		})
	}
	expires_at := token.expires_at or { now_iso(inserted.add_seconds(validity_minutes * 60)) }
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
	return token
}
