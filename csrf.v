module authkit

import crypto.hmac
import crypto.sha256
import encoding.base64
import strconv
import time

// csrf_metadata_key is the session row metadata key that carries the token. The
// value is part of the stored row, not of the public contract: a caller reads the
// token from `SessionState.csrf_token`.
pub const csrf_metadata_key = 'csrf'

// csrf_metadata builds the metadata a session row is inserted with. A store that
// cannot persist metadata returns an empty `csrf_token` on lookup, and a caller
// that protects forms must then refuse the request rather than accept it.
fn csrf_metadata(token string) map[string]string {
	return {
		csrf_metadata_key: token
	}
}

// csrf_verify reports whether a submitted value is the token issued with the
// session. It is a constant-time comparison, so a wrong value does not leak how
// much of it was right, and an empty expected value never matches: a session
// whose token was not persisted fails closed.
//
// The token travels in a form field or a request header; which one is the
// application's choice, and so is the status it answers with. This function only
// answers the question.
pub fn csrf_verify(expected string, submitted string) bool {
	if expected == '' || submitted == '' {
		return false
	}
	return secure_compare(expected.bytes(), submitted.bytes())
}

// csrf_max_len bounds a submitted value so a hostile form field cannot make the
// HMAC work unbounded. A minted token is far shorter.
const csrf_max_len = 160

// csrf_mint returns a signed, expiring token for a stateless CSRF check. The
// application stores the returned value in its own cookie and embeds the same
// value in the form, then passes both to csrf_check. `secret` is the HMAC key:
// use a random value of at least 32 bytes, shared only by the server. An empty
// secret or a non-positive lifetime is invalid_config.
pub fn csrf_mint(secret string, validity_minutes int, now time.Time) !string {
	if secret == '' {
		return IError(Error{
			kind:   .invalid_config
			detail: 'csrf secret must not be empty'
		})
	}
	if validity_minutes <= 0 {
		return IError(Error{
			kind:   .invalid_config
			detail: 'csrf validity_minutes must be positive'
		})
	}
	expire := now.unix() + i64(validity_minutes) * 60
	nonce := encode_token(random_token()!)
	payload := '${expire}.${nonce}'
	return '${payload}.${csrf_mac(secret, payload)}'
}

// csrf_check reports whether `submitted` is a live token minted with `secret`
// and equals the value the application stored in `cookie`. Both parts are
// required: a valid signature alone would accept a token an attacker minted for
// their own browser. The comparison is constant-time, and a malformed, expired,
// empty or mismatched value fails closed. The cookie must be HttpOnly, Secure and
// host-only, with SameSite=Lax or stricter.
pub fn csrf_check(secret string, submitted string, cookie string, now time.Time) bool {
	if secret == '' || submitted == '' || cookie == '' || submitted.len > csrf_max_len {
		return false
	}
	if !secure_compare(submitted.bytes(), cookie.bytes()) {
		return false
	}
	parts := submitted.split('.')
	if parts.len != 3 || parts[0] == '' || parts[1] == '' || parts[2] == '' {
		return false
	}
	expire := strconv.parse_int(parts[0], 10, 64) or { return false }
	if expire <= now.unix() {
		return false
	}
	payload := '${parts[0]}.${parts[1]}'
	expected := csrf_mac(secret, payload)
	return secure_compare(expected.bytes(), parts[2].bytes())
}

fn csrf_mac(secret string, payload string) string {
	return base64.url_encode(hmac.new(secret.bytes(), payload.bytes(), sha256.sum, sha256.block_size))
}
