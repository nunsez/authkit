module authkit

import crypto.subtle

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
	return subtle.constant_time_compare(expected.bytes(), submitted.bytes()) == 1
}
