module authkit

import crypto.rand
import crypto.sha256
import encoding.base64

// token_bytes is the size of a raw session or e-mail token.
pub const token_bytes = 32

// random_token returns token_bytes of cryptographically secure random bytes.
pub fn random_token() ![]u8 {
	return rand.bytes(token_bytes)!
}

// generate_salt returns 16 cryptographically random bytes encoded as hexadecimal.
pub fn generate_salt() string {
	return (rand.bytes(16) or { panic(err) }).hex()
}

// encode_token encodes raw bytes as unpadded base64url.
pub fn encode_token(raw []u8) string {
	return base64.url_encode(raw)
}

// decode_token decodes an unpadded base64url token. Values that do not
// round-trip to token_bytes are rejected, so malformed input never reaches the
// store and every lookup runs with a uniformly shaped key.
pub fn decode_token(encoded string) ?[]u8 {
	if encoded == '' {
		return none
	}
	raw := base64.url_decode(encoded)
	if raw.len != token_bytes || encode_token(raw) != encoded {
		return none
	}
	return raw
}

// hash_token returns the unpadded base64url SHA-256 digest of a raw token. Only
// this digest is persisted, so a leaked table does not expose live tokens.
pub fn hash_token(raw []u8) string {
	return base64.url_encode(sha256.sum(raw))
}
