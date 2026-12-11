module authkit

import crypto.argon2
import encoding.base64
import strconv

// Hasher is the password hashing port. Applications whose existing data is
// bcrypt or PBKDF2 supply their own implementation; the rest use
// new_argon2_hasher.
pub interface Hasher {
	hash(password string) !string
	// verify compares a password with a stored verifier. An empty verifier
	// always fails, but the implementation must still run the full derivation:
	// unknown accounts and wrong passwords then cost the same time, which keeps
	// the login endpoint from leaking which addresses are registered. A failure
	// that is not a mismatch, such as an unreachable key store, travels on the
	// error channel so the caller can answer with an outage instead of a bad
	// password.
	verify(verifier string, password string) !bool
}

// Argon2Params are the cost parameters of an Argon2id derivation.
pub struct Argon2Params {
pub:
	time     u32 = argon2.default_time
	memory   u32 = argon2.default_memory
	threads  u8  = argon2.default_threads
	key_len  int = 32
	salt_len int = 16
}

// Argon2Hasher hashes passwords with Argon2id (PHC string output) and keeps a
// decoy verifier derived with its own parameters, so verifying an empty
// verifier costs exactly as much as verifying a real one.
pub struct Argon2Hasher {
pub:
	params Argon2Params
	dummy  string
}

// new_argon2_hasher builds a hasher and pays the one-time cost of deriving the
// decoy verifier from the configured parameters.
pub fn new_argon2_hasher(params Argon2Params) !Argon2Hasher {
	return Argon2Hasher{
		params: params
		dummy:  derive(params, 'authkit-decoy-${generate_salt()!}')!
	}
}

fn derive(params Argon2Params, password string) !string {
	return argon2.generate_from_password_with_params(password.bytes(), argon2.Params{
		time:     params.time
		memory:   params.memory
		threads:  params.threads
		key_len:  params.key_len
		salt_len: params.salt_len
	})!
}

// hash derives a verifier with a fresh salt and the configured parameters. The
// result is a PHC string, so it carries its own cost parameters.
pub fn (h Argon2Hasher) hash(password string) !string {
	return derive(h.params, password)!
}

// verify compares a password with a stored verifier. An empty verifier is
// checked against the decoy, so an unknown account costs the same as a wrong
// password and still fails. Argon2 is local, so a derivation or decode failure
// is reported as a mismatch; a remote Hasher can use the error channel.
pub fn (h Argon2Hasher) verify(verifier string, password string) !bool {
	target := if verifier == '' { h.dummy } else { verifier }
	argon2.compare_hash_and_password(password.bytes(), target.bytes()) or { return false }
	return verifier != ''
}

// needs_rehash reports whether a stored verifier was derived with weaker
// parameters than the ones this hasher is configured with. Applications call it
// after a successful login and re-hash the password then, which is the only
// moment the plaintext is available.
pub fn (h Argon2Hasher) needs_rehash(verifier string) bool {
	parts := verifier.split('$')
	if parts.len != 6 || parts[1] != 'argon2id' || parts[2] != 'v=19' {
		return true
	}
	mut memory := u32(0)
	mut passes := u32(0)
	mut threads := u8(0)
	for pair in parts[3].split(',') {
		key_value := pair.split('=')
		if key_value.len != 2 {
			return true
		}
		value := parse_u32(key_value[1]) or { return true }
		match key_value[0] {
			'm' { memory = value }
			't' { passes = value }
			'p' {
				if value > max_u8 {
					return true
				}
				threads = u8(value)
			}
			else { return true }
		}
	}
	if memory == 0 || passes == 0 || threads == 0 {
		return true
	}
	// A shorter salt or digest is weaker even when the cost parameters match.
	salt := base64.url_decode(parts[4])
	digest := base64.url_decode(parts[5])
	if salt.len != h.params.salt_len || digest.len != h.params.key_len {
		return true
	}
	return memory < h.params.memory || passes < h.params.time || threads < h.params.threads
}

// parse_u32 reads a decimal PHC parameter without string.u32's silent clamping
// and truncation.
fn parse_u32(value string) ?u32 {
	parsed := strconv.parse_int(value, 10, 64) or { return none }
	if parsed <= 0 || parsed > i64(max_u32) {
		return none
	}
	return u32(parsed)
}
