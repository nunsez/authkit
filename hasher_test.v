module authkit

fn new_test_hasher() !Argon2Hasher {
	// Cheap parameters keep the test suite fast; the production defaults are
	// exercised by new_argon2_hasher in the application, not here.
	return new_argon2_hasher(Argon2Params{
		time:    1
		memory:  8192
		threads: 1
	})
}

fn verify_ok(hasher Hasher, verifier string, password string) bool {
	return hasher.verify(verifier, password) or { panic(err.msg()) }
}

fn test_token_roundtrip() {
	raw := random_token()!
	assert raw.len == token_bytes
	encoded := encode_token(raw)
	assert decode_token(encoded) or { [] } == raw
}

fn test_token_rejects_malformed_values() {
	assert decode_token('') == none
	assert decode_token('not base64!!') == none
	// A valid token of the wrong length must not reach the store.
	assert decode_token(encode_token([]u8{len: 8})) == none
	// Padding is not part of the encoding this module produces.
	raw := random_token()!
	assert decode_token(encode_token(raw) + '=') == none
}

fn test_token_hash_is_deterministic_and_not_the_token() {
	raw := random_token()!
	hashed := hash_token(raw)
	assert hashed == hash_token(raw)
	assert hashed != encode_token(raw)
	assert hash_token(random_token()!) != hashed
}

fn test_hasher_roundtrip() {
	hasher := new_test_hasher()!
	verifier := hasher.hash('correct horse battery staple')!
	assert verifier.starts_with('$argon2id$')
	assert verify_ok(hasher, verifier, 'correct horse battery staple')
	assert !verify_ok(hasher, verifier, 'wrong password')
}

fn test_hasher_verifies_every_hash_with_a_fresh_salt() {
	hasher := new_test_hasher()!
	first := hasher.hash('same password')!
	second := hasher.hash('same password')!
	assert first != second
	assert verify_ok(hasher, first, 'same password')
	assert verify_ok(hasher, second, 'same password')
}

fn test_hasher_rejects_empty_verifier_and_empty_password() {
	hasher := new_test_hasher()!
	assert !verify_ok(hasher, '', 'any password')
	assert !verify_ok(hasher, '', '')
	verifier := hasher.hash('secret')!
	assert !verify_ok(hasher, verifier, '')
}

fn test_hasher_decoy_uses_configured_params() {
	// The decoy verifier is derived from the hasher's own parameters, so an
	// empty verifier costs the same as a real one. Comparing the stored params
	// is the observable part of that guarantee.
	hasher := new_test_hasher()!
	assert hasher.dummy.starts_with('$argon2id$v=19$m=8192,t=1,p=1$')
}

fn test_needs_rehash_accepts_current_parameters() {
	hasher := new_test_hasher()!
	verifier := hasher.hash('secret')!
	assert !hasher.needs_rehash(verifier)
}

fn test_needs_rehash_detects_weaker_parameters() {
	weak := new_argon2_hasher(Argon2Params{
		time:    1
		memory:  8192
		threads: 1
	})!
	strong := new_argon2_hasher(Argon2Params{
		time:    3
		memory:  65536
		threads: 4
	})!
	verifier := weak.hash('secret')!
	assert strong.needs_rehash(verifier)
	assert weak.needs_rehash(verifier) == false
}

fn test_needs_rehash_rejects_foreign_verifiers() {
	hasher := new_test_hasher()!
	for verifier in [
		'',
		'not-a-hash',
		'$pbkdf2-sha256$v1$600000$c2FsdA$a2V5',
		'$2b$12$abcdefghijklmnopqrstuv',
		'$argon2id$v=19$garbage$c2FsdA$a2V5',
		'$argon2id$v=19$m=8192,t=1$c2FsdA$a2V5',
	] {
		assert hasher.needs_rehash(verifier), 'verifier "${verifier}" was treated as current'
	}
}
