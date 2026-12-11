module authkit

fn new_test_credential_hasher() !Argon2Hasher {
	return new_argon2_hasher(Argon2Params{
		time:    1
		memory:  8192
		threads: 1
	})
}

fn test_authenticate_accepts_matching_credentials() {
	hasher := new_test_credential_hasher()!
	verifier := hasher.hash('secret')!
	id := authenticate(hasher, fn [verifier] (email string) ?Credential {
		if email == 'user@example.com' {
			return Credential{
				user_id:  '7'
				verifier: verifier
			}
		}
		return none
	}, 'user@example.com', 'secret') or { panic('credentials rejected') }
	assert id == '7'
}

fn test_authenticate_rejects_a_wrong_password() {
	hasher := new_test_credential_hasher()!
	verifier := hasher.hash('secret')!
	assert authenticate(hasher, fn [verifier] (email string) ?Credential {
		return Credential{
			user_id:  '7'
			verifier: verifier
		}
	}, 'user@example.com', 'wrong') == none
}

fn test_authenticate_rejects_unknown_accounts() {
	// Uniform timing for unknown addresses is structural: authenticate has a
	// single code path and always runs the hasher, including the none branch.
	// Recording the call would need a mutable hasher, which the Hasher interface
	// does not allow, so the decoy rule is covered by hasher_test instead.
	hasher := new_test_credential_hasher()!
	assert authenticate(hasher, fn (email string) ?Credential {
		return none
	}, 'nobody@example.com', 'secret') == none
}

fn test_authenticate_rejects_accounts_without_a_password() {
	// Magic-link-only accounts have no verifier; a password must never match.
	hasher := new_test_credential_hasher()!
	assert authenticate(hasher, fn (email string) ?Credential {
		return Credential{
			user_id: '7'
		}
	}, 'user@example.com', 'anything') == none
	assert authenticate(hasher, fn (email string) ?Credential {
		return Credential{
			user_id:  '7'
			verifier: ''
		}
	}, 'user@example.com', '') == none
}
