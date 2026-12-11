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
	result := authenticate(hasher, fn [verifier] (email string) !MaybeCredential {
		if email == 'user@example.com' {
			return MaybeCredential{
				credential: Credential{
					user_id:  '7'
					verifier: verifier
				}
			}
		}
		return MaybeCredential{}
	}, 'user@example.com', 'secret')!
	id := result.user_id or { panic('credentials rejected') }
	assert id == '7'
}

fn test_authenticate_rejects_a_wrong_password() {
	hasher := new_test_credential_hasher()!
	verifier := hasher.hash('secret')!
	result := authenticate(hasher, fn [verifier] (email string) !MaybeCredential {
		return MaybeCredential{
			credential: Credential{
				user_id:  '7'
				verifier: verifier
			}
		}
	}, 'user@example.com', 'wrong')!
	assert result.user_id == none
}

fn test_authenticate_rejects_unknown_accounts() {
	// Uniform timing for unknown addresses is structural: authenticate has a
	// single code path and always runs the hasher, including the none branch.
	hasher := new_test_credential_hasher()!
	result := authenticate(hasher, fn (email string) !MaybeCredential {
		return MaybeCredential{}
	}, 'nobody@example.com', 'secret')!
	assert result.user_id == none
}

fn test_authenticate_reports_a_lookup_failure() {
	// An outage must not look like a wrong password: the lookup error reaches
	// the caller unchanged.
	hasher := new_test_credential_hasher()!
	if _ := authenticate(hasher, fn (email string) !MaybeCredential {
		return IError(Error{
			kind:   .store_failure
			detail: 'connection closed'
		})
	}, 'user@example.com', 'secret') {
		assert false, 'a lookup failure was accepted'
	} else {
		assert kind_of(err) == .store_failure
	}
}

fn test_authenticate_rejects_accounts_without_a_password() {
	// Magic-link-only accounts have no verifier; a password must never match.
	hasher := new_test_credential_hasher()!
	first := authenticate(hasher, fn (email string) !MaybeCredential {
		return MaybeCredential{
			credential: Credential{
				user_id: '7'
			}
		}
	}, 'user@example.com', 'anything')!
	assert first.user_id == none
	second := authenticate(hasher, fn (email string) !MaybeCredential {
		return MaybeCredential{
			credential: Credential{
				user_id:  '7'
				verifier: ''
			}
		}
	}, 'user@example.com', '')!
	assert second.user_id == none
}
