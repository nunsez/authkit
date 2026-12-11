module authkit

// Credential is what the lookup callback returns for an e-mail address: the
// account id plus the stored password verifier, which is none for accounts that
// only ever used magic links.
pub struct Credential {
pub:
	user_id  string
	verifier ?string
}

// MaybeCredential is the result of a credential lookup. The credential is an
// option rather than a field plus a boolean, so reading it requires an `or`
// block and a caller cannot use a zero value by accident. The surrounding `!`
// stays reserved for a lookup that could not answer.
pub struct MaybeCredential {
pub:
	credential ?Credential
}

// MaybeUserId is the result of authenticate. The id is an option so absence is a
// value, while a lookup or hasher failure travels on the error channel.
pub struct MaybeUserId {
pub:
	user_id ?string
}

// CredentialLookup resolves an e-mail address to an account. It returns an
// error when the lookup itself failed, so an outage is never reported as an
// unknown account.
pub type CredentialLookup = fn (email string) !MaybeCredential

// authenticate checks an e-mail/password pair through a lookup callback. The
// hasher always runs, including for unknown addresses, so the endpoint does not
// leak which accounts exist through its response time. A lookup or hasher
// failure is an error, not a miss; the caller can answer with an outage instead
// of rejecting the password.
pub fn authenticate(hasher Hasher, lookup CredentialLookup, email string, password string) !MaybeUserId {
	found := lookup(email)!
	if cred := found.credential {
		matched := hasher.verify(cred.verifier or { '' }, password)!
		if !matched || cred.user_id == '' {
			return MaybeUserId{}
		}
		return MaybeUserId{
			user_id: cred.user_id
		}
	}
	// Unknown address: run the decoy so the timing matches a wrong password.
	hasher.verify('', password)!
	return MaybeUserId{}
}
