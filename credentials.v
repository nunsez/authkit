module authkit

// Credential is what the lookup callback returns for an e-mail address: the
// account id plus the stored password verifier, which is none for accounts that
// only ever used magic links.
pub struct Credential {
pub:
	user_id  string
	verifier ?string
}

// authenticate checks an e-mail/password pair through a lookup callback. The
// hasher always runs, including for unknown addresses, so the endpoint does not
// leak which accounts exist through its response time. It returns the user id on
// success, which keeps the caller from having to get the decoy rule right.
pub fn authenticate(hasher Hasher, lookup fn (email string) ?Credential, email string, password string) ?string {
	cred := lookup(email) or {
		hasher.verify('', password)
		return none
	}
	if !hasher.verify(cred.verifier or { '' }, password) {
		return none
	}
	return cred.user_id
}
