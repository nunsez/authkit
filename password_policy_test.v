module authkit

// breached is the stand-in for a breach-lookup port: one password is known.
fn breached(password string) !bool {
	return password == 'correct horse battery staple'
}

fn expect_kind(password string, policy PasswordPolicy, want ErrorKind, case string) {
	mut failed := false
	validate_password(password, policy) or {
		failed = true
		assert kind_of(err) == want, '${case}: got ${kind_of(err).str()}'
	}
	assert failed, '${case}: the password was accepted'
}

fn expect_valid(password string, policy PasswordPolicy, case string) {
	validate_password(password, policy) or { panic('${case}: ${err.msg()}') }
}

fn test_validate_password_rejects_an_empty_password() {
	expect_kind('', default_password_policy, .empty_password, 'empty password')
}

fn test_validate_password_enforces_the_length_bounds() {
	expect_kind('short', default_password_policy, .password_too_short, 'too short')
	expect_kind('x'.repeat(129), default_password_policy, .password_too_long, 'too long')
	expect_valid('long enough', default_password_policy, 'default bounds')
}

fn test_validate_password_counts_runes_not_bytes() {
	// Six Cyrillic runes are twelve bytes; a byte count would let them through.
	expect_kind('яяяяяя', default_password_policy, .password_too_short, 'six runes')
	expect_valid('яяяяяяяя', default_password_policy, 'eight runes')
}

fn test_validate_password_reports_a_breach() {
	policy := PasswordPolicy{
		breach_check: breached
	}
	expect_kind('correct horse battery staple', policy, .password_breached, 'known breach')
	expect_valid('a unique passphrase', policy, 'not breached')
}

fn test_validate_password_propagates_a_breach_outage() {
	// An unreachable breach service is an outage, not a rejected password: the
	// caller has to be able to tell the two apart.
	policy := PasswordPolicy{
		breach_check: fn (password string) !bool {
			return error('breach service unavailable')
		}
	}
	mut failed := false
	validate_password('a unique passphrase', policy) or {
		failed = true
		assert kind_of(err) == .unknown, 'a port failure was reported as a password failure'
	}
	assert failed, 'a port failure was swallowed'
}

fn test_validate_password_accepts_a_disabled_bound() {
	policy := PasswordPolicy{
		min_length: 0
		max_length: 0
	}
	expect_valid('x', policy, 'disabled bounds')
}
