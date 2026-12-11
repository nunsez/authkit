module authkit

// PasswordPolicy is the within-boundary password check: the length bounds every
// application ends up writing, plus an optional breach lookup. It does not
// enforce a character mix, because composition rules are a policy the
// application owns and they measurably push users towards predictable
// substitutions.
pub struct PasswordPolicy {
pub:
	// min_length counts runes, not bytes, so a non-ASCII password is not accepted
	// on its byte length. Zero or less disables the lower bound.
	min_length int = 8
	// max_length counts runes and bounds the hashing cost. Zero or less disables
	// the upper bound.
	max_length int = 128
	// breach_check is the optional breach port. It reports whether a password is
	// known to be breached; an error it returns is propagated, so an unreachable
	// service is an outage the caller must handle, not a rejected password.
	breach_check ?fn (password string) !bool
}

// default_password_policy is the bound most applications want: 8 to 128 runes and
// no breach lookup.
pub const default_password_policy = PasswordPolicy{}

// validate_password checks a password against a policy. It returns the first
// failure as an ErrorKind and never includes the password in the detail, so a
// log line is safe to keep.
pub fn validate_password(password string, policy PasswordPolicy) ! {
	if password == '' {
		return IError(Error{
			kind: .empty_password
		})
	}
	length := password.runes().len
	if policy.min_length > 0 && length < policy.min_length {
		return IError(Error{
			kind:   .password_too_short
			detail: '${length} < ${policy.min_length}'
		})
	}
	if policy.max_length > 0 && length > policy.max_length {
		return IError(Error{
			kind:   .password_too_long
			detail: '${length} > ${policy.max_length}'
		})
	}
	if check := policy.breach_check {
		if check(password)! {
			return IError(Error{
				kind: .password_breached
			})
		}
	}
}
