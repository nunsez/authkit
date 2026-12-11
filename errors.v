module authkit

// ErrorKind is a machine-readable failure reason. The package never returns
// user-facing text: the application maps a kind to its own translated message.
pub enum ErrorKind {
	unknown
	invalid_token
	expired_token
	wrong_context
	bad_credentials
	empty_password
	password_too_short
	password_too_long
	password_mismatch
	store_failure
}

// Error is the only error type returned by this module.
pub struct Error {
pub:
	kind ErrorKind
pub mut:
	detail string
}

// msg renders the kind and the optional detail. It is what a log line should
// carry: interpolating the error would append the numeric code instead.
pub fn (e Error) msg() string {
	if e.detail == '' {
		return 'authkit: ${e.kind.str()}'
	}
	return 'authkit: ${e.kind.str()}: ${e.detail}'
}

// code is the numeric form of the kind, so a caller that keeps only an int can
// still classify the failure.
pub fn (e Error) code() int {
	return int(e.kind)
}

// kind_of reports the failure reason of any error. Errors that did not come from
// this module report `.unknown`, so call sites never need an `or` block just to
// classify.
pub fn kind_of(err IError) ErrorKind {
	if err is Error {
		return err.kind
	}
	return .unknown
}

// failure wraps a lower-level error into a store_failure Error.
fn failure(err IError) IError {
	return IError(Error{
		kind:   .store_failure
		detail: err.msg()
	})
}
