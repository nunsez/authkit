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

// code_application_base is the first code authkit leaves to the layers above.
// ErrorKind values stay below it; a downstream error type starts here and
// increments, so its codes can never collide with a kind this module adds later.
pub const code_application_base = 1000

// code_of returns the numeric code of any error, so a caller that logs one int
// can still classify the failure. An authkit Error reports its kind; a
// downstream type reports whatever `code()` returns, which is why the two ranges
// are kept apart. V's IError already requires `code() int`, so this is the one
// place that reads it without assuming the concrete type.
pub fn code_of(err IError) int {
	return err.code()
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
