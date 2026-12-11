module authkit

// ErrorKind is a machine-readable failure reason. The package never returns
// user-facing text: the application maps a kind to its own translated message.
// Every variant here is produced by this module; a failure that only an upper
// layer knows is a code in the application range (see code_of), not a new kind.
pub enum ErrorKind {
	unknown
	invalid_token
	expired_token
	wrong_context
	empty_password
	password_too_short
	password_too_long
	password_breached
	store_failure
	// invalid_config reports a configuration value the library cannot use, such
	// as a non-positive token lifetime. It is not user input and not an outage.
	invalid_config
	// invalid_timestamp reports a stored timestamp that does not parse. It is
	// data corruption, so it travels on the error channel rather than as a miss.
	invalid_timestamp
	// unsupported_schema reports a store whose table cannot persist a field the
	// requested operation requires, such as sent_to for an e-mail token or
	// metadata for scopes. The store answered, it just cannot keep the data.
	unsupported_schema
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
// classify. A Wrapped error is traversed, so adding context does not lose the
// original kind.
pub fn kind_of(err IError) ErrorKind {
	if err is Wrapped {
		return kind_of(err.inner)
	}
	if err is Error {
		return err.kind
	}
	return .unknown
}

// Wrapped attaches context to an inner error without losing its classification.
// A layer that adds its own detail still reports the inner kind through kind_of
// and the inner code through code_of.
pub struct Wrapped {
pub:
	inner  IError
	detail string
}

// wrap adds a detail to an inner error. The detail is prepended to the inner
// message, so a log line keeps both, and the wrapper stays on the same code
// channel as the error it wraps.
pub fn wrap(inner IError, detail string) Wrapped {
	return Wrapped{
		inner:  inner
		detail: detail
	}
}

// msg renders the wrapper detail and the inner message.
pub fn (w Wrapped) msg() string {
	if w.detail == '' {
		return w.inner.msg()
	}
	return '${w.detail}: ${w.inner.msg()}'
}

// code is the inner error's code, so wrapping never changes classification.
pub fn (w Wrapped) code() int {
	return w.inner.code()
}
