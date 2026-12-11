module authkit

// DownstreamError stands in for an error type defined by a layer above authkit.
// It carries a code in the application range and nothing else.
struct DownstreamError {
	detail string
}

fn (e DownstreamError) msg() string {
	return e.detail
}

fn (e DownstreamError) code() int {
	return code_application_base + 1
}

fn test_code_of_reports_the_kind_of_an_authkit_error() {
	err := IError(Error{
		kind: .expired_token
	})
	assert code_of(err) == int(ErrorKind.expired_token)
	assert code_of(err) < code_application_base, 'a kind must stay below the application range'
}

fn test_code_of_roundtrips_a_downstream_code() {
	err := IError(DownstreamError{
		detail: 'downstream failure'
	})
	assert code_of(err) == 1001
	assert code_of(err) >= code_application_base, 'an application code must stay above the reserved range'
}

fn test_kind_of_traverses_a_wrapper() {
	inner := IError(Error{
		kind: .expired_token
	})
	wrapped := IError(wrap(inner, 'session lookup'))
	assert kind_of(wrapped) == .expired_token, 'wrapping lost the original kind'
	assert code_of(wrapped) == int(ErrorKind.expired_token)
	assert wrapped.msg() == 'session lookup: authkit: expired_token'
}

fn test_kind_of_traverses_nested_wrappers() {
	inner := IError(Error{
		kind: .store_failure
	})
	nested := IError(wrap(IError(wrap(inner, 'unit of work')), 'request'))
	assert kind_of(nested) == .store_failure
	assert code_of(nested) == int(ErrorKind.store_failure)
}

fn test_wrapping_a_foreign_error_still_reports_unknown() {
	assert kind_of(IError(wrap(IError(DownstreamError{}), 'context'))) == .unknown
}
