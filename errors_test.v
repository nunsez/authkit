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
