module authkit

import crypto.subtle

// secure_compare compares two byte strings in constant time. It is the check
// csrf_verify uses, and a consumer comparing a secret — an API key, a reset
// token, a signature — should use it instead of `==`, which stops at the first
// differing byte and leaks the length of the matching prefix through timing.
//
// Two different lengths compare false; the length itself is not treated as
// secret. Two empty values compare true, so a caller comparing a secret must
// reject an empty expected value first, as csrf_verify does.
pub fn secure_compare(a []u8, b []u8) bool {
	return subtle.constant_time_compare(a, b) == 1
}
