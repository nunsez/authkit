module authkit

fn test_secure_compare_accepts_equal_values() {
	assert secure_compare('secret-token'.bytes(), 'secret-token'.bytes())
}

fn test_secure_compare_rejects_a_one_byte_difference() {
	assert !secure_compare('secret-token'.bytes(), 'secret-tokeN'.bytes())
	assert !secure_compare('secret-token'.bytes(), 'Secret-token'.bytes())
}

fn test_secure_compare_rejects_a_length_mismatch() {
	assert !secure_compare('secret'.bytes(), 'secret-token'.bytes())
	assert !secure_compare('secret-token'.bytes(), 'secret'.bytes())
}

fn test_secure_compare_accepts_two_empty_values() {
	// The caller guards the empty case: csrf_verify refuses an empty expected
	// value before it reaches the comparison.
	assert secure_compare([]u8{}, []u8{})
	assert !csrf_verify('', '')
}
