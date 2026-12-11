module authkit

fn test_hash_client_is_stable() {
	first := hash_client('Mozilla/5.0', '203.0.113.7')
	second := hash_client('Mozilla/5.0', '203.0.113.7')
	assert first == second, 'the same client produced two fingerprints'
	assert first.len == 22
}

fn test_hash_client_separates_user_agent_and_ip() {
	base := hash_client('Mozilla/5.0', '203.0.113.7')
	assert hash_client('curl/8', '203.0.113.7') != base, 'a user agent change was not detected'
	assert hash_client('Mozilla/5.0', '203.0.113.8') != base, 'an ip change was not detected'
}

fn test_hash_client_does_not_confuse_the_field_boundary() {
	// The separator keeps ('ab', 'c') and ('a', 'bc') apart.
	assert hash_client('ab', 'c') != hash_client('a', 'bc')
}
