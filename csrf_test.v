module authkit

import time

const csrf_test_secret = '0123456789abcdef0123456789abcdef'
const csrf_test_start = i64(1767225600) // 2026-01-01T00:00:00Z

fn csrf_test_time(offset_seconds i64) time.Time {
	return time.unix(csrf_test_start + offset_seconds)
}

fn test_csrf_mint_round_trips() {
	now := csrf_test_time(0)
	token := csrf_mint(csrf_test_secret, 30, now)!
	assert csrf_check(csrf_test_secret, token, token, now)
	assert csrf_check(csrf_test_secret, token, token, csrf_test_time(29 * 60))
	// The token expires at the recorded instant, not after it.
	assert !csrf_check(csrf_test_secret, token, token, csrf_test_time(30 * 60))
}

fn test_csrf_mint_uses_a_fresh_nonce() {
	now := csrf_test_time(0)
	first := csrf_mint(csrf_test_secret, 30, now)!
	second := csrf_mint(csrf_test_secret, 30, now)!
	assert first != second, 'two mints returned the same token'
}

fn test_csrf_check_requires_the_cookie_to_match() {
	now := csrf_test_time(0)
	token := csrf_mint(csrf_test_secret, 30, now)!
	other := csrf_mint(csrf_test_secret, 30, now)!
	assert !csrf_check(csrf_test_secret, token, other, now), 'a token from another browser was accepted'
	assert !csrf_check(csrf_test_secret, token, '', now)
	assert !csrf_check(csrf_test_secret, '', token, now)
	assert !csrf_check('', token, token, now)
}

fn test_csrf_check_rejects_tampering() {
	now := csrf_test_time(0)
	token := csrf_mint(csrf_test_secret, 30, now)!
	parts := token.split('.')
	tampered_nonce := '${parts[0]}.${parts[1]}x.${parts[2]}'
	assert !csrf_check(csrf_test_secret, tampered_nonce, tampered_nonce, now)
	tampered_mac := '${parts[0]}.${parts[1]}.${parts[2]}x'
	assert !csrf_check(csrf_test_secret, tampered_mac, tampered_mac, now)
	other := csrf_mint(csrf_test_secret, 30, now)!
	other_parts := other.split('.')
	swapped := '${parts[0]}.${parts[1]}.${other_parts[2]}'
	assert !csrf_check(csrf_test_secret, swapped, swapped, now)
	assert !csrf_check(csrf_test_secret, 'garbage', 'garbage', now)
	assert !csrf_check(csrf_test_secret, 'a.b.c', 'a.b.c', now)
}

fn test_csrf_check_rejects_a_different_secret() {
	now := csrf_test_time(0)
	token := csrf_mint(csrf_test_secret, 30, now)!
	assert !csrf_check('another-secret', token, token, now)
}

fn test_csrf_mint_rejects_invalid_configuration() {
	now := csrf_test_time(0)
	for validity in [0, -1] {
		if _ := csrf_mint(csrf_test_secret, validity, now) {
			assert false, 'a non-positive validity was accepted'
		} else {
			assert kind_of(err) == .invalid_config
		}
	}
	if _ := csrf_mint('', 30, now) {
		assert false, 'an empty secret was accepted'
	} else {
		assert kind_of(err) == .invalid_config
	}
}
