module authkit

import crypto.hmac
import crypto.sha256
import encoding.base64
import os
import time

// Micro-benchmark for the CSRF check and for the two derivations this package
// rejected. Run it with:
//
//	env AUTHKIT_BENCH=1 v -prod test csrf_bench_test.v
//
// The numbers are what chose a stored token over a derived one: a derivation
// would run on every validated request, while the stored token is written once,
// when the session is issued.
fn test_csrf_cost() {
	if os.getenv('AUTHKIT_BENCH') == '' {
		return
	}
	iterations := 200_000
	secret := 'K7fQ2m9Xr4Tz1Lb8Vc3Nd6Hs5Jp0Gy2Wq9Ea4Uo7Ri1'
	submitted := 'K7fQ2m9Xr4Tz1Lb8Vc3Nd6Hs5Jp0Gy2Wq9Ea4Uo7Ri1'
	assert csrf_verify(secret, submitted)
	verify_ns := bench(iterations, fn [secret, submitted] () int {
		return if csrf_verify(secret, submitted) { 1 } else { 0 }
	})
	hmac_ns := bench(iterations, fn [secret] () int {
		return base64.url_encode(hmac.new(secret.bytes(), 'authkit:csrf'.bytes(),
			sha256.sum256, sha256.block_size)).len
	})
	sha_ns := bench(iterations, fn [secret] () int {
		return base64.url_encode(sha256.sum(secret.bytes())).len
	})
	println('csrf_verify: ${verify_ns} ns/op')
	println('hmac.new derivation: ${hmac_ns} ns/op')
	println('sha256.sum derivation: ${sha_ns} ns/op')
}

// bench reports the nanoseconds one call takes, after a warmup pass.
fn bench(iterations int, f fn () int) u64 {
	mut sink := 0
	for _ in 0 .. 1000 {
		sink += f()
	}
	start := time.sys_mono_now()
	for _ in 0 .. iterations {
		sink += f()
	}
	// The sink keeps the compiler from deleting a call whose result is unused.
	_ = sink
	elapsed := time.sys_mono_now() - start
	return elapsed / u64(iterations)
}
