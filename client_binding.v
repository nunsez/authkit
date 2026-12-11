module authkit

import crypto.sha256
import encoding.base64

// client_binding_prefix domain-separates the fingerprint from any other use of the
// same inputs. It is a fixed prefix, not a random salt: a random salt would make
// the value unreproducible on the next request, which is the one thing the
// fingerprint has to be.
const client_binding_prefix = 'authkit-client'

// hash_client returns a stable fingerprint of a user agent and an IP, for an
// application that wants optional device binding. Store it in the session
// metadata at issue and compare it on a later request.
//
// It is not a secret: it is a deterministic, truncated digest, so two requests
// from the same client produce the same value and an attacker who knows the user
// agent and the IP can compute it. The salt is a fixed domain prefix, because a
// per-call salt would break recomputation; add an application secret to the
// inputs if the value must not be guessable.
//
// Enforcement is the application's. A changed IP is normal for a mobile client,
// so binding every session to it locks users out; a fingerprint is evidence, and
// the policy that reads it stays above the boundary.
pub fn hash_client(user_agent string, ip string) string {
	sum := sha256.sum('${client_binding_prefix}\x00${user_agent}\x00${ip}'.bytes())
	// 22 base64url characters carry 132 bits, which is more than a fingerprint
	// needs and still fits one metadata value.
	return base64.url_encode(sum)[..22]
}
