// Basic example: an in-memory store, a session, a CSRF check and a logout.
// Run it from the repository root with `v run make.vsh examples`.
module main

import authkit

fn main() {
	run() or {
		eprintln('example failed: ${err.msg()}')
		exit(1)
	}
}

fn run() ! {
	mut store := authkit.new_memory_store()
	mut port := authkit.TokenStore(store)
	mut sessions := authkit.new_sessions(mut port, authkit.default_session_config)!

	// Log in: the application owns the cookie, the package hands it the raw value.
	state := sessions.start('42')!
	println('session issued for user ${state.session.user_id}')
	println('cookie value: ${state.renewed_token}')
	println('csrf token:   ${state.csrf_token}')

	// Every request: a missing or stale cookie is a value, an outage is an error.
	lookup := sessions.validate(state.renewed_token)!
	live := lookup.state or {
		println('no live session: ${lookup.miss}')
		return
	}
	println('validated user ${live.session.user_id}, fresh: ${live.fresh}')

	// An unsafe request: the comparison is constant time and fails closed.
	println('csrf check with a wrong value: ${authkit.csrf_verify(live.csrf_token, 'wrong')}')
	println('csrf check with the issued value: ${authkit.csrf_verify(live.csrf_token, live.csrf_token)}')

	// Log out: idempotent, so a second call is harmless.
	sessions.end(state.renewed_token)!
	println('after logout: ${sessions.validate(state.renewed_token)!.miss}')
}
