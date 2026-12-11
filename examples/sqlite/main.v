// SQLite example: the same session flow on a real adapter, plus the two
// operations an upper layer needs — listing sessions and a context-scoped
// revocation that keeps a pending reset link alive.
// Run it from the repository root with `v run make.vsh examples`.
module main

import authkit
import authkit.sqlite_store
import db.sqlite
import time

fn main() {
	run() or {
		eprintln('example failed: ${err.msg()}')
		exit(1)
	}
}

fn run() ! {
	// The store borrows the caller's connection; it never opens or commits.
	db := sqlite.connect(':memory:')!
	mut store := sqlite_store.new_store(db, '')!
	store.create_table()!
	mut port := authkit.TokenStore(store)
	mut sessions := authkit.new_sessions(mut port, authkit.default_session_config)!

	first := sessions.start('42')!
	sessions.start('42')!

	// An "active devices" view: list the user's rows, filtered by context.
	active := port.list('42', authkit.session_context)!
	println('active sessions for user 42: ${active.len}')

	// A pending password reset is a token in another context.
	reset := authkit.issue_email_token(mut port, '42', 'user@example.com', authkit.reset_password_token_config,
		time.now())!

	// "Log out everywhere" must not kill the pending reset link.
	sessions.revoke_all('42')!
	println('sessions after revoke_all: ${port.list('42', authkit.session_context)!.len}')
	link := authkit.peek_email_token(mut port, reset.token, authkit.reset_password_token_config,
		time.now())!
	println('reset link still resolves for ${link.sent_to}')

	// The old cookie no longer authenticates.
	println('first cookie: ${sessions.validate(first.renewed_token)!.miss}')
}
