// E-mail token example: issue a reset link, show the confirmation page without
// consuming it, then consume it on submit. The second consume must fail.
// Run it from the repository root with `v run make.vsh examples`.
module main

import authkit
import time

fn main() {
	run() or {
		eprintln('example failed: ${err.msg()}')
		exit(1)
	}
}

fn run() ! {
	mut store := authkit.new_memory_store()
	now := time.now()

	issued := authkit.issue_email_token(mut store, '42', 'user@example.com', authkit.reset_password_token_config,
		now)!
	println('link value: ${issued.token}')

	// The confirmation page reads the token without spending it.
	preview := authkit.peek_email_token(mut store, issued.token, authkit.reset_password_token_config,
		now)!
	println('confirmation page shows ${preview.sent_to}, address matches: ${preview.matches_email('user@example.com')}')

	// The form submission spends it.
	consumed := authkit.consume_email_token(mut store, issued.token, authkit.reset_password_token_config,
		now)!
	println('consumed for user ${consumed.user_id}')

	// Single use: the same link is dead.
	mut reused := false
	authkit.consume_email_token(mut store, issued.token, authkit.reset_password_token_config, now) or {
		reused = true
		println('second consume rejected: ${err.msg()}')
	}
	if !reused {
		return error('a consumed token was accepted twice')
	}
}
