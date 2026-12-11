module authkit

// Token contexts. Applications may use their own strings; the helpers in this
// module understand these four, and remember-me and API keys add their own
// constants (remember_context, api_key_context).
pub const session_context = 'session'
pub const login_context = 'login'
pub const update_email_context = 'change'
pub const reset_password_context = 'reset_password'

// Token is a persisted token record. `value` holds the digest produced by
// hash_token, never the raw token.
pub struct Token {
pub:
	id int
	// user_id is an opaque identifier: stringify an integer id at the call site,
	// or pass a uuid as is. Stores persist it as text.
	user_id          string
	value            string
	context          string
	sent_to          ?string
	authenticated_at ?string
	inserted_at      string
	// expires_at is recorded when the token is issued, so changing the
	// configured window later does not retroactively extend or shorten live
	// tokens. Stores that cannot persist it fall back to the configured window.
	expires_at ?string
	// metadata carries whatever a custom store needs to keep (ip, user agent,
	// …). The SQLite adapter writes it only when it is non-empty, so a store can
	// be pointed at a table that predates this field.
	metadata map[string]string
}

// MaybeToken is the result of a token lookup. The token is an option rather than
// a field plus a boolean: reading it requires an `or` block, so a caller cannot
// forget that it may be absent and use a zero value instead. The surrounding `!`
// stays reserved for a store that could not answer, which an option cannot
// express.
pub struct MaybeToken {
pub:
	token ?Token
}

// NewToken is a token record that has no id yet.
pub struct NewToken {
pub:
	user_id          string
	value            string
	context          string
	sent_to          ?string
	authenticated_at ?string
	inserted_at      string
	expires_at       ?string
	metadata         map[string]string
}

// TokenPatch carries the fields an update may change. A field that is none is
// left as it is; a field that is set replaces the stored value. Clearing a
// column back to none is not supported: a patch that cannot distinguish "leave"
// from "clear" would silently erase data, so a caller that needs it deletes the
// row and inserts it again.
pub struct TokenPatch {
pub:
	expires_at       ?string
	authenticated_at ?string
	metadata         ?map[string]string
}

// StoreCapabilities reports which optional columns a store can persist. Reading,
// listing and scoped deletion are part of the port, so they are not reported
// here: every implementation supports them by definition.
pub struct StoreCapabilities {
pub:
	// expires_at is false for a table that predates the column. The session and
	// e-mail-token helpers then fall back to the configured window, and
	// `update` refuses to patch it.
	expires_at bool
	// metadata is false for a table that predates the column. CSRF then fails
	// closed, because a session without stored metadata has an empty token, and
	// an API key cannot carry scopes.
	metadata bool
	// sent_to is false for a table that predates the column. Issuing an e-mail
	// token then fails with unsupported_schema instead of silently dropping the
	// address the link is bound to.
	sent_to bool
	// authenticated_at is false for a table that predates the column. A session
	// then reports fresh as false, so the sudo window fails closed.
	authenticated_at bool
}

// TokenStore is the persistence port. Implementations only move rows around:
// they never hash, compare or decide anything, so the same store works for any
// database and for tests.
//
// A store instance belongs to one unit of work and is used by one thread at a
// time: it is usually bound to a single connection or transaction, and the
// caller rebinds it for each unit (see sqlite_store.SqliteStore.with_db). The interface does
// not require thread safety, and a lock inside a store could not provide it
// anyway, because an operation like rotating a session spans a delete and an
// insert that must be atomic together.
//
// `find` is deliberately non-mut: reads do not need a mutable store. It returns
// `MaybeToken` rather than a bare option, because an option cannot carry the store
// failure that the surrounding `!` reports.
pub interface TokenStore {
	find(value string, context string) !MaybeToken
	// list returns every row of a user, newest first. An empty context matches
	// every context, so an admin view can enumerate all of them; a non-empty one
	// restricts the result. A user with no rows yields an empty list, not an
	// error: absence is a value, as it is for find.
	list(user_id string, context string) ![]Token
	// capabilities reports which optional columns the backing table can persist,
	// so an upper layer adapts instead of inferring support from empty values.
	capabilities() StoreCapabilities
mut:
	// insert stores a row and returns it with its assigned id, so a caller does
	// not need a second lookup to update the row it just wrote.
	insert(t NewToken) !Token
	// take removes the row for a digest and a context and returns it. It is the
	// atomic primitive behind single-use e-mail, remember-me and session tokens:
	// a missing row is none, not an error, and two concurrent calls cannot both
	// receive the same row.
	take(value string, context string) !MaybeToken
	// update applies a patch to the row with this id and returns the new state. A
	// missing id is none, not an error: patching a row that was revoked meanwhile
	// is ordinary traffic. `metadata` replaces the stored map rather than merging
	// it, so a caller that patches one key reads the row first.
	update(id int, patch TokenPatch) !MaybeToken
	delete(value string, context string) !
	// delete_all removes a user's rows in one context and leaves the rest alone,
	// so revoking sessions keeps a pending reset or e-mail-change token. The
	// context is required: an empty one would silently wipe every flow, which is
	// the failure this method exists to avoid.
	delete_all(user_id string, context string) !
	// delete_all_contexts removes every row of a user, regardless of context. It
	// is the explicit "revoke everything" operation behind a password change or
	// an account wipe; a scoped revocation uses delete_all instead. The separate
	// name keeps an empty context from widening a delete by accident.
	delete_all_contexts(user_id string) !
	// delete_expired removes rows whose expiry is older than `before`. A row
	// with a recorded expires_at compares that value, a row without one compares
	// inserted_at, so implementations must treat a missing expiry as "expired at
	// inserted_at". Timestamps compare as strings, which is exact because every
	// timestamp this module writes comes from now_iso (UTC, fixed width).
	delete_expired(before string) !
}

// opt_str converts an empty string into none, which is what an optional column
// reads back as.
fn opt_str(s string) ?string {
	return if s == '' { none } else { s }
}

// require_context rejects an empty context for an operation that writes, so a
// missing argument can never widen the operation to every flow.
fn require_context(context string, operation string) ! {
	if context == '' {
		return IError(Error{
			kind:   .wrong_context
			detail: '${operation} requires a context'
		})
	}
}
