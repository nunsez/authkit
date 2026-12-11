-- Reference schema for the SQLite token store.
--
-- SqliteStore.create_table() creates the same table and indexes; this file is
-- the portable description a third-party adapter or a migration copies. The two
-- optional columns, expires_at and metadata, are part of the full schema: an
-- older table that lacks them still works, but a store reports the missing
-- capability and the session helpers fall back to the configured window.

CREATE TABLE IF NOT EXISTS auth_tokens (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id TEXT NOT NULL,
	token TEXT NOT NULL,
	context TEXT NOT NULL,
	sent_to TEXT,
	authenticated_at TEXT,
	inserted_at TEXT NOT NULL,
	expires_at TEXT,
	metadata TEXT
);

-- One row per digest and context: a lookup never has to choose between two.
CREATE UNIQUE INDEX IF NOT EXISTS auth_tokens_context_token_index ON auth_tokens (context, token);
-- Listing a user's rows, and the scoped delete_all.
CREATE INDEX IF NOT EXISTS auth_tokens_user_id_index ON auth_tokens (user_id);
-- purge_expired compares this column.
CREATE INDEX IF NOT EXISTS auth_tokens_expires_at_index ON auth_tokens (expires_at);
