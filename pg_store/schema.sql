-- Reference schema for the PostgreSQL adapter.
-- create_table creates the same shape; a test executes this file and compares
-- the result, so a migration can start from it without guessing.

CREATE TABLE IF NOT EXISTS auth_tokens (
	id BIGSERIAL PRIMARY KEY,
	user_id TEXT NOT NULL,
	token TEXT NOT NULL,
	context TEXT NOT NULL,
	sent_to TEXT,
	authenticated_at TEXT,
	inserted_at TEXT NOT NULL,
	expires_at TEXT,
	metadata TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS auth_tokens_context_token_index
	ON auth_tokens (context, token);

CREATE INDEX IF NOT EXISTS auth_tokens_user_id_index
	ON auth_tokens (user_id);

CREATE INDEX IF NOT EXISTS auth_tokens_expires_at_index
	ON auth_tokens (expires_at);
