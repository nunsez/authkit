module authkit

import sync

// MemoryStore is a TokenStore that keeps rows in memory. It is meant for tests
// and for single-process applications; rows are lost on restart.
//
// Unlike the port, which only says that an instance is used by one thread at a
// time, this implementation is safe for concurrent use: it guards its rows with
// a read-write lock, because a single-process application is a multi-threaded
// server and the store is the one a small application picks.
//
// The struct holds a pointer to its state, so copies made by interface boxing
// still share one dataset and one lock.
struct MemoryStoreState {
mut:
	rows    []Token
	next_id int
	mu      sync.RwMutex
}

pub struct MemoryStore {
pub mut:
	state &MemoryStoreState
}

// new_memory_store returns an empty in-memory store.
pub fn new_memory_store() MemoryStore {
	return MemoryStore{
		state: &MemoryStoreState{}
	}
}

// capabilities reports full support: an in-memory row always has room for every
// optional field.
pub fn (s &MemoryStore) capabilities() StoreCapabilities {
	return StoreCapabilities{
		expires_at:       true
		metadata:         true
		sent_to:          true
		authenticated_at: true
	}
}

// insert appends a row and assigns it the next id. The row's metadata is
// copied, so a later change to the caller's map does not reach the store. An
// empty optional value is stored as none, matching what the SQL adapters read
// back, and a duplicate digest in the same context is rejected like the unique
// index on a SQL table.
pub fn (mut s MemoryStore) insert(t NewToken) !Token {
	s.state.mu.lock()
	defer {
		s.state.mu.unlock()
	}
	for row in s.state.rows {
		if row.value == t.value && row.context == t.context {
			return IError(Error{
				kind:   .store_failure
				detail: 'duplicate token in context "${t.context}"'
			})
		}
	}
	s.state.next_id++
	token := Token{
		id:               s.state.next_id
		user_id:          t.user_id
		value:            t.value
		context:          t.context
		sent_to:          opt_str(t.sent_to or { '' })
		authenticated_at: opt_str(t.authenticated_at or { '' })
		inserted_at:      t.inserted_at
		expires_at:       opt_str(t.expires_at or { '' })
		metadata:         if t.metadata.len > 0 { t.metadata.clone() } else { map[string]string{} }
	}
	s.state.rows << token
	return Token{
		...token
		metadata: token.metadata.clone()
	}
}

// take removes and returns the row for a digest and a context. A missing row is
// none, not an error; two concurrent calls cannot both receive the same row.
pub fn (mut s MemoryStore) take(value string, context string) !MaybeToken {
	s.state.mu.lock()
	defer {
		s.state.mu.unlock()
	}
	for i, row in s.state.rows {
		if row.value == value && row.context == context {
			s.state.rows.delete(i)
			return MaybeToken{
				token: Token{
					...row
					metadata: row.metadata.clone()
				}
			}
		}
	}
	return MaybeToken{}
}

// update applies a patch to a row and returns its new state. A missing id is
// none, not an error.
pub fn (mut s MemoryStore) update(id int, patch TokenPatch) !MaybeToken {
	s.state.mu.lock()
	defer {
		s.state.mu.unlock()
	}
	for i, row in s.state.rows {
		if row.id != id {
			continue
		}
		expires_at := patch.expires_at or { row.expires_at or { '' } }
		authenticated_at := patch.authenticated_at or { row.authenticated_at or { '' } }
		metadata := (patch.metadata or { row.metadata }).clone()
		updated := Token{
			...row
			expires_at:       opt_str(expires_at)
			authenticated_at: opt_str(authenticated_at)
			metadata:         metadata
		}
		s.state.rows[i] = updated
		return MaybeToken{
			token: Token{
				...updated
				metadata: updated.metadata.clone()
			}
		}
	}
	return MaybeToken{}
}

// find returns a copy of the row, including a copy of its metadata, so a caller
// cannot reach into the store's own state.
pub fn (s &MemoryStore) find(value string, context string) !MaybeToken {
	s.state.mu.rlock()
	defer {
		s.state.mu.runlock()
	}
	for row in s.state.rows {
		if row.value == value && row.context == context {
			return MaybeToken{
				token: Token{
					...row
					metadata: row.metadata.clone()
				}
			}
		}
	}
	return MaybeToken{}
}

// list returns copies of a user's rows, newest first. An empty context matches
// every context. Metadata is copied, so a caller cannot reach into the store.
pub fn (s &MemoryStore) list(user_id string, context string) ![]Token {
	s.state.mu.rlock()
	defer {
		s.state.mu.runlock()
	}
	mut out := []Token{cap: s.state.rows.len}
	for i := s.state.rows.len - 1; i >= 0; i-- {
		row := s.state.rows[i]
		if row.user_id != user_id {
			continue
		}
		if context != '' && row.context != context {
			continue
		}
		out << Token{
			...row
			metadata: row.metadata.clone()
		}
	}
	return out
}

// delete removes the row for a digest and a context. A missing row is not an
// error, which keeps logout idempotent.
pub fn (mut s MemoryStore) delete(value string, context string) ! {
	s.state.mu.lock()
	defer {
		s.state.mu.unlock()
	}
	mut kept := []Token{cap: s.state.rows.len}
	for row in s.state.rows {
		if row.value == value && row.context == context {
			continue
		}
		kept << row
	}
	s.state.rows = kept
}

// delete_all removes a user's rows in one context and leaves the rest alone. An
// empty context is rejected, because it would silently wipe every flow.
pub fn (mut s MemoryStore) delete_all(user_id string, context string) ! {
	require_context(context, 'delete_all')!
	s.state.mu.lock()
	defer {
		s.state.mu.unlock()
	}
	mut kept := []Token{cap: s.state.rows.len}
	for row in s.state.rows {
		if row.user_id == user_id && row.context == context {
			continue
		}
		kept << row
	}
	s.state.rows = kept
}

// delete_all_contexts removes every row of a user, regardless of context. It is
// the explicit "revoke everything" operation, so a scoped delete cannot widen by
// accident.
pub fn (mut s MemoryStore) delete_all_contexts(user_id string) ! {
	s.state.mu.lock()
	defer {
		s.state.mu.unlock()
	}
	mut kept := []Token{cap: s.state.rows.len}
	for row in s.state.rows {
		if row.user_id == user_id {
			continue
		}
		kept << row
	}
	s.state.rows = kept
}

// delete_expired removes rows that expired before `before`. A row without a
// recorded expiry compares its inserted_at.
pub fn (mut s MemoryStore) delete_expired(before string) ! {
	s.state.mu.lock()
	defer {
		s.state.mu.unlock()
	}
	mut kept := []Token{cap: s.state.rows.len}
	for row in s.state.rows {
		// A missing expiry means the row expired when it was inserted.
		if row.expires_at or { row.inserted_at } < before {
			continue
		}
		kept << row
	}
	s.state.rows = kept
}

// len reports how many rows the store holds. Tests use it to assert revocation.
pub fn (s &MemoryStore) len() int {
	s.state.mu.rlock()
	defer {
		s.state.mu.runlock()
	}
	return s.state.rows.len
}
