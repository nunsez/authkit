module authkit

import sync
import time

const test_start = i64(1767225600) // 2026-01-01T00:00:00Z

fn new_test_time(offset_hours i64) time.Time {
	return time.unix(test_start + offset_hours * 3600)
}

fn new_test_store() MemoryStore {
	return new_memory_store()
}

fn test_memory_store_is_shared_through_the_interface() {
	// Boxing a struct into an interface copies it; the store must still share
	// one dataset, otherwise revocations would be lost.
	mut store := new_test_store()
	mut port := TokenStore(store)
	port.insert(NewToken{
		user_id:     '3'
		value:       'value'
		context:     session_context
		inserted_at: now_iso(new_test_time(0))
	})!
	assert store.len() == 1
	port.delete_all('3', session_context)!
	assert store.len() == 0
}

fn test_memory_store_is_safe_for_concurrent_use() {
	// A single-process application is a multi-threaded server, so the store it
	// picks must not lose writes or read a slice another worker is resizing.
	mut store := new_memory_store()
	mut wg := sync.new_waitgroup()
	workers := 8
	per_worker := 200
	wg.add(workers)
	for worker in 0 .. workers {
		spawn fn [mut store, worker, per_worker, mut wg] () {
			for i in 0 .. per_worker {
				store.insert(NewToken{
					user_id:     '${worker}'
					value:       '${worker}-${i}'
					context:     session_context
					inserted_at: '2026-01-01T00:00:00.000000Z'
				}) or {}
				store.find('${worker}-${i}', session_context) or {}
			}
			wg.done()
		}()
	}
	wg.wait()
	assert store.len() == workers * per_worker
}
