module storetest

import authkit
import authkit.sqlite_store
import db.sqlite

// The adapters that need no server run the contract in the gate. The PostgreSQL
// contract lives in pg_store/store_test.v, because importing it here would make
// every `v test .` need libpq.
fn contract_memory_store() !authkit.TokenStore {
	return authkit.TokenStore(authkit.new_memory_store())
}

fn contract_sqlite_store() !authkit.TokenStore {
	db := sqlite.connect(':memory:')!
	mut store := sqlite_store.new_store(db, '')!
	store.create_table()!
	return authkit.TokenStore(store)
}

fn test_memory_store_satisfies_the_contract() {
	run_store_contract(contract_memory_store) or { panic(err.msg()) }
}

fn test_sqlite_store_satisfies_the_contract() {
	run_store_contract(contract_sqlite_store) or { panic(err.msg()) }
}
