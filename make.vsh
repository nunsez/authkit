#!/usr/bin/env -S v run

import os
import x.imp

const module_path = '${os.dir(@VMODROOT)}|@vlib'

fn main() {
	os.chdir(@VMODROOT) or {
		eprintln('cannot enter ${@VMODROOT}: ${err}')
		exit(1)
	}
	mut ctx := imp.new()
	ctx.add_flow(
		id:   'no-thread-state'
		help: 'fail if a source declares thread-local or process-global state'
		flow: no_thread_state
	)
	ctx.add_flow(
		id:   'fmt'
		help: 'fail if anything is unformatted'
		flow: cmd('v', 'fmt', '-verify', '.')
	)
	ctx.add_flow(
		id:   'vet'
		help: 'vet the whole module, warnings are errors'
		flow: cmd('v', 'vet', '-W', '.')
	)
	ctx.add_flow(
		id:   'test'
		help: 'run the root and the subpackage tests, skipping pg_store when libpq is missing'
		flow: test_flow
	)
	ctx.add_flow(
		id:   'prod-test'
		help: 'run the tests with -prod (asserts stripped); outside the gate'
		flow: prod_test_flow
	)
	ctx.add_flow(
		id:   'check-md'
		help: 'check markdown code blocks and line lengths'
		flow: cmd('v', 'check-md', '.', '-hide-warnings')
	)
	ctx.add_flow(
		id:   'docs'
		help: 'render the public API reference to bin/docs'
		flow: docs
	)
	ctx.add_flow(
		id:   'examples'
		help: 'compile and run every example headless'
		flow: examples
	)
	ctx.add_flow(
		id:   'check'
		help: 'the fast gate: no-thread-state, check-md, fmt, vet, test'
		pre:  [
			imp.FlowDep{ id: 'no-thread-state' },
			imp.FlowDep{ id: 'check-md' },
			imp.FlowDep{ id: 'fmt' },
			imp.FlowDep{ id: 'vet' },
			imp.FlowDep{ id: 'test' },
			imp.FlowDep{ id: 'examples' },
		]
		flow: fn (_ imp.Flow) ! {}
	)
	ctx.default(['check'])
	ctx.flow()
}

fn cmd(args ...string) imp.FlowFn {
	return fn [args] (_ imp.Flow) ! {
		imp.system_args(args)!
	}
}

// PgSupport describes whether db.pg can be compiled here. When libpq is
// installed outside V's built-in search path, flags carries the -I/-L pair.
struct PgSupport {
	available bool
	flags     []string
}

// pg_support reports whether the PostgreSQL adapter can be built on this
// machine. db.pg needs libpq at build time, and V cannot compile a package
// conditionally, so a missing libpq means the package is left out of the run
// instead of failing the gate.
fn pg_support() PgSupport {
	if os.execute('pkg-config --exists libpq').exit_code == 0 {
		return PgSupport{
			available: true
		}
	}
	inc := os.execute('pg_config --includedir')
	lib := os.execute('pg_config --libdir')
	if inc.exit_code == 0 && lib.exit_code == 0 {
		include_dir := inc.output.trim_space()
		if os.exists(os.join_path(include_dir, 'libpq-fe.h')) {
			return PgSupport{
				available: true
				flags:     ['-cflags', '-I${include_dir}', '-ldflags', '-L${lib.output.trim_space()}']
			}
		}
	}
	// V's own search paths: Homebrew libpq on macOS, libpq-dev on Linux, the
	// bundled copy on Windows.
	for dir in ['/opt/homebrew/opt/libpq/include', '/usr/local/opt/libpq/include',
		'/usr/include/postgresql', os.join_path(@VEXEROOT, 'thirdparty/pg/libpq')] {
		if os.exists(os.join_path(dir, 'libpq-fe.h')) {
			return PgSupport{
				available: true
			}
		}
	}
	return PgSupport{}
}

// test_files_without_pg lists every test file outside pg_store, so the suite can
// still run on a machine that cannot build db.pg.
fn test_files_without_pg() []string {
	pg_dir := os.join_path(@VMODROOT, 'pg_store') + os.path_separator
	mut files := []string{}
	for path in os.walk_ext(@VMODROOT, '_test.v') {
		if !path.starts_with(pg_dir) {
			files << path
		}
	}
	return files
}

// run_tests runs every test when libpq is available, and every test outside
// pg_store when it is not.
fn run_tests(prod bool) ! {
	pg := pg_support()
	mut args := ['v']
	args << pg.flags
	if prod {
		args << '-prod'
	}
	args << ['-path', module_path, 'test']
	if pg.available {
		args << '.'
	} else {
		eprintln('libpq not found; skipping the pg_store tests')
		args << test_files_without_pg()
	}
	imp.system_args(args)!
}

fn test_flow(_ imp.Flow) ! {
	run_tests(false)
}

fn prod_test_flow(_ imp.Flow) ! {
	run_tests(true)
}

// docs renders every package, because the adapter is a package of its own.
fn docs(_ imp.Flow) ! {
	for package in ['.', 'sqlite_store', 'pg_store'] {
		imp.system_args(['v', 'doc', '-m', '-f', 'md', '-o', 'bin/docs', package])!
	}
}

// examples compiles and runs every example from the repository root, so an
// example that stops compiling fails the gate instead of rotting.
fn examples(_ imp.Flow) ! {
	for path in os.walk_ext('${@VMODROOT}/examples', '.v') {
		imp.system_args(['v', '-path', module_path, 'run', path])!
	}
}

const thread_state_markers = ['__global', '@[thread_local]', '-enable-globals']

fn no_thread_state(_ imp.Flow) ! {
	mut offenders := []string{}
	for path in os.walk_ext(@VMODROOT, '.v') {
		text := os.read_file(path) or { continue }
		for marker in thread_state_markers {
			if text.contains(marker) {
				offenders << '${path}: ${marker}'
			}
		}
	}
	if offenders.len > 0 {
		eprintln(offenders.join('\n'))
		return error('${offenders.len} thread-local or global declaration(s) in the tree; state belongs to a value, not to the process or the thread that happens to run it')
	}
}
