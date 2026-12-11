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

// pg_flags returns the flags db.pg needs, or none when libpq is not installed.
// V cannot compile a package conditionally, so a missing libpq means the
// pg_store tests are left out instead of failing the gate.
fn pg_flags() ?[]string {
	if command_ok(['pkg-config', '--exists', 'libpq']) {
		return []string{}
	}
	inc := command_output(['pg_config', '--includedir']) or { return none }
	lib := command_output(['pg_config', '--libdir']) or { return none }
	if os.exists(os.join_path(inc, 'libpq-fe.h')) {
		return ['-cflags', '-I${inc}', '-ldflags', '-L${lib}']
	}
	return none
}

// command_ok reports whether a command ran and exited successfully.
fn command_ok(args []string) bool {
	return os.exec(args).exit_code == 0
}

// command_output returns trimmed stdout, or none when the command failed.
fn command_output(args []string) ?string {
	result := os.exec(args)
	if result.exit_code != 0 {
		return none
	}
	return result.output.trim_space()
}

// test_files_without_pg lists the test files that do not need a driver.
fn test_files_without_pg() []string {
	pg_dir := os.join_path(@VMODROOT, 'pg_store') + os.path_separator
	return os.walk_ext(@VMODROOT, '_test.v').filter(!it.starts_with(pg_dir))
}

// run_tests runs the whole suite, or everything outside pg_store when libpq is
// missing.
fn run_tests(prod bool) ! {
	mut args := ['v']
	mut targets := ['.']
	if flags := pg_flags() {
		args << flags
	} else {
		eprintln('libpq not found; skipping the pg_store tests')
		targets = test_files_without_pg()
	}
	if prod {
		args << '-prod'
	}
	args << ['-path', module_path, 'test']
	args << targets
	imp.system_args(args)!
}

fn test_flow(_ imp.Flow) ! {
	run_tests(false)!
}

fn prod_test_flow(_ imp.Flow) ! {
	run_tests(true)!
}

// docs renders every package, because the adapter is a package of its own.
fn docs(_ imp.Flow) ! {
	for package in ['.', 'sqlstore', 'sqlite_store', 'pg_store'] {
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
