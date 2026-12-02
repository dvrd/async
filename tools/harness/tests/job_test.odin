package tools_tests

import tool ".."
import "core:os"
import "core:strings"
import "core:testing"

// Every invocation, a test run included, gets a TMPDIR of its own inside its
// job directory, so two runs on one host never share a scratch file, and the
// job takes the directory with it when it ends.
@(test)
job_gives_each_invocation_its_own_temporary_directory :: proc(t: ^testing.T) {
	caller := os.get_env("TMPDIR", context.allocator)
	defer delete(caller)
	defer os.set_env("TMPDIR", caller)

	tool.job_begin()
	first := tool.job_directory
	defer delete(first)
	first_tmp := os.get_env("TMPDIR", context.allocator)
	defer delete(first_tmp)
	testing.expect(t, strings.has_prefix(first_tmp, first), first_tmp)
	testing.expect(t, os.is_dir(first_tmp), first_tmp)
	// The next invocation starts from the caller's TMPDIR, as a second
	// `task test` on the host does.
	os.set_env("TMPDIR", caller)
	tool.job_directory = ""

	tool.job_begin()
	second := tool.job_directory
	defer delete(second)
	second_tmp := os.get_env("TMPDIR", context.allocator)
	defer delete(second_tmp)
	testing.expect(t, first_tmp != second_tmp, second_tmp)
	tool.job_end()
	testing.expect(t, !os.exists(second))

	tool.job_directory = first
	tool.job_end()
	testing.expect(t, !os.exists(first))
}
