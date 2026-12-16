package tools_tests

import tool ".."
import "core:os"
import "core:strings"
import "core:testing"

@(test)
job_gives_each_invocation_its_own_temporary_directory :: proc(t: ^testing.T) {
	first, first_tmp := tool.job_make()
	defer delete(first)
	defer delete(first_tmp)
	second, second_tmp := tool.job_make()
	defer delete(second)
	defer delete(second_tmp)

	for path in ([]string{first_tmp, second_tmp}) {
		testing.expect(t, os.is_dir(path), path)
	}

	testing.expect(t, strings.has_prefix(first_tmp, first), first_tmp)
	testing.expect(t, strings.has_prefix(second_tmp, second), second_tmp)
	testing.expect(t, first != second, second)

	for path in ([]string{second, first}) {
		tool.job_directory = path
		tool.job_end()
		testing.expect(t, !os.exists(path), path)
	}
}
