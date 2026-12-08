package tools_tests

import tool ".."
import "core:testing"

// A load benchmark builds its copies from a library source folder: the src/
// directory of a checkout, not the checkout itself.
@(test)
library_source_is_the_src_directory :: proc(t: ^testing.T) {
	testing.expect(t, tool.library_source(tool.SOURCE), "src/")
	testing.expect(t, !tool.library_source(tool.ROOT), "the checkout")
	testing.expect(t, !tool.library_source(tool.ROOT + "/tests"), "another folder")
}
