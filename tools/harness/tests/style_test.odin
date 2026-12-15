package tools_tests

import tool ".."
import "core:strings"
import "core:testing"

Style_Case :: struct {
	name:   string,
	source: string,
	rule:   string,
}

STYLE_CASES := [?]Style_Case {
	{"private attribute", "package p\n\n@(private)\nf :: proc() {}\n", tool.STYLE_RULE_PRIVATE},
	{"private in a list", "package p\n\n@(private, require_results)\nf :: proc() -> int {\n\treturn 1\n}\n", tool.STYLE_RULE_PRIVATE},
	{"private file", "#+private\npackage p\n", tool.STYLE_RULE_PRIVATE},
	{
		"wrapped or",
		"package p\n\nf :: proc(a, b: ^int) -> bool {\n\tif a == nil ||\n\t   b == nil {\n\t\treturn false\n\t}\n\n\treturn true\n}\n",
		tool.STYLE_RULE_GUARD,
	},
	{"brace spacing", "package p\n\nf :: proc() -> [2]int {\n\treturn {1, 2}\n}\n", tool.STYLE_RULE_BRACES},
	{
		"after a closing brace",
		"package p\n\nf :: proc(a: int) -> int {\n\tif a > 0 {\n\t\treturn 1\n\t}\n\treturn 0\n}\n",
		tool.STYLE_RULE_AFTER_CLOSE,
	},
	{
		"after a declaration",
		"package p\n\nf :: proc(a: int) -> int {\n\tb := a + 1\n\tif b > 2 {\n\t\treturn b\n\t}\n\n\treturn 0\n}\n",
		tool.STYLE_RULE_AFTER_DECL,
	},
	{
		"after a guard",
		"package p\n\nf :: proc(a: int) -> int {\n\tif a > 0 { return 1 }\n\tg(a)\n\treturn 0\n}\n",
		tool.STYLE_RULE_AFTER_GUARD,
	},
	{"doubled blank line", "package p\n\n\nf :: proc() {}\n", tool.STYLE_RULE_DOUBLED},
	{"after an opening brace", "package p\n\nf :: proc() {\n\n\tg()\n}\n", tool.STYLE_RULE_AFTER_OPEN},
	{"before a closing brace", "package p\n\nf :: proc() {\n\tg()\n\n}\n", tool.STYLE_RULE_BEFORE_CLOSE},
	{
		"before a case",
		"package p\n\nf :: proc(a: int) {\n\tswitch a {\n\tcase 1:\n\t\tg()\n\n\tcase 2:\n\t\tg()\n\t}\n}\n",
		tool.STYLE_RULE_BEFORE_CASE,
	},
}

style_has_rule :: proc(findings: []tool.Style_Finding, rule: string) -> bool {
	for finding in findings {
		if finding.rule == rule {
			return true
		}
	}

	return false
}

// Each rule flags its violation, and the fixer's output passes the checker
// and is a fixed point of the fixer.
@(test)
style_rules_flag_and_fix :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	defer free_all(context.temp_allocator)

	for c in STYLE_CASES {
		findings := tool.style_check_text(c.source, false)
		testing.expectf(t, style_has_rule(findings[:], c.rule), "%s: not flagged: %v", c.name, findings)
		fixed := tool.style_fix_text(c.source, false)
		after := tool.style_check_text(fixed, false)
		testing.expectf(t, len(after) == 0, "%s: the fixed file is flagged: %v\n%s", c.name, after, fixed)
		testing.expectf(t, tool.style_fix_text(fixed, false) == fixed, "%s: the fixer is not idempotent", c.name)
	}
}

// A file in the style passes and the fixer leaves it as it is.
@(test)
style_correct_file_passes :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	defer free_all(context.temp_allocator)

	source := `package p

/*
	if a {

	}
	x := {1}
*/

RAW :: ` + "`{raw}`" + `

f :: proc(a, b: ^int, c: int) -> int {
	if a == nil { return 0 }
	if b == nil { return 0 }

	d := c + 1

	if d > 2 {
		return d
	}

	s := "{x}"
	values := [2]int{ 1, 2 }
	g(s, values)

	switch c {
	case 1:
		return 1
	case:
		return 2
	}
}
`
	findings := tool.style_check_text(source, false)
	testing.expectf(t, len(findings) == 0, "flagged: %v", findings)
	testing.expect(t, tool.style_fix_text(source, false) == source, "the fixer changed a file in the style")
}

// The guards keep the clauses' order, and a guard too wide for one line takes
// the block form.
@(test)
style_guard_split_keeps_order :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	defer free_all(context.temp_allocator)

	source := `package p

f :: proc(a: ^S) -> Error {
	if a == nil ||
	   a.first_field_with_a_long_name > a.second_field_with_a_long_name + a.third_field ||
	   a.ready {
		return .Invalid
	}

	return nil
}
`
	want := `package p

f :: proc(a: ^S) -> Error {
	if a == nil { return .Invalid }

	if a.first_field_with_a_long_name > a.second_field_with_a_long_name + a.third_field {
		return .Invalid
	}

	if a.ready { return .Invalid }

	return nil
}
`
	fixed := tool.style_fix_text(source, false)
	testing.expectf(t, fixed == want, "split:\n%s", fixed)
}

// A guard whose body does more than exit, or whose condition has an init
// statement, stays as it is.
@(test)
style_guard_split_leaves_other_ifs :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	defer free_all(context.temp_allocator)

	source := `package p

f :: proc(a, b: bool) -> bool {
	if a ||
	   b {
		g()
		return false
	}

	if x := h(); x ||
	   a {
		return false
	}

	return true
}
`
	testing.expect(t, !style_has_rule(tool.style_check_text(source, false)[:], tool.STYLE_RULE_GUARD), "flagged an if that is not a guard")
	testing.expect(t, strings.contains(tool.style_fix_text(source, false), "if a ||\n"), "split an if that is not a guard")
}

// The root package's top-level declarations keep their braces: the API
// snapshot records them as written.
@(test)
style_root_declarations_keep_braces :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	defer free_all(context.temp_allocator)

	source := "package async\n\nNO_DEADLINE :: Deadline{at = max(i64), epoch = 0}\n"
	testing.expect(t, len(tool.style_check_text(source, true)) == 0, "a root declaration is flagged")
	testing.expect(t, len(tool.style_check_text(source, false)) > 0, "a capsule declaration is not flagged")
	testing.expect(t, tool.style_fix_text(source, true) == source, "a root declaration was rewritten")
}

// A field of a single-line literal is written name = value, a string keeps
// its braces, and the fixed text keeps every token.
@(test)
style_braces_space_fields_not_strings :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	defer free_all(context.temp_allocator)

	source := "package p\n\nf :: proc() {\n\tq^ = {slots=slots, limit=4}\n\tg(\"{x}\", '{')\n}\n"
	want := "package p\n\nf :: proc() {\n\tq^ = { slots = slots, limit = 4 }\n\tg(\"{x}\", '{')\n}\n"
	fixed := tool.style_fix_text(source, false)
	testing.expectf(t, fixed == want, "spaced:\n%s", fixed)
}

// A file of tests/ or tools/ answers to the private rule alone: a file-private
// helper is reported and removed, and the formatting rules never apply to it.
@(test)
style_private_covers_tests_and_tools :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	defer free_all(context.temp_allocator)

	source := "package p\n\n@(private = \"file\")\nhelper :: proc() {\n\n\tg()\n}\n"
	findings := tool.style_check_private(source)
	testing.expectf(t, len(findings) == 1, "findings: %v", findings)
	testing.expect(t, style_has_rule(findings[:], tool.STYLE_RULE_PRIVATE), "a file-private helper is not reported")

	fixed := tool.style_fix_private(source)
	want := "package p\n\nhelper :: proc() {\n\n\tg()\n}\n"
	testing.expectf(t, fixed == want, "only the attribute goes:\n%s", fixed)
	testing.expect(t, len(tool.style_check_private(fixed)) == 0, "the fixed text is still reported")
	testing.expect(t, len(tool.style_check_private("package p\n\nf :: proc() {\n\n\tg()\n}\n")) == 0, "a formatting rule applied")
	testing.expect(t, len(tool.style_check_private("package p\n\nTEXT :: \"@(private)\"\n")) == 0, "a string literal is reported")
	testing.expect(t, len(tool.style_check_private("package p\n\n@(rodata, private)\nTABLE := [1]int{1}\n")) == 1, "a list with private is not reported")
}

// A line of 100 columns passes, 101 fails, and a tab counts to the next
// multiple of 4.
// A self-cleaning thread under tests/ is made with the heap allocator.
@(test)
style_detached_threads_use_the_heap :: proc(t: ^testing.T) {
	bare := "package p\n\nf :: proc() {\n\tthread.create_and_start_with_poly_data(1, g, self_cleanup = true)\n}\n"
	heap := "package p\n\nf :: proc() {\n\tcontext.allocator = runtime.heap_allocator()\n\tthread.create_and_start_with_poly_data(1, g, self_cleanup = true)\n}\n"
	findings: [dynamic]tool.Style_Finding
	defer delete(findings)
	tool.style_detached(strings.split_lines(bare, context.temp_allocator), &findings)
	testing.expect(t, style_has_rule(findings[:], tool.STYLE_RULE_DETACHED), "a thread made under the caller's allocator is reported")
	clear(&findings)
	tool.style_detached(strings.split_lines(heap, context.temp_allocator), &findings)
	testing.expect_value(t, len(findings), 0)
}

@(test)
style_columns_limit :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	defer free_all(context.temp_allocator)

	fits := strings.concatenate({"package p\n\n// ", strings.repeat("x", 97), "\n"})
	wide := strings.concatenate({"package p\n\n// ", strings.repeat("x", 98), "\n"})
	tab_fits := strings.concatenate({"package p\n\n\t// ", strings.repeat("x", 93), "\n"})
	tab_wide := strings.concatenate({"package p\n\n\t// ", strings.repeat("x", 94), "\n"})

	testing.expect(t, !style_has_rule(tool.style_check_text(fits, false)[:], tool.STYLE_RULE_COLUMNS), "100 columns flagged")
	testing.expect(t, style_has_rule(tool.style_check_text(wide, false)[:], tool.STYLE_RULE_COLUMNS), "101 columns not flagged")
	testing.expect(t, !style_has_rule(tool.style_check_text(tab_fits, false)[:], tool.STYLE_RULE_COLUMNS), "tab then 96 flagged")
	testing.expect(t, style_has_rule(tool.style_check_text(tab_wide, false)[:], tool.STYLE_RULE_COLUMNS), "tab then 97 not flagged")
}
