package main

import "core:fmt"
import "core:os"
import "core:slice"
import "core:strings"

// The source style of src/ (TIGER_STYLE.md), checked by `task style:check`
// and applied by `task style`. Each rule is a pass over a file's lines:
//
// - private: no @(private) or #+private; every name stays public (AGENTS.md).
//   This rule also covers tests/ and tools/; the others below apply to src/
//   alone.
// - detached: under tests/ only, a thread made to free itself (thread.run
//   and its variants, a self_cleanup argument that is not false, named or
//   positional, or any .Self_Cleanup but an in or not_in read) starts only
//   in a procedure of STYLE_DETACH_HELPERS, such as e2e_detach, which makes
//   it with the heap allocator: a thread is freed by the allocator it was
//   made with, and a test or a handler runs with a tracked one, which counts
//   a thread that ends after its check as a leak. core:thread is imported as
//   thread there, so thread.run is the only spelling of its run procedures.
//   Reported, never rewritten.
// - guard: an if whose condition is wrapped at a top-level || and whose body
//   is one return, break or continue becomes one guard per clause, in the
//   same order, so a nil check still returns before the next field is read.
//   A guard is written on one line when that fits STYLE_WIDTH columns.
// - braces: an innermost single-line brace pair is spaced, { x }, and the
//   fields of such a literal are written name = value.
// - columns: no line is wider than STYLE_COLUMNS; reported, never rewritten.
// - blank lines: one after a bare }, one between a one-line := declaration
//   and the if, for, switch or return that follows, and one after a
//   single-line guard; none doubled, none after { and none before a closing
//   brace or a case.
//
// Block comments and multi-line raw strings are never touched. The root
// package's top-level declarations keep their braces as written: the API
// snapshot (api/async.txt) records them verbatim.
STYLE_WIDTH :: 100
STYLE_COLUMNS :: STYLE_WIDTH
STYLE_TAB :: 4

Style_Finding :: struct {
	line: int,
	rule: string,
}

STYLE_RULE_PRIVATE :: "a name is private: remove @(private) (AGENTS.md)"
STYLE_RULE_GUARD :: "a condition wrapped at || is one guard per clause"
STYLE_RULE_BRACES :: "a single-line brace pair is spaced: { x }"
STYLE_RULE_AFTER_CLOSE :: "a blank line follows a closing brace"
STYLE_RULE_AFTER_DECL :: "a blank line separates a := declaration from the next step"
STYLE_RULE_AFTER_GUARD :: "a blank line follows a single-line guard"
STYLE_RULE_DOUBLED :: "a doubled blank line"
STYLE_RULE_AFTER_OPEN :: "a blank line after an opening brace"
STYLE_RULE_BEFORE_CLOSE :: "a blank line before a closing brace"
STYLE_RULE_BEFORE_CASE :: "a blank line before a case"
STYLE_RULE_COLUMNS :: "a line is wider than 100 columns"
STYLE_RULE_DETACHED :: "a self-cleaning thread starts only in a helper of STYLE_DETACH_HELPERS (async_e2e: e2e_detach); a new helper is added to that list"
STYLE_RULE_THREAD_ALIAS :: "core:thread is imported under another name: import it as thread, by which the detached rule knows thread.run"

style_main :: proc(fix: bool) {
	paths: [dynamic]string
	style_collect("src", &paths)
	style_collect("tests", &paths)
	style_collect("tools", &paths)
	slice.sort(paths[:])
	findings := 0
	changed := 0

	for path in paths {
		data, error := os.read_entire_file(path, context.allocator)

		if error != nil {
			stop(2, "Cannot read %s", path)
		}

		text := string(data)
		root := style_root_file(path)
		full := strings.has_prefix(path, "src/")

		if fix {
			fixed := style_fix_text(text, root) if full else style_fix_private(text)

			if fixed != text {
				require(os.write_entire_file(path, transmute([]u8)fixed) == nil, "style write")
				changed += 1
			}
		} else {
			found := style_check_file(path, text)

			for finding in found {
				fmt.eprintfln("%s:%d: %s", path, finding.line, finding.rule)
				findings += 1
			}
		}

		free_all(context.temp_allocator)
	}

	if fix {
		fmt.printfln("style: %d of %d files rewritten", changed, len(paths))
		return
	}

	if findings > 0 {
		stop(1, "style: %d findings; task style rewrites them (TIGER_STYLE.md)", findings)
	}

	fmt.printfln("style: %d files follow the style", len(paths))
}

style_collect :: proc(directory: string, paths: ^[dynamic]string) {
	files, error := os.read_directory_by_path(directory, -1, context.allocator)

	if error != nil {
		stop(2, "Cannot read %s", directory)
	}

	for file in files {
		path := strings.concatenate({directory, "/", file.name})

		if file.type == .Directory {
			style_collect(path, paths)
		} else if strings.has_suffix(file.name, ".odin") {
			append(paths, path)
		}
	}
}

// A file of the root package: src/<name>.odin.
style_root_file :: proc(path: string) -> bool {
	if !strings.has_prefix(path, "src/") {
		return false
	}

	return !strings.contains(path[len("src/"):], "/")
}

// Every finding of every rule on text as it is.
style_check_text :: proc(text: string, root: bool) -> [dynamic]Style_Finding {
	lines := style_lines(text)
	findings: [dynamic]Style_Finding
	style_private(lines, &findings)
	style_guards(lines, &findings)
	style_braces(lines, root, &findings)
	style_blank_lines(lines, &findings)
	style_columns(lines, &findings)
	slice.sort_by(findings[:], proc(a, b: Style_Finding) -> bool { return a.line < b.line })

	return findings
}

// The findings of the private rule alone, the only rule of tests/ and tools/.
style_check_private :: proc(text: string) -> [dynamic]Style_Finding {
	findings: [dynamic]Style_Finding
	style_private(style_lines(text), &findings)

	return findings
}

// The findings of path's rules: every rule under src/ (style_root_file
// marks the root package), the private rule elsewhere, and under tests/ the
// detached rule too.
style_check_file :: proc(path, text: string) -> [dynamic]Style_Finding {
	found: [dynamic]Style_Finding

	if strings.has_prefix(path, "src/") {
		found = style_check_text(text, style_root_file(path))
	} else {
		found = style_check_private(text)
	}

	if strings.has_prefix(path, "tests/") {
		style_detached(path, style_lines(text), &found)
	}

	return found
}

// The procedures under tests/ that may start a thread that frees itself,
// each by its file and name. Each makes the thread with the heap allocator,
// and a test of its own proves it (e2e_detach_makes_its_thread_with_the_heap).
// Adding one is a reviewed change to this list.
STYLE_DETACH_HELPERS := [?]struct {
	path: string,
	name: string,
} {
	{"tests/e2e/async/stream_test.odin", "e2e_detach"},
}

// Reports each thread made to free itself (style_self_cleaning, or a
// positional self_cleanup argument: style_positional_self_cleanup) outside
// the procedures of STYLE_DETACH_HELPERS. A mention in a string counts: the
// rule reports rather than misses.
style_detached :: proc(path: string, lines: []string, findings: ^[dynamic]Style_Finding) {
	for line, i in lines {
		code, _ := style_code(line)
		trimmed := strings.trim_space(code)

		if trimmed == "" {
			continue
		}

		if style_thread_aliased(trimmed) {
			append(findings, Style_Finding{line = i + 1, rule = STYLE_RULE_THREAD_ALIAS})
			continue
		}

		if !style_self_cleaning(trimmed) && !style_positional_self_cleanup(lines, i) {
			continue
		}

		name := style_enclosing_procedure(lines, i)
		allowed := false

		for helper in STYLE_DETACH_HELPERS {
			if path == helper.path && name == helper.name {
				allowed = true
			}
		}

		if !allowed {
			append(findings, Style_Finding{line = i + 1, rule = STYLE_RULE_DETACHED})
		}
	}
}

// Whether code imports core:thread under another name than thread, which
// would hide its run procedures from style_self_cleaning.
style_thread_aliased :: proc(code: string) -> bool {
	if !style_starts_word(code, "import") || !strings.contains(code, "\"core:thread\"") {
		return false
	}

	name := strings.trim_space(code[len("import"):strings.index(code, "\"core:thread\"")])

	return name != "" && name != "thread"
}

// The name of the top-level procedure the line at index is in: the nearest
// line above it that starts at the left margin, past the closing line of a
// wrapped signature, when that line declares a procedure. Empty otherwise,
// as for code at file scope or after a procedure's closing }.
style_enclosing_procedure :: proc(lines: []string, index: int) -> string {
	for row := index; row >= 0; row -= 1 {
		code, _ := style_code(lines[row])

		if len(code) == 0 || style_is_space(code[0]) || code[0] == ')' {
			continue
		}

		at := strings.index(code, ":: proc")

		if at < 0 {
			return ""
		}

		return strings.trim_space(code[:at])
	}

	return ""
}

// Whether code makes a thread that frees itself: a call of core:thread's
// thread.run procedures, a self_cleanup argument other than false, or
// .Self_Cleanup named other than in an in or not_in test of a thread's
// flags.
style_self_cleaning :: proc(code: string) -> bool {
	// core:thread's run procedures make every thread they start free itself.
	if strings.contains(code, "thread.run(") || strings.contains(code, "thread.run_with_") {
		return true
	}

	if at := strings.index(code, ".Self_Cleanup"); at >= 0 {
		rest := strings.trim_left_space(code[at + len(".Self_Cleanup"):])

		if !style_starts_word(rest, "in") && !style_starts_word(rest, "not_in") {
			return true
		}
	}

	at := strings.index(code, "self_cleanup")

	if at < 0 {
		return false
	}

	rest := strings.trim_left_space(code[at + len("self_cleanup"):])

	if !strings.has_prefix(rest, "=") || strings.has_prefix(rest, "==") {
		return false
	}

	value := strings.trim_left_space(rest[1:])

	return !style_starts_word(value, "false")
}

// core:thread's procedures that start a thread, and the place of their
// self_cleanup parameter, longest name first so none matches a shorter one.
STYLE_THREAD_STARTS := [?]struct {
	name:  string,
	place: int,
} {
	{"create_and_start_with_poly_data4(", 7},
	{"create_and_start_with_poly_data3(", 6},
	{"create_and_start_with_poly_data2(", 5},
	{"create_and_start_with_poly_data(", 4},
	{"create_and_start_with_data(", 4},
	{"create_and_start(", 3},
}

// Whether the line at index starts a thread with a positional self_cleanup
// argument other than false. The call's arguments may span lines.
style_positional_self_cleanup :: proc(lines: []string, index: int) -> bool {
	first, _ := style_code(lines[index])
	place := -1
	at := -1

	for start in STYLE_THREAD_STARTS {
		if found := strings.index(first, start.name); found >= 0 {
			place, at = start.place, found + len(start.name)
			break
		}
	}

	if place < 0 {
		return false
	}

	args := style_call_arguments(lines, index, at)

	if len(args) <= place {
		return false
	}

	// A named argument ends the positional ones.
	for arg in args[:place + 1] {
		if style_named_argument(arg) {
			return false
		}
	}

	return !style_starts_word(strings.trim_space(args[place]), "false")
}

// The top-level arguments of the call whose parenthesis opens just before
// column at of the line at index, read on until it closes.
style_call_arguments :: proc(lines: []string, index, at: int) -> []string {
	args := make([dynamic]string, context.temp_allocator)
	current := strings.builder_make(context.temp_allocator)
	depth := 1

	for row := index; row < len(lines) && depth > 0; row += 1 {
		code, _ := style_code(lines[row])
		text := code[at:] if row == index else code
		quote: u8

		for j := 0; j < len(text) && depth > 0; j += 1 {
			c := text[j]

			if quote != 0 {
				strings.write_byte(&current, c)

				if c == '\\' && j + 1 < len(text) {
					j += 1
					strings.write_byte(&current, text[j])
				} else if c == quote {
					quote = 0
				}

				continue
			}

			switch c {
			case '"', '\'', '`':
				quote = c
			case '(', '[', '{':
				depth += 1
			case ')', ']', '}':
				depth -= 1
			case ',':
				if depth == 1 {
					append(&args, strings.clone(strings.to_string(current), context.temp_allocator))
					strings.builder_reset(&current)
					continue
				}
			}

			if depth > 0 {
				strings.write_byte(&current, c)
			}
		}

		strings.write_byte(&current, ' ')
	}

	if last := strings.trim_space(strings.to_string(current)); last != "" {
		append(&args, strings.clone(last, context.temp_allocator))
	}

	return args[:]
}

// Whether a call argument is named: name = value at its top level.
style_named_argument :: proc(arg: string) -> bool {
	trimmed := strings.trim_space(arg)
	equals := strings.index(trimmed, "=")

	if equals <= 0 || strings.has_prefix(trimmed[equals:], "==") {
		return false
	}

	name := strings.trim_space(trimmed[:equals])

	for c in transmute([]u8)name {
		if !style_is_word(c) {
			return false
		}
	}

	return true
}

// text with every private attribute removed and nothing else touched.
style_fix_private :: proc(text: string) -> string {
	findings: [dynamic]Style_Finding

	return strings.join(style_private(style_lines(text), &findings), "\n")
}

// text rewritten into the style; the rules apply in turn.
style_fix_text :: proc(text: string, root: bool) -> string {
	findings: [dynamic]Style_Finding
	lines := style_lines(text)
	lines = style_private(lines, &findings)
	lines = style_guards(lines, &findings)
	lines = style_braces(lines, root, &findings)
	lines = style_blank_lines(lines, &findings)

	return strings.join(lines, "\n")
}

style_lines :: proc(text: string) -> []string {
	return strings.split(text, "\n")
}

// Every line fits STYLE_COLUMNS columns, tabs counted to the next multiple of
// STYLE_TAB. The fixer does not wrap: a wrap is written by hand.
style_columns :: proc(lines: []string, findings: ^[dynamic]Style_Finding) {
	for line, i in lines {
		if style_width(line) > STYLE_COLUMNS {
			append(findings, Style_Finding{line = i + 1, rule = STYLE_RULE_COLUMNS})
		}
	}
}

// ---------------------------------------------------------------- lexing

style_is_space :: proc(c: u8) -> bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'
}

style_is_word :: proc(c: u8) -> bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// s starts with the word w, not with a longer identifier.
style_starts_word :: proc(s, w: string) -> bool {
	if !strings.has_prefix(s, w) {
		return false
	}

	return len(s) == len(w) || !style_is_word(s[len(w)])
}

// The word w occurs in s at from or later, standing alone.
style_has_word :: proc(s, w: string, from := 0) -> bool {
	for at := from; at + len(w) <= len(s); at += 1 {
		if s[at:at + len(w)] != w {
			continue
		}

		if at > 0 && style_is_word(s[at - 1]) {
			continue
		}

		if at + len(w) < len(s) && style_is_word(s[at + len(w)]) {
			continue
		}

		return true
	}

	return false
}

style_indent :: proc(line: string) -> string {
	n := 0

	for n < len(line) && line[n] == '\t' {
		n += 1
	}

	return line[:n]
}

style_width :: proc(s: string) -> int {
	column := 0

	for c in s {
		if c == '\t' {
			column += STYLE_TAB - column % STYLE_TAB
		} else {
			column += 1
		}
	}

	return column
}

// Lines inside a block comment or a multi-line raw string.
style_protected :: proc(lines: []string) -> []bool {
	protected := make([]bool, len(lines))
	block := 0
	raw := false

	for line, i in lines {
		if block > 0 || raw {
			protected[i] = true
		}

		quote: u8
		j := 0

		for j < len(line) {
			c := line[j]

			if block > 0 {
				if strings.has_prefix(line[j:], "/*") {
					block += 1
					j += 2
				} else if strings.has_prefix(line[j:], "*/") {
					block -= 1
					j += 2
				} else {
					j += 1
				}

				continue
			}

			if raw {
				if c == '`' {
					raw = false
				}

				j += 1
				continue
			}

			if quote != 0 {
				if c == '\\' {
					j += 2
					continue
				}

				if c == quote {
					quote = 0
				}

				j += 1
				continue
			}

			if strings.has_prefix(line[j:], "//") {
				break
			}

			if strings.has_prefix(line[j:], "/*") {
				block += 1
				protected[i] = true
				j += 2
				continue
			}

			if c == '`' {
				raw = true
			} else if c == '"' || c == '\'' {
				quote = c
			}

			j += 1
		}

		if block > 0 || raw {
			protected[i] = true
		}
	}

	return protected
}

// line split at a // outside strings.
style_code :: proc(line: string) -> (code, comment: string) {
	quote: u8
	j := 0

	for j < len(line) {
		c := line[j]

		if quote != 0 {
			if c == '\\' {
				j += 2
				continue
			}

			if c == quote {
				quote = 0
			}

			j += 1
			continue
		}

		if strings.has_prefix(line[j:], "//") {
			return line[:j], line[j:]
		}

		if c == '"' || c == '\'' || c == '`' {
			quote = c
		}

		j += 1
	}

	return line, ""
}

// text split at || outside brackets and strings, each part trimmed.
style_split_or :: proc(text: string) -> [dynamic]string {
	parts: [dynamic]string
	depth := 0
	quote: u8
	start := 0
	j := 0

	for j < len(text) {
		c := text[j]

		if quote != 0 {
			if c == '\\' {
				j += 2
				continue
			}

			if c == quote {
				quote = 0
			}

			j += 1
			continue
		}

		switch {
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth += 1
		case c == ')' || c == ']' || c == '}':
			depth -= 1
		case depth == 0 && strings.has_prefix(text[j:], "||"):
			append(&parts, strings.trim_space(text[start:j]))
			j += 2
			start = j
			continue
		}

		j += 1
	}

	append(&parts, strings.trim_space(text[start:]))

	return parts
}

// text with everything inside brackets and strings blanked out.
style_top_level :: proc(text: string) -> string {
	out := make([]u8, len(text))
	depth := 0
	quote: u8
	j := 0

	for j < len(text) {
		c := text[j]
		out[j] = ' '

		if quote != 0 {
			if c == '\\' && j + 1 < len(text) {
				out[j + 1] = ' '
				j += 2
				continue
			}

			if c == quote {
				quote = 0
			}

			j += 1
			continue
		}

		switch {
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth += 1
		case c == ')' || c == ']' || c == '}':
			depth -= 1
		case depth == 0:
			out[j] = c
		}

		j += 1
	}

	return string(out)
}

style_join :: proc(parts: []string) -> string {
	out := ""

	for part in parts {
		p := strings.trim_space(part)

		if out == "" {
			out = p
			continue
		}

		closing := strings.has_prefix(p, ")") || strings.has_prefix(p, "]") || strings.has_prefix(p, "}")
		opening := strings.has_suffix(out, "(") || strings.has_suffix(out, "[") || strings.has_suffix(out, "{")

		if opening || closing {
			if closing && strings.has_suffix(out, ",") {
				out = out[:len(out) - 1]
			}

			out = strings.concatenate({out, p})
		} else {
			out = strings.concatenate({out, " ", p})
		}
	}

	return out
}

style_jump :: proc(s: string) -> bool {
	return style_starts_word(s, "return") || style_starts_word(s, "break") || style_starts_word(s, "continue")
}

// ---------------------------------------------------------------- private

style_private :: proc(lines: []string, findings: ^[dynamic]Style_Finding) -> []string {
	protected := style_protected(lines)
	out: [dynamic]string

	for line, i in lines {
		if protected[i] {
			append(&out, line)
			continue
		}

		code, comment := style_code(line)

		if strings.has_prefix(strings.trim_space(code), "#+private") {
			append(findings, Style_Finding{ i + 1, STYLE_RULE_PRIVATE })
			continue
		}

		open := strings.index(code, "@(")

		if open < 0 || strings.trim_space(code[:open]) != "" {
			append(&out, line)
			continue
		}

		close := strings.index_byte(code[open:], ')')

		if close < 0 {
			append(&out, line)
			continue
		}

		close += open
		kept: [dynamic]string
		private := false

		for item in strings.split(code[open + 2:close], ",") {
			if style_starts_word(strings.trim_space(item), "private") {
				private = true
			} else {
				append(&kept, strings.trim_space(item))
			}
		}

		if !private {
			append(&out, line)
			continue
		}

		append(findings, Style_Finding{ i + 1, STYLE_RULE_PRIVATE })
		rest := code[close + 1:]

		if len(kept) == 0 {
			rest = strings.trim_left(rest, " \t")
			rewritten := strings.concatenate({code[:open], rest, comment})

			if strings.trim_space(rewritten) != "" {
				append(&out, rewritten)
			}

			continue
		}

		attributes := strings.join(kept[:], ", ")
		append(&out, strings.concatenate({code[:open], "@(", attributes, ")", rest, comment}))
	}

	return out[:]
}

// ---------------------------------------------------------------- guards

style_stop :: proc(s: string) -> bool {
	for word in ([]string{ "if", "for", "switch", "return", "case" }) {
		if style_starts_word(s, word) {
			return true
		}
	}

	return false
}

// The { that matches the } that ends code, or -1.
style_matching_open :: proc(code: string) -> int {
	depth := 0

	for at := len(code) - 1; at >= 0; at -= 1 {
		switch code[at] {
		case '}':
			depth += 1
		case '{':
			depth -= 1

			if depth == 0 {
				return at
			}
		}
	}

	return -1
}

// A clause too wide for one line, laid out by bracket depth.
style_layout :: proc(parts: []string, indent: string) -> [dynamic]string {
	out: [dynamic]string
	depth := 0

	for part, index in parts {
		lead := depth

		if strings.has_prefix(part, ")") || strings.has_prefix(part, "]") || strings.has_prefix(part, "}") {
			lead -= 1
		}

		prefix := "if " if index == 0 else ""
		append(&out, strings.concatenate({indent, strings.repeat("\t", max(lead, 0)), prefix, part}))

		for c in part {
			switch c {
			case '(', '[', '{':
				depth += 1
			case ')', ']', '}':
				depth -= 1
			}
		}
	}

	out[len(out) - 1] = strings.concatenate({out[len(out) - 1], " {"})

	return out
}

style_single_if :: proc(s: string) -> bool {
	if !style_starts_word(s, "if") {
		return false
	}

	return strings.has_suffix(s, "}") || style_has_word(s, "do", 2)
}

style_guards :: proc(lines: []string, findings: ^[dynamic]Style_Finding) -> []string {
	protected := style_protected(lines)
	out: [dynamic]string
	n := len(lines)
	i := 0

	for i < n {
		line := lines[i]
		first, _ := style_code(line)
		first = strings.trim_right_space(first)
		wrapped :=
			strings.has_suffix(first, "||") ||
			strings.has_suffix(first, "&&") ||
			strings.has_suffix(first, "(") ||
			strings.has_suffix(first, "[") ||
			strings.has_suffix(first, ",")

		if protected[i] || !strings.has_prefix(strings.trim_space(line), "if ") || !wrapped {
			append(&out, line)
			i += 1
			continue
		}

		consumed, emitted, ok := style_guard_split(lines, protected, i)

		if !ok {
			append(&out, line)
			i += 1
			continue
		}

		append(findings, Style_Finding{ i + 1, STYLE_RULE_GUARD })
		append(&out, ..emitted[:])
		i = consumed
	}

	return out[:]
}

// The guards the if at lines[i] becomes, and the index after it; ok is false
// when it is not a wrapped || guard.
style_guard_split :: proc(lines: []string, protected: []bool, i: int) -> (next: int, emitted: [dynamic]string, ok: bool) {
	n := len(lines)
	indent := style_indent(lines[i])
	header: [dynamic]string
	inline_body := ""
	has_inline := false
	j := i

	for j < n {
		code, comment := style_code(lines[j])

		if strings.trim_space(comment) != "" || protected[j] {
			return
		}

		code = strings.trim_right_space(code)

		if strings.has_suffix(code, "{") {
			append(&header, code)
			break
		}

		if j > i && strings.has_suffix(code, "}") {
			at := style_matching_open(code)

			if at > 0 && style_jump(strings.trim_space(code[at + 1:len(code) - 1])) {
				inline_body = strings.trim_space(code[at + 1:len(code) - 1])
				has_inline = true
				append(&header, strings.concatenate({strings.trim_right_space(code[:at]), " {"}))
				break
			}
		}

		append(&header, code)

		if j > i && style_stop(strings.trim_space(code)) {
			return
		}

		j += 1
	}

	if j >= n || len(header) < 2 {
		return
	}

	wrapped := false

	for h in header {
		wrapped ||= strings.has_suffix(strings.trim_right_space(h), "||")
	}

	if !wrapped {
		return
	}

	stripped: [dynamic]string

	for h in header {
		append(&stripped, strings.trim_space(h))
	}

	stripped[0] = stripped[0][3:]
	last := stripped[len(stripped) - 1]
	stripped[len(stripped) - 1] = strings.trim_right_space(last[:len(last) - 1])

	if stripped[len(stripped) - 1] == "" {
		pop(&stripped)
	}

	condition := style_join(stripped[:])
	clauses := style_split_or(strings.join(stripped[:], "\n"))

	if len(clauses) < 2 {
		return
	}

	top := style_top_level(condition)

	if strings.contains_any(top, ";?") {
		return
	}

	for word in ([]string{ "if", "else", "or_else", "or_return" }) {
		if style_has_word(top, word) {
			return
		}
	}

	k := j
	body: []string

	if has_inline {
		body = []string{ strings.concatenate({indent, "\t", inline_body}) }
	} else {
		k = j + 1

		for k < n && !(strings.trim_space(lines[k]) == "}" && style_indent(lines[k]) == indent) {
			if style_indent(lines[k]) == indent && strings.trim_space(lines[k]) != "" {
				k = n
				break
			}

			k += 1
		}

		if k >= n {
			return
		}

		body = lines[j + 1:k]
	}

	if len(body) != 1 || !style_jump(strings.trim_space(body[0])) {
		return
	}

	statement := strings.trim_space(body[0])
	previous_block := false

	for clause, index in clauses {
		parts: [dynamic]string

		for piece in strings.split(clause, "\n") {
			if strings.trim_space(piece) != "" {
				append(&parts, strings.trim_space(piece))
			}
		}

		joined := style_join(parts[:])
		single := strings.concatenate({indent, "if ", joined, " { ", statement, " }"})
		spaced := style_braces([]string{ single }, false, nil)

		if style_width(spaced[0]) <= STYLE_WIDTH {
			if index > 0 && previous_block {
				append(&emitted, "")
			}

			append(&emitted, single)
			previous_block = false
			continue
		}

		if index > 0 {
			append(&emitted, "")
		}

		head := strings.concatenate({indent, "if ", joined, " {"})

		if style_width(head) <= STYLE_WIDTH || len(parts) == 1 {
			append(&emitted, head)
		} else {
			append(&emitted, ..style_layout(parts[:], indent)[:])
		}

		append(&emitted, strings.concatenate({indent, "\t", statement}), strings.concatenate({indent, "}"}))
		previous_block = true
	}

	if k + 1 < n && strings.trim_space(lines[k + 1]) != "" {
		following, _ := style_code(lines[k + 1])
		following = strings.trim_space(following)
		chained := strings.has_prefix(following, "if ") && (strings.has_suffix(following, "||") || style_single_if(following))

		if !chained {
			append(&emitted, "")
		}
	}

	return k + 1, emitted, true
}

// ---------------------------------------------------------------- braces

// The end of the literal that starts at text[at], or -1 when it does not
// close: a string, a raw string or a rune in code, a quoted run in a comment.
style_literal_end :: proc(text: string, at: int, comment: bool) -> int {
	c := text[at]

	if comment {
		if c != '\'' {
			return -1
		}

		end := strings.index_byte(text[at + 1:], '\'')

		return -1 if end < 0 else at + 1 + end + 1
	}

	switch c {
	case '`':
		end := strings.index_byte(text[at + 1:], '`')

		return -1 if end < 0 else at + 1 + end + 1
	case '"', '\'':
		j := at + 1

		for j < len(text) {
			if text[j] == '\\' {
				j += 2
				continue
			}

			if text[j] == c {
				return j + 1
			}

			j += 1
		}
	}

	return -1
}

// {a=b, c=d} written as {a = b, c = d}: a field name at the start of the
// literal or after a comma.
style_space_fields :: proc(content: string) -> string {
	out := strings.builder_make()
	start := true
	j := 0

	for j < len(content) {
		c := content[j]

		if end := style_literal_end(content, j, false); end > 0 {
			strings.write_string(&out, content[j:end])
			j = end
			start = false
			continue
		}

		if start && (c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			e := j

			for e < len(content) && style_is_word(content[e]) {
				e += 1
			}

			if e < len(content) && content[e] == '=' && (e + 1 >= len(content) || content[e + 1] != '=') {
				strings.write_string(&out, content[j:e])
				strings.write_string(&out, " = ")
				j = e + 1
				start = false
				continue
			}

			strings.write_string(&out, content[j:e])
			j = e
			start = false
			continue
		}

		strings.write_byte(&out, c)

		if c == ',' {
			start = true
		} else if !(start && style_is_space(c)) {
			start = false
		}

		j += 1
	}

	return strings.to_string(out)
}

style_space_part :: proc(part: string, comment: bool) -> string {
	out := strings.builder_make()
	j := 0

	for j < len(part) {
		if end := style_literal_end(part, j, comment); end > 0 {
			strings.write_string(&out, part[j:end])
			j = end
			continue
		}

		if part[j] != '{' {
			strings.write_byte(&out, part[j])
			j += 1
			continue
		}

		// The next brace outside literals: a } closes an innermost pair.
		k := j + 1

		for k < len(part) && part[k] != '{' && part[k] != '}' {
			if end := style_literal_end(part, k, comment); end > 0 {
				k = end
			} else {
				k += 1
			}
		}

		if k < len(part) && part[k] == '}' && k > j + 1 && !style_is_space(part[j + 1]) && !style_is_space(part[k - 1]) {
			content := part[j + 1:k]

			if !comment {
				content = style_space_fields(content)
			}

			strings.write_string(&out, "{ ")
			strings.write_string(&out, content)
			strings.write_string(&out, " }")
			j = k + 1
			continue
		}

		strings.write_byte(&out, '{')
		j += 1
	}

	return strings.to_string(out)
}

style_braces :: proc(lines: []string, root: bool, findings: ^[dynamic]Style_Finding) -> []string {
	protected := style_protected(lines)
	out := make([]string, len(lines))

	for line, i in lines {
		out[i] = line

		if protected[i] {
			continue
		}

		code, comment := style_code(line)
		declaration := root && line != "" && line[0] != '\t' && line[0] != ' '

		if !declaration {
			code = style_space_part(code, false)
		}

		spaced := strings.concatenate({code, style_space_part(comment, true)})

		if spaced != line {
			out[i] = spaced

			if findings != nil {
				append(findings, Style_Finding{ i + 1, STYLE_RULE_BRACES })
			}
		}
	}

	return out
}

// ---------------------------------------------------------------- blank lines

style_closer :: proc(s: string) -> bool {
	if s == "" || (s[0] != '}' && s[0] != ')' && s[0] != ']') {
		return false
	}

	for c in s[1:] {
		if !strings.contains_rune(",)]};", c) {
			return false
		}
	}

	return true
}

style_case :: proc(s: string) -> bool {
	return strings.has_prefix(s, "case ") || strings.has_prefix(s, "case:")
}

// A one-line := declaration.
style_declaration :: proc(code: string) -> bool {
	for word in ([]string{ "if", "for", "switch", "when", "case", "defer", "return", "else" }) {
		if style_starts_word(code, word) {
			return false
		}
	}

	k := 0

	for k < len(code) {
		c := code[k]

		if !(style_is_word(c) || style_is_space(c) || strings.contains_rune(".,[]^&*()", rune(c))) {
			break
		}

		k += 1
	}

	if k == 0 || !strings.has_prefix(code[k:], ":=") {
		return false
	}

	return !(strings.has_suffix(code, "{") || strings.has_suffix(code, "(") || strings.has_suffix(code, ",") || strings.has_suffix(code, "["))
}

style_step :: proc(s: string) -> bool {
	for word in ([]string{ "if", "for", "switch", "return" }) {
		if style_starts_word(s, word) {
			return true
		}
	}

	return false
}

// A single-line if whose body is one return, break or continue.
style_guard_line :: proc(code: string) -> bool {
	if !style_starts_word(code, "if") || !strings.has_suffix(code, "}") {
		return false
	}

	open := strings.last_index_byte(code, '{')

	if open < 2 || strings.contains_rune(code[open + 1:len(code) - 1], '}') {
		return false
	}

	rest := code[open + 1:]

	return strings.has_prefix(rest, " ") && style_jump(rest[1:])
}

style_blank_lines :: proc(lines: []string, findings: ^[dynamic]Style_Finding) -> []string {
	all_protected := style_protected(lines)
	kept: [dynamic]string
	kept_protected: [dynamic]bool
	kept_line: [dynamic]int

	for line, i in lines {
		if !all_protected[i] && strings.trim_space(line) == "" && len(kept) > 0 && !kept_protected[len(kept) - 1] {
			previous := kept[len(kept) - 1]

			if strings.trim_space(previous) == "" {
				append(findings, Style_Finding{ i + 1, STYLE_RULE_DOUBLED })
				continue
			}

			code, _ := style_code(previous)

			if strings.has_suffix(strings.trim_right_space(code), "{") && !strings.has_prefix(strings.trim_space(previous), "//") {
				append(findings, Style_Finding{ i + 1, STYLE_RULE_AFTER_OPEN })
				continue
			}
		}

		append(&kept, line)
		append(&kept_protected, all_protected[i])
		append(&kept_line, i + 1)
	}

	body: [dynamic]string
	protected: [dynamic]bool
	origin: [dynamic]int

	for line, i in kept {
		if !kept_protected[i] && strings.trim_space(line) == "" && i + 1 < len(kept) && !kept_protected[i + 1] {
			next := strings.trim_space(kept[i + 1])

			if style_closer(next) {
				append(findings, Style_Finding{ kept_line[i], STYLE_RULE_BEFORE_CLOSE })
				continue
			}

			if style_case(next) {
				append(findings, Style_Finding{ kept_line[i], STYLE_RULE_BEFORE_CASE })
				continue
			}
		}

		append(&body, line)
		append(&protected, kept_protected[i])
		append(&origin, kept_line[i])
	}

	out: [dynamic]string

	for line, i in body {
		append(&out, line)

		if i + 1 >= len(body) || protected[i] || protected[i + 1] {
			continue
		}

		p := strings.trim_space(line)
		next_line := body[i + 1]
		next := strings.trim_space(next_line)

		if p == "" || next == "" || style_closer(next) || style_case(next) {
			continue
		}

		line_indent := style_indent(line)
		next_indent := style_indent(next_line)
		same :=
			line_indent == next_indent &&
			!strings.has_prefix(line[len(line_indent):], " ") &&
			!strings.has_prefix(next_line[len(next_indent):], " ")
		code, _ := style_code(p)
		code = strings.trim_space(code)
		comment := strings.has_prefix(p, "//")
		next_code, _ := style_code(next)
		next_code = strings.trim_space(next_code)
		rule := ""

		switch {
		case p == "}":
			rule = STYLE_RULE_AFTER_CLOSE
		case same && !comment && style_declaration(code) && style_step(next):
			rule = STYLE_RULE_AFTER_DECL
		case !comment && style_guard_line(code) && !style_single_if(next_code) && len(next_indent) <= len(line_indent):
			rule = STYLE_RULE_AFTER_GUARD
		}

		if rule != "" {
			append(findings, Style_Finding{ origin[i], rule })
			append(&out, "")
		}
	}

	return out[:]
}
