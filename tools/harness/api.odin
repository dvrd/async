package main

import "core:fmt"
import "core:os"
import "core:slice"
import "core:strings"

// The public root API: every top-level declaration of src/*.odin that is not
// @(private), which a consumer names through shared:async alone. Two checks
// guard it in every test run:
//
// - root_names_valid: a public root declaration (a procedure signature, a
//   struct field, a union variant, a constant's value) may use a capsule's
//   type pkg.Name only when the root aliases it (X :: pkg.Name), so a consumer
//   can name everything a root signature hands it. Fields whose name starts
//   with _ are skipped: they are internal by convention. An alias's struct
//   fields are not followed: they are reached by implicit selectors, so they
//   need no root name. The variants of an aliased union are followed, nested
//   unions included: a type switch must name each variant, so for
//   X :: pkg.Name with a union Name, every variant of Name that a capsule
//   declares needs a root alias too.
// - api_snapshot_valid: the public names, each with its kind and the first
//   line of its declaration, match the committed api/async.txt, so a change to
//   the public API is a visible diff. task api:update rewrites the file.
//
// Only top-level declarations at column 0 count: a declaration inside a
// top-level when block is not listed.

API_SNAPSHOT :: "api/async.txt"
API_SNAPSHOT_HEADER :: "# The public names of shared:async (src/*.odin): name, kind, first line.\n# task test fails when it differs from the tree; task api:update rewrites it.\n"

Root_Declaration :: struct {
	name, kind, first, file: string,
	// The part a caller sees: a procedure's signature, a type's body or a
	// constant's value. Empty for an alias.
	visible:                 string,
	private:                 bool,
}

Root_Use :: struct {
	file, declaration, package_name, key: string,
}

Root_API :: struct {
	declarations: [dynamic]Root_Declaration,
	uses:         [dynamic]Root_Use,
	// Capsule path "." name -> the root alias that names it.
	aliases:      map[string]string,
}

api_ident_byte :: proc(c: u8) -> bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// api_clean blanks comments, and string and rune literals when blank_strings
// is set, keeping every newline so offsets and lines stay aligned.
api_clean :: proc(source: string, blank_strings: bool) -> string {
	out := transmute([]u8)strings.clone(source)
	n := len(out)
	i := 0

	for i < n {
		c := out[i]

		if c == '/' && i + 1 < n && out[i + 1] == '/' {
			for i < n && out[i] != '\n' {
				out[i] = ' '
				i += 1
			}
		} else if c == '/' && i + 1 < n && out[i + 1] == '*' {
			depth := 0

			for i < n {
				if out[i] == '/' && i + 1 < n && out[i + 1] == '*' {
					depth += 1
					out[i], out[i + 1] = ' ', ' '
					i += 2
				} else if out[i] == '*' && i + 1 < n && out[i + 1] == '/' {
					depth -= 1
					out[i], out[i + 1] = ' ', ' '
					i += 2

					if depth == 0 {
						break
					}
				} else {
					if out[i] != '\n' {
						out[i] = ' '
					}

					i += 1
				}
			}
		} else if c == '"' || c == '\'' || c == '`' {
			i += 1

			for i < n && out[i] != c {
				if c != '`' && out[i] == '\\' && i + 1 < n {
					if blank_strings {
						out[i] = ' '

						if out[i + 1] != '\n' {
							out[i + 1] = ' '
						}
					}

					i += 2
					continue
				}

				if blank_strings && out[i] != '\n' {
					out[i] = ' '
				}

				i += 1
			}

			i += 1
		} else {
			i += 1
		}
	}

	return string(out)
}

// api_extent returns where the visible part of a declaration that starts at
// from ends, and where the whole declaration ends: after a procedure's body,
// after a type's closing brace, or at the first newline outside brackets.
api_extent :: proc(text: string, from: int, procedure: bool) -> (visible, end: int) {
	round, square, curly := 0, 0, 0

	for i := from; i < len(text); i += 1 {
		switch text[i] {
		case '(':
			round += 1
		case ')':
			round -= 1
		case '[':
			square += 1
		case ']':
			square -= 1
		case '{':
			if procedure && round == 0 && square == 0 && curly == 0 {
				depth := 0

				for j := i; j < len(text); j += 1 {
					if text[j] == '{' {
						depth += 1
					} else if text[j] == '}' {
						depth -= 1

						if depth == 0 {
							return i, j
						}
					}
				}

				return i, len(text)
			}

			curly += 1
		case '}':
			curly -= 1
		case '-':
			if procedure && round == 0 && curly == 0 && strings.has_prefix(text[i:], "---") {
				return i, i + 3
			}
		case '\n':
			if round == 0 && square == 0 && curly == 0 {
				return i, i
			}
		}
	}

	return len(text), len(text)
}

// api_word reports whether text starts with word as a whole identifier.
api_word :: proc(text, word: string) -> bool {
	return strings.has_prefix(text, word) && (len(text) == len(word) || !api_ident_byte(text[len(word)]))
}

// api_kind classifies a declaration by the text after its :: or :.
api_kind :: proc(value: string, variable: bool) -> (kind: string, procedure: bool) {
	if variable {
		return "var", false
	}

	rest := strings.trim_left(value, " \t")
	directive := ""

	for strings.has_prefix(rest, "#") {
		word := 1

		for word < len(rest) && api_ident_byte(rest[word]) {
			word += 1
		}

		directive = rest[:word]
		rest = strings.trim_left(rest[word:], " \t")
	}

	switch {
	case api_word(rest, "proc"):
		if strings.has_prefix(strings.trim_left(rest[4:], " \t"), "{") {
			return "proc", false // a procedure group
		}

		return "type" if directive == "#type" else "proc", true
	case api_word(rest, "struct"):
		return "struct", false
	case api_word(rest, "union"):
		return "union", false
	case api_word(rest, "enum"):
		return "enum", false
	case api_word(rest, "bit_field"):
		return "bit_field", false
	case api_word(rest, "distinct"), api_word(rest, "bit_set"), api_word(rest, "matrix"), api_word(rest, "map"), strings.has_prefix(rest, "["), strings.has_prefix(rest, "^"):
		return "type", false
	}

	line := rest

	if newline := strings.index_byte(line, '\n'); newline >= 0 {
		line = line[:newline]
	}

	line = strings.trim_right(line, " \t\r")

	if _, _, qualified := api_qualified(line); qualified || api_identifier(line) {
		return "alias", false
	}

	return "const", false
}

api_identifier :: proc(text: string) -> bool {
	if text == "" || (text[0] >= '0' && text[0] <= '9') {
		return false
	}

	for i in 0 ..< len(text) {
		if !api_ident_byte(text[i]) {
			return false
		}
	}

	return true
}

// api_qualified splits an alias target pkg.Name.
api_qualified :: proc(text: string) -> (pkg, name: string, ok: bool) {
	dot := strings.index_byte(text, '.')

	if dot < 0 || !api_identifier(text[:dot]) || !api_identifier(text[dot + 1:]) {
		return "", "", false
	}

	return text[:dot], text[dot + 1:], true
}

// api_capsule_path returns the capsule an import selects, or false for core:,
// base:, vendor: and other libraries.
api_capsule_path :: proc(path: string) -> (string, bool) {
	prefix :: "shared:" + LIBRARY + "/"

	if strings.has_prefix(path, prefix) {
		return path[len(prefix):], true
	}

	return path, !strings.contains_rune(path, ':')
}

// api_internal_field reports a line that declares a field or parameter whose
// name starts with _.
api_internal_field :: proc(line: string) -> bool {
	rest := strings.trim_left(line, " \t")

	if !strings.has_prefix(rest, "_") {
		return false
	}

	i := 0

	for i < len(rest) && api_ident_byte(rest[i]) {
		i += 1
	}

	rest = strings.trim_left(rest[i:], " \t")

	return strings.has_prefix(rest, ":") || strings.has_prefix(rest, ",")
}

// root_api_parse reads the top-level declarations of the root package.
root_api_parse :: proc(root: string) -> Root_API {
	api: Root_API
	source := join(root, "src")
	files, error := os.read_directory_by_path(source, -1, context.allocator)

	if error != nil {
		stop(2, "Cannot read %s", source)
	}

	defer os.file_info_slice_delete(files, context.allocator)

	for file in files {
		if file.type == .Directory || !strings.has_suffix(file.name, ".odin") || strings.has_suffix(file.name, "_test.odin") {
			continue
		}

		data, read_error := os.read_entire_file(file.fullpath, context.allocator)

		if read_error != nil {
			stop(2, "Cannot read %s", file.fullpath)
		}

		root_api_parse_file(&api, strings.clone(file.name), string(data))
	}

	return api
}

root_api_parse_file :: proc(api: ^Root_API, name, source: string) {
	code := api_clean(source, false)
	bare := api_clean(source, true)
	imports: map[string]string
	file_private := false

	remaining := code

	for line in strings.split_lines_iterator(&remaining) {
		if strings.has_prefix(line, "#+private") {
			file_private = true
		}

		if path, found := import_path(line); found {
			if capsule, ok := api_capsule_path(path); ok {
				rest := strings.trim_space(strings.trim_prefix(strings.trim_left(line, " \t"), "import"))
				local := capsule[strings.last_index_byte(capsule, '/') + 1:]

				if !strings.has_prefix(rest, "\"") {
					local = rest[:strings.index_any(rest, " \t")]
				}

				imports[local] = capsule
			}
		}
	}

	private := false
	p := 0

	for p < len(bare) {
		line_end := strings.index_byte(bare[p:], '\n')
		line_end = len(bare) if line_end < 0 else p + line_end
		line := bare[p:line_end]

		if strings.has_prefix(line, "@(") {
			private ||= strings.contains(line, "private")
			p = line_end + 1
			continue
		}

		length := 0

		for length < len(line) && api_ident_byte(line[length]) {
			length += 1
		}

		value := -1
		variable := false

		if length > 0 && !(line[0] >= '0' && line[0] <= '9') {
			k := length

			for k < len(line) && (line[k] == ' ' || line[k] == '\t') {
				k += 1
			}

			if k + 1 < len(line) && line[k] == ':' && line[k + 1] == ':' {
				value = k + 2
			} else if k < len(line) && line[k] == ':' {
				value, variable = k + 1, true
			}
		}

		if value < 0 || line[:length] == "package" || line[:length] == "import" {
			private = false
			_, end := api_extent(bare, p, false)
			next := strings.index_byte(bare[end:], '\n') if end < len(bare) else -1
			p = len(bare) if next < 0 else end + next + 1
			continue
		}

		start := p + value
		kind, procedure := api_kind(bare[start:], variable)
		visible, end := api_extent(bare, start, procedure)
		first := strings.trim_space(code[start:min(visible, line_end)])
		first = strings.trim_space(strings.trim_suffix(first, "{"))
		declaration := Root_Declaration {
			name    = strings.clone(line[:length]),
			kind    = kind,
			first   = strings.clone(first),
			file    = name,
			private = private || file_private,
		}

		target := strings.trim_space(bare[start:line_end])

		if kind == "alias" {
			if pkg, target_name, qualified := api_qualified(target); qualified && !declaration.private {
				if path, capsule := imports[pkg]; capsule {
					api.aliases[fmt.aprintf("%s.%s", path, target_name)] = declaration.name
				}
			}
		} else {
			declaration.visible = bare[start:visible]
		}

		if !declaration.private && declaration.visible != "" {
			text := declaration.visible

			for visible_line in strings.split_lines_iterator(&text) {
				if api_internal_field(visible_line) {
					continue
				}

				for i := 0; i < len(visible_line); i += 1 {
					if !api_ident_byte(visible_line[i]) || (i > 0 && (api_ident_byte(visible_line[i - 1]) || visible_line[i - 1] == '.')) {
						continue
					}

					j := i

					for j < len(visible_line) && api_ident_byte(visible_line[j]) {
						j += 1
					}

					if j + 1 < len(visible_line) && visible_line[j] == '.' && api_ident_byte(visible_line[j + 1]) {
						k := j + 1

						for k < len(visible_line) && api_ident_byte(visible_line[k]) {
							k += 1
						}

						if path, capsule := imports[visible_line[i:j]]; capsule {
							append(
								&api.uses,
								Root_Use {
									file = name,
									declaration = declaration.name,
									package_name = strings.clone(visible_line[i:j]),
									key = fmt.aprintf("%s.%s", path, visible_line[j + 1:k]),
								},
							)
						}

						i = k
					} else {
						i = j
					}
				}
			}
		}

		append(&api.declarations, declaration)
		private = false
		next := strings.index_byte(bare[end:], '\n') if end < len(bare) else -1
		p = len(bare) if next < 0 else end + next + 1
	}
}

// root_names_valid fails when a public root declaration uses a capsule type
// that the root does not alias.
root_names_valid :: proc(root: string) -> bool {
	api := root_api_parse(root)
	missing: map[string][dynamic]string
	names: map[string]string

	for use in api.uses {
		if use.key in api.aliases {
			continue
		}

		if use.key not_in missing {
			missing[use.key] = {}
			names[use.key] = fmt.aprintf("%s.%s", use.package_name, use.key[strings.last_index_byte(use.key, '.') + 1:])
		}

		user := fmt.aprintf("%s %s", use.file, use.declaration)
		users := missing[use.key]

		if !slice.contains(users[:], user) {
			append(&users, user)
			missing[use.key] = users
		}
	}

	keys: [dynamic]string
	defer delete(keys)

	for key in missing {
		append(&keys, key)
	}

	slice.sort(keys[:])

	for key in keys {
		fmt.eprintfln(
			"Root API uses %s, which has no root name (%s); alias it in src/async.odin",
			names[key],
			strings.join(missing[key][:], ", ", context.temp_allocator),
		)
	}

	variants_ok := root_union_variants_named(root, &api)
	signatures_ok := root_alias_signatures_named(root, &api)

	return len(keys) == 0 && variants_ok && signatures_ok
}

// api_declaration returns the text after `name ::` of a capsule's top-level
// declaration, up to the end of that source.
api_declaration :: proc(sources: []string, name: string) -> (rest: string, ok: bool) {
	needle := strings.concatenate({"\n", name, " ::"}, context.temp_allocator)

	for code in sources {
		if at := strings.index(code, needle); at >= 0 {
			return code[at + len(needle):], true
		}
	}

	return
}

// api_type_named reports whether a capsule names the type key (capsule.Name)
// through the root: the root aliases it, or it is a capsule alias of a type
// that the root names.
api_type_named :: proc(root: string, api: ^Root_API, key: string) -> bool {
	current := key

	for _ in 0 ..< 8 {
		if current in api.aliases {
			return true
		}

		dot := strings.last_index_byte(current, '.')
		sources, imports := api_capsule_source(root, current[:dot])
		rest, declared := api_declaration(sources[:], current[dot + 1:])

		if !declared {
			return false
		}

		line := strings.trim_space(rest[:max(strings.index_byte(rest, '\n'), 0)] if strings.contains_rune(rest, '\n') else rest)
		pkg, target, qualified := api_qualified(line)

		if !qualified {
			return false
		}

		path, capsule := imports[pkg]

		if !capsule {
			return false
		}

		current = fmt.aprintf("%s.%s", path, target)
	}

	return false
}

// root_alias_signatures_named fails for each capsule type that the signature
// of a procedure the root aliases (accept :: rt.accept) uses without a root
// name: the alias hands a consumer that signature as a root signature does.
root_alias_signatures_named :: proc(root: string, api: ^Root_API) -> bool {
	missing: [dynamic]string
	keys: [dynamic]string

	for key in api.aliases {
		append(&keys, key)
	}

	slice.sort(keys[:])

	for key in keys {
		dot := strings.last_index_byte(key, '.')
		capsule, name := key[:dot], key[dot + 1:]
		sources, imports := api_capsule_source(root, capsule)
		rest, declared := api_declaration(sources[:], name)

		if !declared {
			continue
		}

		if kind, procedure := api_kind(rest, false); kind != "proc" || !procedure {
			continue
		}

		visible, _ := api_extent(rest, 0, true)
		text := rest[:visible]

		for line in strings.split_lines_iterator(&text) {
			if api_internal_field(line) {
				continue
			}

			for i := 0; i < len(line); i += 1 {
				if !api_ident_byte(line[i]) || (i > 0 && (api_ident_byte(line[i - 1]) || line[i - 1] == '.')) {
					continue
				}

				j := i

				for j < len(line) && api_ident_byte(line[j]) {
					j += 1
				}

				used := ""

				if j + 1 < len(line) && line[j] == '.' && api_ident_byte(line[j + 1]) {
					k := j + 1

					for k < len(line) && api_ident_byte(line[k]) {
						k += 1
					}

					if path, capsule_import := imports[line[i:j]]; capsule_import {
						used = fmt.aprintf("%s.%s", path, line[j + 1:k])
					}

					j = k
				} else if !(line[i] >= '0' && line[i] <= '9') {
					if declaration, found := api_declaration(sources[:], line[i:j]); found {
						switch kind, _ := api_kind(declaration, false); kind {
						case "struct", "union", "enum", "bit_field", "type", "alias":
							used = fmt.aprintf("%s.%s", capsule, line[i:j])
						}
					}
				}

				i = j

				if used == "" || api_type_named(root, api, used) {
					continue
				}

				message := fmt.aprintf(
					"Root API aliases %s, whose signature uses %s, which has no root name; alias it in src/async.odin",
					api_short(key),
					api_short(used),
				)

				if !slice.contains(missing[:], message) {
					append(&missing, message)
				}
			}
		}
	}

	slice.sort(missing[:])

	for line in missing {
		fmt.eprintln(line)
	}

	return len(missing) == 0
}

// api_capsule_source returns the comment- and string-free source of every
// non-test file of a capsule, and the capsule paths its imports select.
api_capsule_source :: proc(root, capsule: string) -> (sources: [dynamic]string, imports: map[string]string) {
	directory := join(join(root, "src"), capsule)
	files, error := os.read_directory_by_path(directory, -1, context.allocator)

	if error != nil {
		return
	}

	for file in files {
		if file.type == .Directory || !strings.has_suffix(file.name, ".odin") || strings.has_suffix(file.name, "_test.odin") {
			continue
		}

		data, read_error := os.read_entire_file(file.fullpath, context.allocator)

		if read_error != nil {
			continue
		}

		code := api_clean(string(data), false)
		append(&sources, strings.concatenate({"\n", code}))
		remaining := code

		for line in strings.split_lines_iterator(&remaining) {
			path, found := import_path(line)

			if !found {
				continue
			}

			rest := strings.trim_space(strings.trim_prefix(strings.trim_left(line, " \t"), "import"))
			local := path[strings.last_index_byte(path, '/') + 1:]

			if !strings.has_prefix(rest, "\"") {
				local = rest[:strings.index_any(rest, " \t")]
			}

			prefix :: "shared:" + LIBRARY + "/"

			if strings.has_prefix(path, prefix) {
				imports[local] = path[len(prefix):]
			} else if !strings.contains_rune(path, ':') {
				imports[local] = join(capsule, path)
			}
		}
	}

	return
}

// api_declared reports whether a capsule's sources declare name at column 0.
api_declared :: proc(sources: []string, name: string) -> bool {
	needle := strings.concatenate({"\n", name, " ::"})

	for code in sources {
		if strings.contains(code, needle) {
			return true
		}
	}

	return false
}

// api_union_body returns the text between the braces of the union name.
api_union_body :: proc(sources: []string, name: string) -> (body: string, ok: bool) {
	needle := strings.concatenate({"\n", name, " :: union"})

	for code in sources {
		at := strings.index(code, needle)

		if at < 0 {
			continue
		}

		open := strings.index_byte(code[at:], '{')

		if open < 0 {
			continue
		}

		depth := 0

		for i := at + open; i < len(code); i += 1 {
			if code[i] == '{' {
				depth += 1
			} else if code[i] == '}' {
				depth -= 1

				if depth == 0 {
					return code[at + open + 1:i], true
				}
			}
		}
	}

	return
}

// api_short drops the directories of a capsule path: tls/api.Error -> api.Error.
api_short :: proc(key: string) -> string {
	return key[strings.last_index_byte(key, '/') + 1:]
}

// root_union_variants_named fails for each variant of a union that the root
// aliases and that has no root alias itself, following nested unions.
root_union_variants_named :: proc(root: string, api: ^Root_API) -> bool {
	missing: [dynamic]string
	keys: [dynamic]string

	for key in api.aliases {
		append(&keys, key)
	}

	slice.sort(keys[:])

	for key in keys {
		seen: map[string]bool
		pending: [dynamic]string
		append(&pending, key)

		for len(pending) > 0 {
			current := pop_front(&pending)

			if current in seen {
				continue
			}

			seen[current] = true
			dot := strings.last_index_byte(current, '.')
			capsule, name := current[:dot], current[dot + 1:]
			sources, imports := api_capsule_source(root, capsule)
			body, is_union := api_union_body(sources[:], name)

			if !is_union {
				continue
			}

			depth := 0
			start := 0

			for i := 0; i <= len(body); i += 1 {
				if i < len(body) {
					switch body[i] {
					case '(', '[', '{':
						depth += 1
						continue
					case ')', ']', '}':
						depth -= 1
						continue
					case ',', '\n':
						if depth > 0 {
							continue
						}
					case:
						continue
					}
				}

				item := strings.trim_space(body[start:i])
				start = i + 1

				for strings.has_prefix(item, "^") {
					item = strings.trim_space(item[1:])
				}

				if strings.has_prefix(item, "#") {
					if space := strings.index_byte(item, ' '); space >= 0 {
						item = strings.trim_space(item[space:])
					}
				}

				variant := ""

				if pkg, variant_name, qualified := api_qualified(item); qualified {
					if path, capsule_import := imports[pkg]; capsule_import {
						variant = fmt.aprintf("%s.%s", path, variant_name)
					}
				} else if api_identifier(item) && api_declared(sources[:], item) {
					variant = fmt.aprintf("%s.%s", capsule, item)
				}

				if variant == "" {
					continue
				}

				if variant not_in api.aliases {
					line := fmt.aprintf(
						"Root API aliases %s, whose variant %s has no root name; alias it in src/async.odin",
						api_short(key),
						api_short(variant),
					)

					if !slice.contains(missing[:], line) {
						append(&missing, line)
					}
				}

				append(&pending, variant)
			}
		}
	}

	slice.sort(missing[:])

	for line in missing {
		fmt.eprintln(line)
	}

	return len(missing) == 0
}


// api_snapshot renders the public root names, sorted, one per line.
api_snapshot :: proc(root: string) -> string {
	api := root_api_parse(root)
	lines: [dynamic]string

	for declaration in api.declarations {
		if !declaration.private {
			append(&lines, fmt.aprintf("%s\t%s\t%s", declaration.name, declaration.kind, declaration.first))
		}
	}

	slice.sort(lines[:])
	builder := strings.builder_make()
	strings.write_string(&builder, API_SNAPSHOT_HEADER)

	for line in lines {
		strings.write_string(&builder, line)
		strings.write_byte(&builder, '\n')
	}

	return strings.to_string(builder)
}

// api_snapshot_valid compares the tree with the committed snapshot and lists
// the lines that differ.
api_snapshot_valid :: proc(root: string) -> bool {
	current := api_snapshot(root)
	data, error := os.read_entire_file(join(root, API_SNAPSHOT), context.allocator)

	if error != nil {
		fmt.eprintfln("No %s: run task api:update and commit it", API_SNAPSHOT)
		return false
	}

	recorded := string(data)

	if recorded == current {
		return true
	}

	fmt.eprintfln("The public root API differs from %s; if the change is intended, run task api:update and commit it:", API_SNAPSHOT)
	old_lines := strings.split_lines(recorded)
	new_lines := strings.split_lines(current)

	for line in old_lines {
		if line != "" && !slice.contains(new_lines, line) {
			fmt.eprintfln("- %s", line)
		}
	}

	for line in new_lines {
		if line != "" && !slice.contains(old_lines, line) {
			fmt.eprintfln("+ %s", line)
		}
	}

	return false
}

// api_update_main rewrites the snapshot from the tree.
api_update_main :: proc() {
	root := option("--root", ROOT)
	path := join(root, API_SNAPSHOT)
	made := os.make_directory_all(join(root, "api"))
	require(made == nil || made == .Exist, "api directory")
	require(os.write_entire_file(path, transmute([]u8)api_snapshot(root)) == nil, "api snapshot write")
	fmt.printfln("Wrote %s", path)
}
