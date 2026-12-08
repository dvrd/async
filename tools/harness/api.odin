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
// - api_snapshot_valid: the public names and what each freezes match the
//   committed api/async.txt, so a change to the public API is a visible diff.
//   Each line is tier, key, kind and detail, tab-separated: a procedure's full
//   signature, a type's header and then one line per non-_ field, enum member,
//   union variant or group member in source order, a constant's type (not its
//   value), and for an alias to a capsule its target's declaration one level
//   deep. Texts are normalised: whitespace outside literals collapses and
//   trailing commas go. task api:update rewrites the file.
// - api_stable_names_valid: api/stable-names.txt, the stable tier (the names
//   v1 promises), is sorted and lists public root names only, and a stable
//   line names no internal root name. A name it lists makes all its lines
//   stable; "opaque Name" makes its header, alias and target lines stable and
//   its fields, members, variants and procedures internal. Every other line is
//   internal. The snapshot writes the stable lines first.
//
// A third check guards the error pattern, not the API:
//
// - zero_none_valid: an enum declared in src that is a variant of a union
//   #shared_nil starts with None, because in such a union the zero value of a
//   variant compares equal to nil, so a first member that is a failure would
//   read as success. ZERO_EXCEPTIONS lists the enums that may start with
//   another member, each with its reason.
//
// Only top-level declarations at column 0 count: a declaration inside a
// top-level when block is not listed.

API_SNAPSHOT :: "api/async.txt"
API_SNAPSHOT_HEADER :: "# The public names of shared:async (src/*.odin): tier, key, kind, detail. api/stable-names.txt chooses the stable tier.\n# task test fails when it differs from the tree; task api:update rewrites it (never api/stable-names.txt).\n"
API_STABLE_NAMES :: "api/stable-names.txt"

Root_Declaration :: struct {
	name, kind, file: string,
	// The part a caller sees: a procedure's signature, a type's body or a
	// constant's value. Empty for an alias.
	visible:          string,
	// visible with comments blanked and literals intact, for the snapshot.
	code_text:        string,
	// An alias's target as written, and the capsule path its package selects
	// (empty when it is not a capsule of this library).
	target, capsule:  string,
	// The capsule paths that the declaration's file imports, by local name.
	imports:          map[string]string,
	private:          bool,
}

// Api_Line is one line of the snapshot with what its detail's names resolve
// through: capsule is the capsule of an alias's target (empty for a line of
// the root declaration itself) and imports are the capsule paths that the
// line's source file imports.
Api_Line :: struct {
	key, kind, detail: string,
	declaration:       string,
	capsule:           string,
	imports:           map[string]string,
	stable:            bool,
}

Stable_Name :: struct {
	name:   string,
	opaque: bool,
	line:   int,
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
			return "group", false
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

// api_read_directory lists directory in name order. A name that several
// platform files define resolves to the same file on every file system.
api_read_directory :: proc(directory: string) -> ([]os.File_Info, os.Error) {
	files, error := os.read_directory_by_path(directory, -1, context.allocator)
	slice.sort_by(files, proc(a, b: os.File_Info) -> bool { return a.name < b.name })

	return files, error
}

// root_api_parse reads the top-level declarations of the root package.
root_api_parse :: proc(root: string) -> Root_API {
	api: Root_API
	source := join(root, "src")
	files, error := api_read_directory(source)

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
		declaration := Root_Declaration {
			name    = strings.clone(line[:length]),
			kind    = kind,
			file    = name,
			imports = imports,
			private = private || file_private,
		}

		target := strings.trim_space(bare[start:line_end])

		if kind == "alias" {
			declaration.target = strings.clone(target)

			if pkg, target_name, qualified := api_qualified(target); qualified {
				if path, capsule := imports[pkg]; capsule {
					declaration.capsule = path

					if !declaration.private {
						api.aliases[fmt.aprintf("%s.%s", path, target_name)] = declaration.name
					}
				}
			}
		} else {
			declaration.visible = bare[start:visible]
			declaration.code_text = code[start:visible]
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
	files, error := api_read_directory(directory)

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


// api_literal_end returns the index just past the string, raw string or rune
// literal that starts at text[from].
api_literal_end :: proc(text: string, from: int) -> int {
	quote := text[from]
	i := from + 1

	for i < len(text) && text[i] != quote {
		if quote != '`' && text[i] == '\\' {
			i += 1
		}

		i += 1
	}

	return min(i + 1, len(text))
}

// api_normalize collapses the whitespace of a declaration's text outside its
// literals, drops it inside brackets and before commas, and drops trailing
// commas, so a layout change is not an API change.
api_normalize :: proc(text: string) -> string {
	builder := strings.builder_make()
	space := false
	i := 0

	for i < len(text) {
		c := text[i]

		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			space = true
			i += 1
			continue
		}

		written := strings.to_string(builder)
		last := written[len(written) - 1] if len(written) > 0 else 0

		if (c == ')' || c == '}') && last == ',' {
			strings.pop_byte(&builder)
			written = strings.to_string(builder)
			last = written[len(written) - 1] if len(written) > 0 else 0
		}

		if space && len(written) > 0 && strings.index_byte("([{", last) < 0 && strings.index_byte(")]},", c) < 0 {
			strings.write_byte(&builder, ' ')
		}

		space = false

		if c == '"' || c == '\'' || c == '`' {
			end := api_literal_end(text, i)
			strings.write_string(&builder, text[i:end])
			i = end
			continue
		}

		strings.write_byte(&builder, c)
		i += 1
	}

	return strings.to_string(builder)
}

// api_depth_index returns the first c in text outside brackets and literals,
// or -1.
api_depth_index :: proc(text: string, c: u8) -> int {
	bare := api_clean(text, true)
	depth := 0

	for i in 0 ..< len(bare) {
		switch bare[i] {
		case '(', '[', '{':
			if bare[i] == c && depth == 0 {
				return i
			}

			depth += 1
		case ')', ']', '}':
			depth -= 1
		case:
			if bare[i] == c && depth == 0 {
				return i
			}
		}
	}

	return -1
}

// api_body splits a type's text at its first { outside brackets: the header
// before it and the body between it and its matching }.
api_body :: proc(text: string) -> (head, body: string) {
	bare := api_clean(text, true)
	depth := 0
	open := -1

	for i in 0 ..< len(bare) {
		switch bare[i] {
		case '(', '[', '{':
			if bare[i] == '{' && depth == 0 && open < 0 {
				open = i
			}

			depth += 1
		case ')', ']', '}':
			depth -= 1

			if depth == 0 && open >= 0 {
				return text[:open], text[open + 1:i]
			}
		}
	}

	return text, ""
}

// api_items splits a body at the commas and newlines outside brackets and
// literals, and normalises each non-empty item.
api_items :: proc(body: string) -> []string {
	bare := api_clean(body, true)
	items: [dynamic]string
	depth, start := 0, 0

	for i := 0; i <= len(bare); i += 1 {
		if i < len(bare) {
			switch bare[i] {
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

		item := api_normalize(body[start:i])
		start = i + 1

		if item != "" {
			append(&items, item)
		}
	}

	return items[:]
}

// api_name_end returns where the name (an identifier, or up to most_dots + 1
// identifiers joined by dots) that starts at text[from] ends, and its dots.
api_name_end :: proc(text: string, from, most_dots: int) -> (end, dots: int) {
	end = from

	for end < len(text) && api_ident_byte(text[end]) {
		end += 1
	}

	for dots < most_dots && end + 1 < len(text) && text[end] == '.' && api_ident_byte(text[end + 1]) && !(text[end + 1] >= '0' && text[end + 1] <= '9') {
		end += 1
		dots += 1

		for end < len(text) && api_ident_byte(text[end]) {
			end += 1
		}
	}

	return
}

API_CONST_BUILTINS :: [?]string{"size_of", "align_of", "offset_of", "len", "cap", "min", "max", "abs"}

// api_const_type returns the type a constant's value gives it, without its
// value, so tuning a default is not an API change.
api_const_type :: proc(value: string) -> string {
	v := api_normalize(value)
	bare := api_clean(v, true)

	switch {
	case v == "":
		return "-"
	case v[0] == '"' || v[0] == '`':
		return "untyped string"
	case v[0] == '\'':
		return "untyped rune"
	case v == "true" || v == "false":
		return "untyped boolean"
	}

	if strings.has_suffix(v, "}") {
		if head, _ := api_body(v); strings.trim_space(head) != "" {
			return strings.trim_space(head)
		}
	}

	if api_ident_byte(v[0]) && !(v[0] >= '0' && v[0] <= '9') {
		end, dots := api_name_end(v, 0, 2)
		call := dots <= 1 && end < len(v) && v[end] == '('
		builtins := API_CONST_BUILTINS

		if call && !slice.contains(builtins[:], v[:end]) && api_close(bare, end) == len(v) - 1 {
			return v[:end]
		}

		if dots == 2 && end == len(v) {
			return v[:strings.last_index_byte(v, '.')]
		}
	}

	float := false

	for i := 0; i < len(bare); i += 1 {
		c := bare[i]

		if !api_ident_byte(c) || (i > 0 && (api_ident_byte(bare[i - 1]) || bare[i - 1] == '.')) {
			continue
		}

		if c >= '0' && c <= '9' {
			radix := i + 1 < len(bare) && c == '0' && strings.index_byte("xbozh", bare[i + 1]) >= 0
			j := i

			for j < len(bare) {
				if api_ident_byte(bare[j]) {
					float ||= !radix && (bare[j] == 'e' || bare[j] == 'E')
					j += 1
				} else if bare[j] == '.' && j + 1 < len(bare) && bare[j + 1] >= '0' && bare[j + 1] <= '9' {
					float ||= !radix
					j += 1
				} else if (bare[j] == '+' || bare[j] == '-') && !radix && (bare[j - 1] == 'e' || bare[j - 1] == 'E') {
					j += 1
				} else {
					break
				}
			}

			i = j - 1
			continue
		}

		end, _ := api_name_end(bare, i, 1)

		return fmt.aprintf("type_of(%s)", v[i:end])
	}

	return "untyped float" if float else "untyped integer"
}

// api_close returns the index of the bracket that closes the one at text[open].
api_close :: proc(text: string, open: int) -> int {
	depth := 0

	for i in open ..< len(text) {
		switch text[i] {
		case '(', '[', '{':
			depth += 1
		case ')', ']', '}':
			depth -= 1

			if depth == 0 {
				return i
			}
		}
	}

	return -1
}

api_line :: proc(origin: Api_Line, key, kind, detail: string) -> Api_Line {
	line := origin
	line.key, line.kind, line.detail = key, kind, detail if detail != "" else "-"

	return line
}

// api_render_value appends the lines of a declaration's value: its header,
// then its members in source order. A line from a capsule (an alias's target)
// writes its header as a target line.
api_render_value :: proc(lines: ^[dynamic]Api_Line, origin: Api_Line, key, kind, text: string) {
	target := origin.capsule != ""
	header := "target" if target else kind

	switch kind {
	case "group":
		append(lines, api_line(origin, key, header, "group" if target else "proc"))
		_, body := api_body(text)

		for item in api_items(body) {
			append(lines, api_line(origin, key, "procedure", item))
		}
	case "union":
		head, body := api_body(text)
		append(lines, api_line(origin, key, header, api_normalize(head)))

		for item in api_items(body) {
			append(lines, api_line(origin, key, "variant", item))
		}
	case "enum":
		head, body := api_body(text)
		append(lines, api_line(origin, key, header, api_normalize(head)))

		for item in api_items(body) {
			name, value := item, "-"

			if equals := api_depth_index(item, '='); equals >= 0 {
				name = strings.trim_space(item[:equals])
				value = fmt.aprintf("= %s", strings.trim_space(item[equals + 1:]))
			}

			append(lines, api_line(origin, fmt.aprintf("%s.%s", key, name), "member", value))
		}
	case "struct", "bit_field":
		head, body := api_body(text)
		append(lines, api_line(origin, key, header, api_normalize(head)))
		names: [dynamic]string

		for item in api_items(body) {
			colon := api_depth_index(item, ':')

			if colon < 0 {
				append(&names, item)
				continue
			}

			field := strings.trim_space(item[:colon])
			prefix := ""

			for marker in ([]string{"using ", "#subtype "}) {
				if strings.has_prefix(field, marker) {
					prefix = marker
					field = strings.trim_space(field[len(marker):])
				}
			}

			append(&names, field)
			type := strings.concatenate({prefix, strings.trim_space(item[colon + 1:])})

			for name in names {
				if !strings.has_prefix(name, "_") {
					append(lines, api_line(origin, fmt.aprintf("%s.%s", key, name), "field", type))
				}
			}

			clear(&names)
		}
	case "alias":
		written := api_normalize(text)
		append(lines, api_line(origin, key, header, fmt.aprintf("alias %s", written) if target else written))
	case "const":
		append(lines, api_line(origin, key, header, api_const_type(text)))
	case:
		append(lines, api_line(origin, key, header, api_normalize(text)))
	}
}

// api_target_declaration is api_declaration that also finds a declaration
// whose :: is aligned with more spaces or tabs (NAME    :: 1024).
api_target_declaration :: proc(sources: []string, name: string) -> (rest: string, ok: bool) {
	needle := strings.concatenate({"\n", name}, context.temp_allocator)

	for code in sources {
		from := 0

		for at := strings.index(code, needle); at >= 0; at = strings.index(code[from:], needle) {
			i := from + at + len(needle)

			for i < len(code) && (code[i] == ' ' || code[i] == '\t') {
				i += 1
			}

			if strings.has_prefix(code[i:], "::") {
				return code[i + 2:], true
			}

			from += at + 1
		}
	}

	return
}

// api_render returns the snapshot lines of one public root declaration in
// order: its header and members, or for an alias the alias line and, when it
// names a capsule declaration, that declaration as its target.
api_render :: proc(root: string, declaration: Root_Declaration) -> []Api_Line {
	lines: [dynamic]Api_Line
	name := declaration.name
	origin := Api_Line {
		declaration = name,
		imports     = declaration.imports,
	}

	switch declaration.kind {
	case "var":
		text := api_normalize(declaration.code_text)
		detail := text

		if strings.has_prefix(text, "=") {
			detail = api_const_type(text[1:])
		} else if equals := api_depth_index(text, '='); equals >= 0 {
			detail = strings.trim_space(text[:equals])
		}

		append(&lines, api_line(origin, name, "var", detail))
	case "alias":
		append(&lines, api_line(origin, name, "alias", declaration.target))

		if declaration.capsule == "" {
			break
		}

		_, target_name, _ := api_qualified(declaration.target)
		sources, imports := api_capsule_source(root, declaration.capsule)
		target := origin
		target.capsule, target.imports = declaration.capsule, imports
		rest, declared := api_target_declaration(sources[:], target_name)

		if !declared {
			append(&lines, api_line(target, name, "target", "unresolved"))
			break
		}

		kind, procedure := api_kind(rest, false)
		visible, _ := api_extent(api_clean(rest, true), 0, procedure)
		api_render_value(&lines, target, name, kind, rest[:visible])
	case:
		api_render_value(&lines, origin, name, declaration.kind, declaration.code_text)
	}

	return lines[:]
}

// api_stable_names_parse reads the stable tier's list: one "Name" or
// "opaque Name" per line, sorted by name and unique; # starts a comment line.
api_stable_names_parse :: proc(text: string) -> (entries: [dynamic]Stable_Name, problems: [dynamic]string) {
	remaining := text
	number := 0
	previous := ""

	for raw in strings.split_lines_iterator(&remaining) {
		number += 1
		line := strings.trim_space(raw)

		if line == "" || strings.has_prefix(line, "#") {
			continue
		}

		entry := Stable_Name {
			name = line,
			line = number,
		}

		if strings.has_prefix(line, "opaque ") {
			entry.name, entry.opaque = line[len("opaque "):], true
		}

		if !api_identifier(entry.name) {
			append(&problems, fmt.aprintf("%s:%d: expected \"Name\" or \"opaque Name\"", API_STABLE_NAMES, number))
			continue
		}

		if entry.name == previous {
			append(&problems, fmt.aprintf("%s:%d: %s is listed twice", API_STABLE_NAMES, number, entry.name))
		} else if entry.name < previous {
			append(&problems, fmt.aprintf("%s:%d: %s is out of order (sorted by name, byte order)", API_STABLE_NAMES, number, entry.name))
		}

		previous = entry.name
		append(&entries, entry)
	}

	return
}

// api_stable_names_read parses the committed list; a missing file is an
// empty list and a problem.
api_stable_names_read :: proc(root: string) -> (entries: [dynamic]Stable_Name, problems: [dynamic]string) {
	data, error := os.read_entire_file(join(root, API_STABLE_NAMES), context.allocator)

	if error != nil {
		append(&problems, fmt.aprintf("No %s: it lists the stable root names; create it and commit it", API_STABLE_NAMES))
		return
	}

	return api_stable_names_parse(string(data))
}

// api_snapshot_lines renders the public root declarations sorted by name, each
// followed by its members in source order, marks each line's tier and puts
// the stable lines first.
api_snapshot_lines :: proc(root: string, api: ^Root_API, entries: []Stable_Name) -> []Api_Line {
	public: [dynamic]Root_Declaration
	listed: map[string]bool

	for entry in entries {
		listed[entry.name] = entry.opaque
	}

	for declaration in api.declarations {
		if !declaration.private {
			append(&public, declaration)
		}
	}

	slice.sort_by(public[:], proc(a, b: Root_Declaration) -> bool {
		return a.name < b.name
	})
	stable, internal: [dynamic]Api_Line

	for declaration in public {
		opaque, found := listed[declaration.name]

		for line in api_render(root, declaration) {
			line := line

			switch line.kind {
			case "field", "member", "variant", "procedure":
				line.stable = found && !opaque
			case:
				line.stable = found
			}

			append(&stable if line.stable else &internal, line)
		}
	}

	append(&stable, ..internal[:])

	return stable[:]
}

api_line_text :: proc(line: Api_Line) -> string {
	return fmt.aprintf("%s\t%s\t%s\t%s", "stable" if line.stable else "internal", line.key, line.kind, line.detail)
}

// api_snapshot renders the snapshot file: its header, the stable lines, then
// the internal lines.
api_snapshot :: proc(root: string) -> string {
	api := root_api_parse(root)
	entries, _ := api_stable_names_read(root)
	builder := strings.builder_make()
	strings.write_string(&builder, API_SNAPSHOT_HEADER)

	for line in api_snapshot_lines(root, &api, entries[:]) {
		strings.write_string(&builder, api_line_text(line))
		strings.write_byte(&builder, '\n')
	}

	return strings.to_string(builder)
}

// api_declared_name reports whether the identifier at text[start:end] names a
// parameter or field: it is followed by :, or it starts a list of names
// (read, write: bool) that ends in :.
api_declared_name :: proc(text: string, start, end: int) -> bool {
	before := start - 1

	for before >= 0 && text[before] == ' ' {
		before -= 1
	}

	starts_item := before < 0 || strings.index_byte("(,{", text[before]) >= 0
	i := end

	for {
		for i < len(text) && text[i] == ' ' {
			i += 1
		}

		if i < len(text) && text[i] == ':' {
			return true
		}

		if !starts_item || i >= len(text) || text[i] != ',' {
			return false
		}

		i += 1

		for i < len(text) && text[i] == ' ' {
			i += 1
		}

		name := i

		for i < len(text) && api_ident_byte(text[i]) {
			i += 1
		}

		if i == name {
			return false
		}
	}
}

// api_line_references returns the root names a line's detail names: a bare
// name resolves to a public root name (on a root line) or to the root alias of
// the capsule's own name (on a target line), and pkg.Name to the root alias of
// the capsule that pkg imports. A parameter or field name names nothing.
// unaliased lists the capsule names (path.Name) that the root does not alias.
api_line_references :: proc(
	line: Api_Line,
	public: map[string]bool,
	aliases: map[string]string,
) -> (
	references: [dynamic]string,
	unaliased: [dynamic]string,
) {
	text := api_clean(line.detail, true)

	for i := 0; i < len(text); i += 1 {
		if !api_ident_byte(text[i]) || (i > 0 && (api_ident_byte(text[i - 1]) || text[i - 1] == '.')) {
			continue
		}

		start := i
		end, dots := api_name_end(text, i, 1)
		name := text[i:end]
		i = end

		if (name[0] >= '0' && name[0] <= '9') || api_declared_name(text, start, end) {
			continue
		}

		reference, key := "", ""

		if dots == 1 {
			dot := strings.index_byte(name, '.')

			if path, capsule := line.imports[name[:dot]]; capsule {
				key = fmt.aprintf("%s.%s", path, name[dot + 1:])
			}
		} else if line.capsule != "" {
			key = fmt.aprintf("%s.%s", line.capsule, name)
		} else if name in public {
			reference = name
		}

		if key != "" {
			found: bool
			reference, found = aliases[key]

			if !found && !slice.contains(unaliased[:], key) {
				append(&unaliased, key)
			}
		}

		if reference != "" && reference != line.declaration && !slice.contains(references[:], reference) {
			append(&references, reference)
		}
	}

	return
}

Capsule_Source :: struct {
	sources: [dynamic]string,
	imports: map[string]string,
}

// api_capsule_type_name follows a capsule name (path.Name) through the
// capsule's own aliases (Same :: Base, X :: pkg.Y) to the root alias that
// names it. is_type is false when the name is no type of this library (a
// procedure, a constant, a parameter or a type of core:).
api_capsule_type_name :: proc(
	root: string,
	aliases: map[string]string,
	cache: ^map[string]Capsule_Source,
	key: string,
) -> (
	name: string,
	is_type: bool,
) {
	current := key

	for _ in 0 ..< 8 {
		if alias, found := aliases[current]; found {
			return alias, true
		}

		dot := strings.last_index_byte(current, '.')
		capsule := current[:dot]

		if capsule not_in cache {
			sources, imports := api_capsule_source(root, capsule)
			cache[capsule] = {sources, imports}
		}

		source := cache[capsule]
		rest, declared := api_target_declaration(source.sources[:], current[dot + 1:])

		if !declared {
			return "", false
		}

		kind, _ := api_kind(rest, false)

		switch kind {
		case "struct", "union", "enum", "bit_field", "type":
			return "", true
		case "alias":
			newline := strings.index_byte(rest, '\n')
			target := strings.trim_space(rest if newline < 0 else rest[:newline])

			if pkg, target_name, qualified := api_qualified(target); qualified {
				path, capsule_import := source.imports[pkg]

				if !capsule_import {
					return "", false
				}

				current = fmt.aprintf("%s.%s", path, target_name)
			} else {
				current = fmt.aprintf("%s.%s", capsule, target)
			}
		case:
			return "", false
		}
	}

	return "", false
}

// api_stable_names_problems checks the list against the tree: it parses, it
// names public root declarations only, and a stable line names no internal
// root name and no capsule type that has no root name.
api_stable_names_problems :: proc(root: string) -> []string {
	entries, problems := api_stable_names_read(root)
	api := root_api_parse(root)
	public: map[string]bool
	listed: map[string]bool

	for declaration in api.declarations {
		if !declaration.private {
			public[declaration.name] = true
		}
	}

	for entry in entries {
		listed[entry.name] = true

		if entry.name not_in public {
			append(
				&problems,
				fmt.aprintf(
					"%s:%d: %s is not a public root name (renamed or removed? a stable name changes only in a major release)",
					API_STABLE_NAMES,
					entry.line,
					entry.name,
				),
			)
		}
	}

	closure: [dynamic]string
	cache: map[string]Capsule_Source

	for line in api_snapshot_lines(root, &api, entries[:]) {
		if !line.stable {
			continue
		}

		references, unaliased := api_line_references(line, public, api.aliases)

		for key in unaliased {
			name, is_type := api_capsule_type_name(root, api.aliases, &cache, key)

			if name != "" && name != line.declaration && !slice.contains(references[:], name) {
				append(&references, name)
			} else if name == "" && is_type {
				problem := fmt.aprintf(
					"%s: %s (stable) names %s, a capsule type with no root name; alias it in src/async.odin and list it",
					API_STABLE_NAMES,
					line.key,
					key,
				)

				if !slice.contains(closure[:], problem) {
					append(&closure, problem)
				}
			}
		}

		for reference in references {
			if reference in listed {
				continue
			}

			problem := fmt.aprintf(
				"%s: %s (stable) names %s, which is internal; list it as \"%s\" or \"opaque %s\"",
				API_STABLE_NAMES,
				line.declaration,
				reference,
				reference,
				reference,
			)

			if !slice.contains(closure[:], problem) {
				append(&closure, problem)
			}
		}
	}

	slice.sort(closure[:])
	append(&problems, ..closure[:])

	return problems[:]
}

api_stable_names_valid :: proc(root: string) -> bool {
	problems := api_stable_names_problems(root)

	for problem in problems {
		fmt.eprintln(problem)
	}

	return len(problems) == 0
}

// api_line_tier returns the tier of a snapshot line, or "" for a comment.
api_line_tier :: proc(line: string) -> string {
	switch {
	case strings.has_prefix(line, "#"):
		return ""
	case strings.has_prefix(line, "stable\t"):
		return "stable"
	}

	return "internal"
}

api_tier_lines :: proc(lines: []string, tier: string) -> []string {
	kept: [dynamic]string

	for line in lines {
		if line != "" && api_line_tier(line) == tier {
			append(&kept, line)
		}
	}

	return kept[:]
}

// api_snapshot_report compares the tree with the committed snapshot and
// lists the lines that differ, per tier; it is empty when they match.
api_snapshot_report :: proc(root: string) -> []string {
	report: [dynamic]string
	current := api_snapshot(root)
	data, error := os.read_entire_file(join(root, API_SNAPSHOT), context.allocator)

	if error != nil {
		append(&report, fmt.aprintf("No %s: run task api:update and commit it", API_SNAPSHOT))
		return report[:]
	}

	recorded := string(data)

	if recorded == current {
		return nil
	}

	old_lines := strings.split_lines(recorded)
	new_lines := strings.split_lines(current)
	Tier :: struct {
		name, heading: string,
	}
	tiers := [?]Tier {
		{
			"stable",
			fmt.aprintf(
				"The stable tier of the root API differs from %s (the v1 promise: from v1.0.0 a removed or changed stable line needs a major release):",
				API_SNAPSHOT,
			),
		},
		{"internal", fmt.aprintf("The internal tier of the root API differs from %s:", API_SNAPSHOT)},
	}

	for tier in tiers {
		old_tier := api_tier_lines(old_lines, tier.name)
		new_tier := api_tier_lines(new_lines, tier.name)
		section: [dynamic]string

		for line in old_tier {
			if !slice.contains(new_tier, line) {
				append(&section, fmt.aprintf("- %s", line))
			}
		}

		for line in new_tier {
			if !slice.contains(old_tier, line) {
				append(&section, fmt.aprintf("+ %s", line))
			}
		}

		if len(section) == 0 && !slice.equal(old_tier, new_tier) {
			append(
				&section,
				fmt.aprintf(
					"The same lines of the %s tier are in a different order: a field, a member, a variant or a procedure moved.",
					tier.name,
				),
			)
		}

		if len(section) > 0 {
			append(&report, tier.heading)
			append(&report, ..section[:])
		}
	}

	if len(report) == 0 {
		append(&report, fmt.aprintf("The header or the layout of %s differs from the tree.", API_SNAPSHOT))
	}

	append(&report, "If the change is intended, run task api:update and commit it.")

	return report[:]
}

// api_snapshot_valid compares the tree with the committed snapshot and prints
// the lines that differ, per tier.
api_snapshot_valid :: proc(root: string) -> bool {
	report := api_snapshot_report(root)

	for line in report {
		fmt.eprintln(line)
	}

	return len(report) == 0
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

// A variant of a union #shared_nil that may start with another member than
// None, with the reason.
Zero_Exception :: struct {
	path, name, reason: string,
}

ZERO_EXCEPTIONS :: [?]Zero_Exception {
	{"src/http/v2/types.odin", "Error_Code", "RFC 9113 error codes: No_Error is zero on the wire, and means no error"},
}

Zero_File :: struct {
	path, code: string,
}

// zero_files lists the sources of src (tests excluded) under relative,
// grouped by their directory relative to src ("" for the root package).
zero_files :: proc(root, relative: string, groups: ^map[string][dynamic]Zero_File) {
	directory := join(join(root, "src"), relative)
	files, error := api_read_directory(directory)

	if error != nil {
		return
	}

	for file in files {
		if file.type == .Directory {
			zero_files(root, join(relative, file.name), groups)
			continue
		}

		if !strings.has_suffix(file.name, ".odin") || strings.has_suffix(file.name, "_test.odin") {
			continue
		}

		data, read_error := os.read_entire_file(file.fullpath, context.allocator)

		if read_error != nil {
			continue
		}

		path := strings.concatenate({"src/", relative, "/" if relative != "" else "", file.name})
		code := strings.concatenate({"\n", api_clean(string(data), false)})
		group := groups[relative]
		append(&group, Zero_File{path, code})
		groups[relative] = group
	}
}

// zero_imports maps the names a file gives its imports to the directories of
// src they select; an import of anything else is left out.
zero_imports :: proc(code, relative: string) -> (imports: map[string]string) {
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
			imports[local] = join(relative, path) if relative != "" else path
		}
	}

	return
}

// zero_first_member returns the first member of the enum name that the
// sources declare at column 0.
zero_first_member :: proc(files: []Zero_File, name: string) -> (path, first: string, ok: bool) {
	needle := strings.concatenate({"\n", name, " :: enum"})

	for file in files {
		at := strings.index(file.code, needle)

		if at < 0 {
			continue
		}

		open := strings.index_byte(file.code[at:], '{')

		if open < 0 {
			continue
		}

		close := api_close(file.code, at + open)

		if close < 0 {
			continue
		}

		items := api_items(file.code[at + open + 1:close])

		if len(items) == 0 {
			continue
		}

		end, _ := api_name_end(items[0], 0, 0)

		return file.path, items[0][:end], true
	}

	return
}

// zero_none_report names each enum that is a variant of a union #shared_nil
// declared in src and whose first member is not None: a value of its zero
// member compares equal to nil, so it would read as no error.
zero_none_report :: proc(root: string) -> []string {
	groups: map[string][dynamic]Zero_File
	zero_files(root, "", &groups)
	report: [dynamic]string
	seen: map[string]bool
	exceptions := ZERO_EXCEPTIONS

	for relative, files in groups {
		for file in files {
			imports := zero_imports(file.code, relative)
			from := 0

			for {
				at := strings.index(file.code[from:], "union #shared_nil")

				if at < 0 {
					break
				}

				from += at + len("union #shared_nil")
				open := strings.index_byte(file.code[from:], '{')

				if open < 0 {
					break
				}

				close := api_close(file.code, from + open)

				if close < 0 {
					break
				}

				for variant in api_items(file.code[from + open + 1:close]) {
					directory, name := relative, variant

					if qualifier, member, qualified := api_qualified(variant); qualified {
						target, imported := imports[qualifier]

						if !imported {
							continue
						}

						directory, name = target, member
					} else if !api_identifier(variant) {
						continue
					}

					path, first, declared := zero_first_member(groups[directory][:], name)
					key := strings.concatenate({path, " ", name})

					if !declared || first == "None" || seen[key] {
						continue
					}

					seen[key] = true
					excused := false

					for exception in exceptions {
						excused ||= exception.path == path && exception.name == name
					}

					if !excused {
						append(
							&report,
							fmt.aprintf(
								"%s: %s is a variant of a union #shared_nil and starts with %s, so a value of it compares equal to nil: start it with None",
								path,
								name,
								first,
							),
						)
					}
				}
			}
		}
	}

	slice.sort(report[:])

	return report[:]
}

// zero_none_valid prints the enums zero_none_report names.
zero_none_valid :: proc(root: string) -> bool {
	report := zero_none_report(root)

	for line in report {
		fmt.eprintln(line)
	}

	return len(report) == 0
}
