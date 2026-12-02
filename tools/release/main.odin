package main

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"

// Releases are Git tags named vMAJOR.MINOR.PATCH, published when a pull request
// merges into main. This tool previews the version that the commits since the
// last tag produce, by the rules of .github/workflows/release.yml: a breaking
// change raises the major number, a feature the minor number and anything else
// the patch number. While the major number is 0 a breaking change raises the
// minor number instead: v1.0.0 is published only after this rule is changed on
// purpose, when the API is declared stable.

Version :: struct {
	major, minor, patch: int,
}

Bump :: enum {
	Patch,
	Minor,
	Major,
}

// part parses one version number without a sign or leading zeros.
part :: proc(text: string) -> (int, bool) {
	if text == "" || len(text) > 9 || (len(text) > 1 && text[0] == '0') {
		return 0, false
	}

	for character in text {
		if character < '0' || character > '9' {
			return 0, false
		}
	}

	return strconv.parse_int(text, 10)
}

// version_parse accepts only stable tags such as v1.4.0.
version_parse :: proc(tag: string) -> (version: Version, valid: bool) {
	if !strings.has_prefix(tag, "v") {
		return {}, false
	}

	parts := strings.split(tag[1:], ".", context.temp_allocator)

	if len(parts) != 3 {
		return {}, false
	}

	version.major = part(parts[0]) or_return
	version.minor = part(parts[1]) or_return
	version.patch = part(parts[2]) or_return

	return version, true
}
version_tag :: proc(version: Version, allocator := context.allocator) -> string {
	return fmt.aprintf("v%d.%d.%d", version.major, version.minor, version.patch, allocator = allocator)
}
version_next :: proc(version: Version, bump: Bump) -> Version {
	switch bump {
	case .Major:
		if version.major == 0 {
			return {0, version.minor + 1, 0}
		}

		return {version.major + 1, 0, 0}
	case .Minor:
		return {version.major, version.minor + 1, 0}
	case .Patch:
		return {version.major, version.minor, version.patch + 1}
	}

	return version
}

// commit_bump classifies one commit message by its conventional subject:
// "type(scope)!: subject" is breaking and "feat(scope): subject" is a
// feature. A "BREAKING CHANGE:" footer is also breaking.
//
// It reads a message as the Release async workflow does through git log:
// the subject is the first paragraph, its lines joined by a space (%s), and
// a footer counts only in the body after the first blank line (%b), as in
// Conventional Commits. A "BREAKING CHANGE:" line directly under the subject
// is part of the subject, not a footer.
commit_bump :: proc(message: string) -> Bump {
	remaining := message
	joined := strings.builder_make(context.temp_allocator)
	defer strings.builder_destroy(&joined)

	for line in strings.split_lines_iterator(&remaining) {
		trimmed := strings.trim_right_space(line)

		if trimmed == "" {
			break
		}

		if strings.builder_len(joined) > 0 {
			strings.write_byte(&joined, ' ')
		}

		strings.write_string(&joined, trimmed)
	}

	subject := strings.to_string(joined)

	for line in strings.split_lines_iterator(&remaining) {
		if strings.has_prefix(line, "BREAKING CHANGE:") || strings.has_prefix(line, "BREAKING-CHANGE:") {
			return .Major
		}
	}

	end := 0

	for end < len(subject) {
		character := subject[end]
		letter := (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z')
		later := (character >= '0' && character <= '9') || character == '-'

		if !letter && !(later && end > 0) {
			break
		}

		end += 1
	}

	if end == 0 {
		return .Patch
	}

	type := subject[:end]
	rest := subject[end:]

	if strings.has_prefix(rest, "(") {
		close := strings.index_byte(rest, ')')

		if close < 2 || strings.index_byte(rest[1:close], '(') >= 0 {
			return .Patch
		}

		rest = rest[close + 1:]
	}

	if strings.has_prefix(rest, "!:") {
		return .Major
	}

	if strings.has_prefix(rest, ":") && type == "feat" {
		return .Minor
	}

	return .Patch
}

// commits_bump returns the largest bump among commit messages.
commits_bump :: proc(messages: []string) -> Bump {
	bump := Bump.Patch

	for message in messages {
		bump = max(bump, commit_bump(message))
	}

	return bump
}
fail :: proc(format: string, args: ..any) -> ! {
	fmt.eprintfln(format, ..args)
	os.exit(1)
}
git :: proc(arguments: ..string) -> string {
	command: [dynamic]string
	defer delete(command)
	append(&command, "git")
	append(&command, ..arguments)
	state, output, errors, error := os.process_exec({command = command[:]}, context.allocator)

	if error != nil || state.exit_code != 0 {
		fail("git %s failed: %s", strings.join(arguments, " "), strings.trim_space(string(errors)))
	}

	delete(errors)

	return strings.trim_space(string(output))
}

// latest returns the highest stable version tag reachable from HEAD.
latest :: proc() -> (version: Version, tag: string, found: bool) {
	tags := git("tag", "--merged", "HEAD", "--sort=-version:refname")

	for candidate in strings.split_lines_iterator(&tags) {
		if parsed, valid := version_parse(candidate); valid {
			return parsed, candidate, true
		}
	}

	return {}, "", false
}

// pending returns the messages of the commits that no release contains yet.
pending :: proc(tag: string) -> []string {
	range := "HEAD" if tag == "" else fmt.aprintf("%s..HEAD", tag)
	log := git("log", "--format=%B%x1e", range)
	messages: [dynamic]string

	for message in strings.split_iterator(&log, "\x1e") {
		if trimmed := strings.trim_space(message); trimmed != "" {
			append(&messages, trimmed)
		}
	}

	return messages[:]
}
main :: proc() {
	current, tag, released := latest()
	messages := pending(tag)
	fmt.printfln("current: %s", tag if released else "unreleased")
	fmt.printfln("pending: %d commits", len(messages))

	if len(messages) > 0 {
		bump := commits_bump(messages)
		fmt.printfln("next:    %s (%v)", version_tag(version_next(current, bump)), bump)
	}
}
