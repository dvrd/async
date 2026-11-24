package main

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"

// Releases are annotated Git tags named vMAJOR.MINOR.PATCH. The commits since
// the last tag choose the next version: a breaking change raises the major
// number, a feature the minor number and anything else the patch number.
LIBRARY :: "async"
RELEASE_BRANCH :: "main"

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
commit_bump :: proc(message: string) -> Bump {
	remaining := message
	subject, _ := strings.split_lines_iterator(&remaining)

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
option :: proc(name: string) -> string {
	for value, index in os.args {
		if value == name && index + 1 < len(os.args) {
			return os.args[index + 1]
		}
	}

	return ""
}
main :: proc() {
	command := os.args[1] if len(os.args) > 1 else "help"

	if command != "version" && command != "verify" && command != "release" {
		fmt.println("Usage: release version | release verify|release [--bump major|minor|patch]")
		os.exit(0 if command == "help" || command == "--help" || command == "-h" else 2)
	}

	current, tag, released := latest()
	messages := pending(tag)
	bump := commits_bump(messages)

	switch option("--bump") {
	case "":
	case "major":
		bump = .Major
	case "minor":
		bump = .Minor
	case "patch":
		bump = .Patch
	case:
		fail("--bump takes major, minor or patch")
	}

	next := version_tag(version_next(current, bump))

	if command == "version" {
		fmt.printfln("current: %s", tag if released else "unreleased")
		fmt.printfln("pending: %d commits", len(messages))

		if len(messages) > 0 {
			fmt.printfln("next:    %s (%v)", next, bump)
		}

		return
	}

	if len(messages) == 0 {
		fail("Nothing to release: %s already contains HEAD", tag)
	}

	if branch := git("rev-parse", "--abbrev-ref", "HEAD"); branch != RELEASE_BRANCH {
		fail("Releases are cut from %s; the current branch is %s", RELEASE_BRANCH, branch)
	}

	if git("status", "--porcelain", "--untracked-files=all") != "" {
		fail("Commit or discard local changes before releasing")
	}

	// verify checks the release conditions before the tests run.
	if command == "verify" {
		fmt.printfln("Releasing %s %s (%v) from %d commits", LIBRARY, next, bump, len(messages))
		return
	}

	git("tag", "--annotate", next, "--message", fmt.aprintf("%s %s", LIBRARY, next))
	fmt.printfln("Tagged %s %s", LIBRARY, next)
}
