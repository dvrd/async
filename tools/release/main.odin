package main

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"

// Releases are Git tags named vMAJOR.MINOR.PATCH, published when a pull request
// merges into main. This tool is the only implementation of the rules: `task
// version` previews them and the Release async workflow runs `publish`. The
// commits since the highest tag merged into the release commit choose the next
// version, after a commit that git revert undid in the same range is dropped
// together with its revert. A breaking change (type!: or a BREAKING CHANGE:
// footer in the last paragraph) raises the major number, a feature the minor
// number and anything else the patch number; while the major number is 0 a
// breaking change raises the minor number instead. A Release-As: 1.0.0 footer
// in the last paragraph of a commit cuts v1.0.0 from v0.x and is refused
// anywhere else. A BREAKING CHANGE: line outside the last paragraph fails the
// release instead of counting for nothing. A release that removes or changes a stable line of
// api/async.txt, or reorders them, fails unless a commit is marked breaking.
// Only a merge commit whose second parent is on origin/develop publishes.

Version :: struct {
	major, minor, patch: int,
}

Bump :: enum {
	Patch,
	Minor,
	Major,
}

Commit :: struct {
	sha, message: string,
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

// last_paragraph returns the footer block of a message: its last paragraph,
// only when the message has more than one. A line is blank when it is empty
// after trimming.
last_paragraph :: proc(message: string) -> (paragraph: string, found: bool) {
	lines := strings.split_lines(strings.trim_space(message), context.temp_allocator)
	blank := -1

	for line, index in lines {
		if strings.trim_space(line) == "" {
			blank = index
		}
	}

	if blank < 0 {
		return "", false
	}

	return strings.join(lines[blank + 1:], "\n", context.temp_allocator), true
}

// release_as returns the value of a Release-As: footer.
release_as :: proc(message: string) -> (value: string, found: bool) {
	footer := last_paragraph(message) or_return
	remaining := footer

	for line in strings.split_lines_iterator(&remaining) {
		if strings.has_prefix(line, "Release-As:") {
			return strings.trim_space(line[len("Release-As:"):]), true
		}
	}

	return "", false
}

// commit_bump classifies one commit message by its conventional subject:
// "type(scope)!: subject" is breaking and "feat(scope): subject" is a
// feature. A "BREAKING CHANGE:" line in the footer block is also breaking.
//
// It reads a message as Conventional Commits does: the subject is the first
// paragraph, its lines joined by a space, and a footer counts only in the last
// paragraph of a message that has more than one.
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

	if footer, found := last_paragraph(message); found {
		footer_lines := footer

		for line in strings.split_lines_iterator(&footer_lines) {
			if strings.has_prefix(line, "BREAKING CHANGE:") || strings.has_prefix(line, "BREAKING-CHANGE:") {
				return .Major
			}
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

commits_bump_of :: proc(commits: []Commit) -> Bump {
	bump := Bump.Patch

	for commit in commits {
		bump = max(bump, commit_bump(commit.message))
	}

	return bump
}

REVERTS_PREFIX :: "This reverts commit "

// revert_target returns the commit that a message says it reverts.
revert_target :: proc(message: string) -> (sha: string, found: bool) {
	remaining := message

	for line in strings.split_lines_iterator(&remaining) {
		if !strings.has_prefix(line, REVERTS_PREFIX) {
			continue
		}

		candidate := line[len(REVERTS_PREFIX):]

		if len(candidate) < 40 {
			continue
		}

		candidate = candidate[:40]

		for character in candidate {
			hex := (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')

			if !hex {
				return "", false
			}
		}

		return candidate, true
	}

	return "", false
}

// commits_effective drops every commit that a later commit of the range
// reverted, and the revert itself. Walking oldest first, a revert whose target
// is active removes it; a revert of a revert brings the removed commit back,
// and a revert of that removes it again. A revert whose target is outside the
// range is an ordinary commit.
commits_effective :: proc(commits: []Commit) -> []Commit {
	Effect :: struct {
		commit:  Commit,
		removed: bool,
	}

	active := make([dynamic]Commit, context.temp_allocator)
	effects := make(map[string]Effect, context.temp_allocator)

	for commit in commits {
		target, reverts := revert_target(commit.message)

		if !reverts {
			append(&active, commit)

			continue
		}

		if effect, known := effects[target]; known {
			if effect.removed {
				append(&active, effect.commit)
			} else if index := commit_index(active[:], effect.commit.sha); index >= 0 {
				ordered_remove(&active, index)
			}

			effects[commit.sha] = {effect.commit, !effect.removed}

			continue
		}

		if index := commit_index(active[:], target); index >= 0 {
			effects[commit.sha] = {active[index], true}
			ordered_remove(&active, index)

			continue
		}

		append(&active, commit)
	}

	return active[:]
}

commit_index :: proc(commits: []Commit, sha: string) -> int {
	for commit, index in commits {
		if commit.sha == sha {
			return index
		}
	}

	return -1
}

// breaking_misplaced reports a "BREAKING CHANGE:" line that commit_bump
// does not count because it is not in the message's footer block: in the
// subject paragraph, or in a paragraph that another one follows (a trailer
// block after the footer, say). Such a line most likely meant a break.
breaking_misplaced :: proc(message: string) -> bool {
	footer, has_footer := last_paragraph(message)
	lines := strings.split_lines(strings.trim_space(message), context.temp_allocator)
	counted := len(lines)

	if has_footer {
		counted -= len(strings.split_lines(footer, context.temp_allocator))
	}

	for line in lines[1:counted] {
		if strings.has_prefix(line, "BREAKING CHANGE:") || strings.has_prefix(line, "BREAKING-CHANGE:") {
			return true
		}
	}

	return false
}

// version_decide returns the version that commits produce on top of previous.
// problem is not empty when a Release-As: footer is refused, or when a
// commit has a BREAKING CHANGE: line outside its footer block.
version_decide :: proc(previous: Version, commits: []Commit) -> (next: Version, bump: Bump, problem: string) {
	bump = commits_bump_of(commits)
	cut := false

	for commit in commits {
		if breaking_misplaced(commit.message) {
			return {}, bump, fmt.aprintf(
				"commit %s has a BREAKING CHANGE: line outside its last paragraph, where it counts for nothing: move it into the footer block (no blank line after it) or reword it",
				commit.sha[:min(len(commit.sha), 12)],
				allocator = context.temp_allocator,
			)
		}
	}

	for commit in commits {
		value, found := release_as(commit.message)

		if !found {
			continue
		}

		if value != "1.0.0" {
			return {}, bump, fmt.aprintf("Release-As: %s is refused: only Release-As: 1.0.0 is supported", value, allocator = context.temp_allocator)
		}

		if previous.major != 0 {
			return {}, bump, fmt.aprintf(
				"Release-As: 1.0.0 is refused: %s is already past v1",
				version_tag(previous, context.temp_allocator),
				allocator = context.temp_allocator,
			)
		}

		cut = true
	}

	if cut {
		return {1, 0, 0}, bump, ""
	}

	return version_next(previous, bump), bump, ""
}

// stable_lines returns the lines of an api/async.txt snapshot that carry the
// stable tier, in file order.
stable_lines :: proc(snapshot: string) -> []string {
	lines := make([dynamic]string, context.temp_allocator)
	remaining := snapshot

	for line in strings.split_lines_iterator(&remaining) {
		if strings.has_prefix(line, "stable\t") {
			append(&lines, line)
		}
	}

	return lines[:]
}

// stable_break compares the stable lines of two snapshots. missing holds the
// lines of previous that current lacks (removed or changed), reordered says
// that the lines both have changed their order, and recorded is false when
// previous has no stable line to compare.
stable_break :: proc(previous, current: string) -> (missing: []string, reordered: bool, recorded: bool) {
	before := stable_lines(previous)
	after := stable_lines(current)

	if len(before) == 0 {
		return nil, false, false
	}

	present := make(map[string]bool, context.temp_allocator)

	for line in after {
		present[line] = true
	}

	lost := make([dynamic]string, context.temp_allocator)
	kept := make([dynamic]string, context.temp_allocator)

	for line in before {
		if present[line] {
			append(&kept, line)
		} else {
			append(&lost, line)
		}
	}

	known := make(map[string]bool, context.temp_allocator)

	for line in before {
		known[line] = true
	}

	position := 0

	for line in after {
		if !known[line] {
			continue
		}

		if position >= len(kept) || kept[position] != line {
			reordered = true

			break
		}

		position += 1
	}

	return lost[:], reordered, true
}

MISSING_LISTED :: 20

// release_gate returns why a release is refused, or an empty string.
release_gate :: proc(
	bump: Bump,
	release_as: bool,
	missing: []string,
	reordered: bool,
	recorded: bool,
	previous_tag, range: string,
) -> string {
	if !recorded || (len(missing) == 0 && !reordered) || bump == .Major || release_as {
		return ""
	}

	builder := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(&builder, "the stable tier of api/async.txt changed since %s (%s) and no commit is marked breaking.", previous_tag, range)

	if reordered {
		fmt.sbprint(&builder, "\nThe stable lines are in a different order.")
	}

	for line, index in missing {
		if index == MISSING_LISTED {
			fmt.sbprintf(&builder, "\n  ... and %d more", len(missing) - MISSING_LISTED)

			break
		}

		fmt.sbprintf(&builder, "\n  missing: %s", line)
	}

	fmt.sbprint(&builder, "\nMark the commit that changed them breaking (type!: or a BREAKING CHANGE: footer), or restore them.")

	return strings.to_string(builder)
}

Push_Kind :: enum {
	Release_Merge,
	Not_A_Merge,
	Not_From_Develop,
}

// push_classify says whether a commit that reached main is a release merge:
// two parents, the second on develop.
push_classify :: proc(parents: int, second_parent_in_develop: bool) -> (Push_Kind, string) {
	if parents != 2 {
		return .Not_A_Merge, "which is not a merge commit (a squash, a rebase or a direct push): nothing is published. A release is a develop -> main pull request merged with a merge commit (docs/releases.md)."
	}

	if !second_parent_in_develop {
		return .Not_From_Develop, "whose second parent is not on origin/develop: nothing is published. A release merges develop into main (docs/releases.md)."
	}

	return .Release_Merge, ""
}

fail :: proc(format: string, args: ..any) -> ! {
	fmt.eprintfln(format, ..args)
	os.exit(1)
}

// run executes a command and returns its trimmed standard output.
run :: proc(command: []string) -> (output: string, ok: bool) {
	state, stdout, stderr, error := os.process_exec({command = command}, context.temp_allocator)

	if error != nil || state.exit_code != 0 {
		return strings.trim_space(string(stderr)), false
	}

	return strings.trim_space(string(stdout)), true
}

// git_try runs git in dir. Nothing changes the working directory of the process,
// so tests can run in parallel.
git_try :: proc(dir: string, arguments: ..string) -> (output: string, ok: bool) {
	command := make([dynamic]string, context.temp_allocator)
	append(&command, "git", "-C", dir)
	append(&command, ..arguments)

	return run(command[:])
}

git :: proc(dir: string, arguments: ..string) -> string {
	output, ok := git_try(dir, ..arguments)

	if !ok {
		fail("git %s failed: %s", strings.join(arguments, " ", context.temp_allocator), output)
	}

	return output
}

git_ok :: proc(dir: string, arguments: ..string) -> bool {
	_, ok := git_try(dir, ..arguments)

	return ok
}

// stable_tags returns the stable version tags that git lists for the arguments,
// highest first.
stable_tags :: proc(dir: string, arguments: ..string) -> []string {
	command := make([dynamic]string, context.temp_allocator)
	append(&command, "tag", "--sort=-version:refname")
	append(&command, ..arguments)
	listing := git(dir, ..command[:])
	tags := make([dynamic]string, context.temp_allocator)

	for candidate in strings.split_lines_iterator(&listing) {
		if _, valid := version_parse(candidate); valid {
			append(&tags, candidate)
		}
	}

	return tags[:]
}

// latest returns the highest stable version tag merged into sha, other than skip.
latest :: proc(dir, sha: string, skip := "") -> (version: Version, tag: string, found: bool) {
	for candidate in stable_tags(dir, "--merged", sha) {
		if candidate != skip {
			parsed, _ := version_parse(candidate)

			return parsed, candidate, true
		}
	}

	return {}, "", false
}

// pending returns the commits of tag..sha, oldest first.
pending :: proc(dir, tag, sha: string) -> []Commit {
	range := sha if tag == "" else fmt.aprintf("%s..%s", tag, sha, allocator = context.temp_allocator)
	log := git(dir, "log", "--reverse", "--format=%H%x1f%B%x1e", range)
	commits := make([dynamic]Commit, context.temp_allocator)

	for record in strings.split_iterator(&log, "\x1e") {
		trimmed := strings.trim_space(record)
		separator := strings.index_byte(trimmed, '\x1f')

		if separator < 0 {
			continue
		}

		append(&commits, Commit{trimmed[:separator], strings.trim_space(trimmed[separator + 1:])})
	}

	return commits[:]
}

Stable_State :: enum {
	Unchanged,
	Not_Recorded,
	Changed_Marked,
	Changed_Unmarked,
}

Evaluation :: struct {
	previous_tag: string,
	released:     bool,
	raw:          int,
	next:         Version,
	bump:         Bump,
	cut:          bool,
	problem:      string,
	stable:       Stable_State,
	gate:         string,
}

// evaluate applies the rules to the commits that no release contains yet.
evaluate :: proc(dir, sha: string) -> (result: Evaluation) {
	previous, tag, released := latest(dir, sha)
	commits := pending(dir, tag, sha)
	effective := commits_effective(commits)
	result.previous_tag = tag
	result.released = released
	result.raw = len(commits)
	result.next, result.bump, result.problem = version_decide(previous, effective)

	for commit in effective {
		if _, found := release_as(commit.message); found {
			result.cut = true
		}
	}

	snapshot_before: string

	if released {
		snapshot_before, _ = git_try(dir, "show", fmt.aprintf("%s:api/async.txt", tag, allocator = context.temp_allocator))
	}

	snapshot_after, _ := git_try(dir, "show", fmt.aprintf("%s:api/async.txt", sha, allocator = context.temp_allocator))
	missing, reordered, recorded := stable_break(snapshot_before, snapshot_after)
	range := sha if tag == "" else fmt.aprintf("%s..%s", tag, sha, allocator = context.temp_allocator)
	result.gate = release_gate(result.bump, result.cut, missing, reordered, recorded, tag, range)

	switch {
	case !recorded:
		result.stable = .Not_Recorded
	case len(missing) == 0 && !reordered:
		result.stable = .Unchanged
	case result.gate == "":
		result.stable = .Changed_Marked
	case:
		result.stable = .Changed_Unmarked
	}

	return result
}

Publish_Action :: enum {
	Publish,
	Create_Release,
	Nothing,
	Refuse,
}

Publish_Plan :: struct {
	action:                 Publish_Action,
	tag, previous, message: string,
	notes:                  string,
	latest:                 bool,
}

// fork_notes is the first line of a Release's notes: the Odin fork and the
// commit of it that the released commit records in ODIN_COMMIT.
fork_notes :: proc(dir, sha: string) -> (line: string, found: bool) {
	content, ok := git_try(dir, "show", fmt.tprintf("%s:ODIN_COMMIT", sha))

	if !ok || content == "" {
		return "", false
	}

	return fmt.aprintf("Built and tested with the Odin fork github.com/dvrd/Odin at %s.", content, allocator = context.temp_allocator), true
}

refuse :: proc(format: string, args: ..any) -> Publish_Plan {
	return {action = .Refuse, message = fmt.aprintf(format, ..args, allocator = context.temp_allocator)}
}

nothing :: proc(format: string, args: ..any) -> Publish_Plan {
	return {action = .Nothing, message = fmt.aprintf(format, ..args, allocator = context.temp_allocator)}
}

// publish_plan decides what to do for a commit that reached main: refuse it,
// publish a new version, create the missing Release of an existing tag, or
// do nothing.
publish_plan :: proc(dir, sha: string, has_release: proc(tag: string) -> bool) -> Publish_Plan {
	if !git_ok(dir, "rev-parse", "--verify", "--quiet", "refs/remotes/origin/develop") {
		return refuse("origin/develop is not fetched: check out with fetch-depth: 0")
	}

	fields := strings.fields(git(dir, "rev-list", "--parents", "-n", "1", sha), context.temp_allocator)
	parents := len(fields) - 1
	second := fields[2] if parents >= 2 else ""
	in_develop := parents >= 2 && git_ok(dir, "merge-base", "--is-ancestor", second, "refs/remotes/origin/develop")
	kind, explanation := push_classify(parents, in_develop)

	switch kind {
	case .Not_A_Merge:
		return refuse("main received %s, %s", sha, explanation)
	case .Not_From_Develop:
		return refuse("main received %s, %s (second parent %s)", sha, explanation, second)
	case .Release_Merge:
	}

	notes, has_fork := fork_notes(dir, sha)

	if pointed := stable_tags(dir, "--points-at", sha); len(pointed) > 0 {
		tag := pointed[0]

		if has_release(tag) {
			return nothing("%s already points at %s and has its Release: nothing to do", tag, sha)
		}

		if !has_fork {
			return refuse("%s has no ODIN_COMMIT file: the release notes name the Odin fork commit, so nothing is published", sha)
		}

		_, previous, _ := latest(dir, sha, tag)
		highest := stable_tags(dir)[0]

		return {action = .Create_Release, tag = tag, previous = previous, notes = notes, latest = tag == highest}
	}

	if containing := stable_tags(dir, "--contains", sha); len(containing) > 0 {
		return nothing("%s contains %s: a later release has it, nothing to do", containing[0], sha)
	}

	result := evaluate(dir, sha)

	if result.raw == 0 {
		return nothing("%s has no commit that %s lacks: nothing to do", sha, result.previous_tag)
	}

	if result.problem != "" {
		return refuse("%s", result.problem)
	}

	if result.gate != "" {
		return refuse("%s", result.gate)
	}

	if !has_fork {
		return refuse("%s has no ODIN_COMMIT file: the release notes name the Odin fork commit, so nothing is published", sha)
	}

	return {action = .Publish, tag = version_tag(result.next, context.temp_allocator), previous = result.previous_tag, notes = notes, latest = true}
}

release_has_release :: proc(tag: string) -> bool {
	_, ok := run({"gh", "release", "view", tag, "--json", "tagName"})

	return ok
}

// publish_execute carries out a plan. With dry_run it prints the command.
publish_execute :: proc(plan: Publish_Plan, sha: string, dry_run: bool) {
	command := make([dynamic]string, context.temp_allocator)

	switch plan.action {
	case .Nothing:
		fmt.println(plan.message)

		return
	case .Refuse:
		fmt.eprintln(plan.message)
		os.exit(1)
	case .Publish:
		append(&command, "gh", "release", "create", plan.tag, "--target", sha)
	case .Create_Release:
		append(&command, "gh", "release", "create", plan.tag, "--verify-tag")
	}

	append(&command, "--title", fmt.aprintf("async %s", plan.tag, allocator = context.temp_allocator), "--generate-notes", "--notes", plan.notes)

	if plan.previous != "" {
		append(&command, "--notes-start-tag", plan.previous)
	}

	if plan.latest {
		append(&command, "--latest")
	}

	if dry_run {
		fmt.println(strings.join(command[:], " ", context.temp_allocator))

		return
	}

	output, ok := run(command[:])

	if !ok {
		fail("%s failed: %s", strings.join(command[:], " ", context.temp_allocator), output)
	}

	fmt.println(output)
}

preview :: proc() {
	result := evaluate(".", "HEAD")
	fmt.printfln("current: %s", result.previous_tag if result.released else "unreleased")
	fmt.printfln("pending: %d commits", result.raw)

	if result.raw > 0 && result.problem == "" {
		if result.cut {
			fmt.printfln("next:    %s (Release-As)", version_tag(result.next, context.temp_allocator))
		} else {
			fmt.printfln("next:    %s (%v)", version_tag(result.next, context.temp_allocator), result.bump)
		}
	}

	switch result.stable {
	case .Unchanged:
		fmt.println("stable tier: unchanged")
	case .Not_Recorded:
		fmt.printfln("stable tier: not recorded at %s", result.previous_tag if result.released else "unreleased")
	case .Changed_Marked:
		fmt.println("stable tier: changed, marked breaking")
	case .Changed_Unmarked:
		fmt.println("stable tier: changed WITHOUT a breaking marker")
	}

	if result.problem != "" {
		fail("%s", result.problem)
	}

	if result.gate != "" {
		fail("%s", result.gate)
	}
}

main :: proc() {
	arguments := os.args[1:]

	switch {
	case len(arguments) == 0:
		preview()
	case arguments[0] == "publish" && (len(arguments) == 2 || (len(arguments) == 3 && arguments[2] == "--dry-run")):
		sha := arguments[1]
		publish_execute(publish_plan(".", sha, release_has_release), sha, len(arguments) == 3)
	case:
		fmt.eprintln("usage: release [publish <sha> [--dry-run]]")
		os.exit(2)
	}
}
