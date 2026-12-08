package release_tests

import release ".."
import "core:os"
import "core:strings"
import "core:testing"

@(test)
version_parse_accepts_only_stable_tags :: proc(t: ^testing.T) {
	version, valid := release.version_parse("v1.20.3")
	testing.expect(t, valid)
	testing.expect_value(t, version, release.Version{1, 20, 3})

	for tag in ([]string{"1.2.3", "v1.2", "v1.2.3.4", "v1.2.3-rc1", "v01.2.3", "v1..3", "v1.2.x", "v-1.2.3", ""}) {
		_, accepted := release.version_parse(tag)
		testing.expectf(t, !accepted, "accepted %q", tag)
	}
}

@(test)
version_next_resets_lower_numbers :: proc(t: ^testing.T) {
	version := release.Version{0, 2, 4}
	testing.expect_value(t, release.version_next(version, .Patch), release.Version{0, 2, 5})
	testing.expect_value(t, release.version_next(version, .Minor), release.Version{0, 3, 0})
	tag := release.version_tag(release.version_next(version, .Minor))
	defer delete(tag)
	testing.expect_value(t, tag, "v0.3.0")
}

@(test)
version_next_keeps_the_major_at_zero_until_it_is_changed_on_purpose :: proc(t: ^testing.T) {
	before := release.Version{0, 3, 1}
	testing.expect_value(t, release.version_next(before, .Major), release.Version{0, 4, 0})
	testing.expect_value(t, release.version_next(before, .Minor), release.Version{0, 4, 0})
	testing.expect_value(t, release.version_next(before, .Patch), release.Version{0, 3, 2})

	after := release.Version{1, 2, 3}
	testing.expect_value(t, release.version_next(after, .Major), release.Version{2, 0, 0})
	testing.expect_value(t, release.version_next(after, .Minor), release.Version{1, 3, 0})
	testing.expect_value(t, release.version_next(after, .Patch), release.Version{1, 2, 4})
}

@(test)
commit_bump_follows_the_subject :: proc(t: ^testing.T) {
	Case :: struct {
		message: string,
		bump:    release.Bump,
	}

	for item in ([]Case {
			{"feat: add deadlines", .Minor},
			{"feat(connection): add deadlines", .Minor},
			{"feat!: change the connect API", .Major},
			{"fix(connection)!: change close results", .Major},
			{"refactor: move sources\n\nBREAKING CHANGE: imports change", .Major},
			// A footer follows a blank line; directly under the subject the
			// line belongs to the subject, as git log's %s and %b split it.
			{"fix: x\nBREAKING CHANGE: y", .Patch},
			{"fix: x\nBREAKING CHANGE: y\n\nbody", .Patch},
			{"fix: x\n\nbody\nBREAKING CHANGE: y", .Major},
			{"fix: x\n  \nBREAKING-CHANGE: y", .Major},
			{"feat(sc\nope): x", .Minor},
			{"fix: close the descriptor once", .Patch},
			{"docs: describe releases", .Patch},
			{"feature: not a conventional type", .Patch},
			{"feat add deadlines", .Patch},
			{"feat(): add deadlines", .Patch},
			{"Merge branch 'develop'", .Patch},
			{"!: no type", .Patch},
			{"", .Patch},
		}) {
		testing.expectf(t, release.commit_bump(item.message) == item.bump, "wrong bump for %q", item.message)
	}
}

@(test)
commits_bump_takes_the_largest_change :: proc(t: ^testing.T) {
	testing.expect_value(t, release.commits_bump({}), release.Bump.Patch)
	testing.expect_value(t, release.commits_bump({"fix: a", "feat: b", "chore: c"}), release.Bump.Minor)
	testing.expect_value(t, release.commits_bump({"feat: b", "fix!: a"}), release.Bump.Major)
}

@(test)
commit_bump_reads_footers_only_in_the_last_paragraph :: proc(t: ^testing.T) {
	testing.expect_value(t, release.commit_bump("fix: x\n\nBREAKING CHANGE: quoted\n\nThe rest."), release.Bump.Patch)
	testing.expect_value(t, release.commit_bump("fix: x\n\nbody\n\nBREAKING CHANGE: y"), release.Bump.Major)
	testing.expect_value(t, release.commit_bump("fix: x\n\nbody\n\nSigned-off-by: a\nBREAKING-CHANGE: y"), release.Bump.Major)
}

@(test)
version_decide_cuts_v1_only_on_release_as :: proc(t: ^testing.T) {
	Case :: struct {
		previous: release.Version,
		messages: []string,
		next:     release.Version,
		problem:  bool,
	}

	for item in ([]Case {
			{{0, 13, 2}, {"feat!: x"}, {0, 14, 0}, false},
			{{0, 13, 2}, {"docs: declare v1\n\nRelease-As: 1.0.0"}, {1, 0, 0}, false},
			{{0, 13, 2}, {"fix: y", "feat!: z\n\nRelease-As: 1.0.0"}, {1, 0, 0}, false},
			{{1, 0, 0}, {"feat!: x"}, {2, 0, 0}, false},
			{{1, 4, 2}, {"fix: x"}, {1, 4, 3}, false},
			{{1, 2, 3}, {"docs: x\n\nRelease-As: 1.0.0"}, {}, true},
			{{0, 13, 2}, {"docs: x\n\nRelease-As: 2.0.0"}, {}, true},
			{{0, 13, 2}, {"fix: x\n\nRelease-As: 1.0.0 is what we will do later\n\nbody"}, {0, 13, 3}, false},
			{{0, 13, 2}, {"refactor: x\n\nBREAKING CHANGE: y\n\nSigned-off-by: a"}, {}, true},
			{{0, 13, 2}, {"fix: x\n\nBREAKING CHANGE: quoted\n\nThe rest."}, {}, true},
			{{0, 13, 2}, {"fix: x\nBREAKING CHANGE: y"}, {}, true},
			{{0, 13, 2}, {"fix: x\n\nbody\n\nSigned-off-by: a\nBREAKING CHANGE: y"}, {0, 14, 0}, false},
			{{0, 13, 2}, {"fix: x\n\nmentions BREAKING CHANGE: inline"}, {0, 13, 3}, false},
		}) {
		commits := make([]release.Commit, len(item.messages), context.temp_allocator)

		for message, index in item.messages {
			commits[index] = {
				message = message,
			}
		}

		next, _, problem := release.version_decide(item.previous, commits)
		testing.expectf(t, (problem != "") == item.problem, "problem %q for %v %q", problem, item.previous, item.messages)

		if !item.problem {
			testing.expectf(t, next == item.next, "got %v want %v for %v %q", next, item.next, item.previous, item.messages)
		}
	}
}

@(test)
commits_effective_cancels_reverts :: proc(t: ^testing.T) {
	c_sha := "cccccccccccccccccccccccccccccccccccccccc"
	r_sha := "1111111111111111111111111111111111111111"
	r2_sha := "2222222222222222222222222222222222222222"
	original := release.Commit{c_sha, "feat!: x"}
	revert := release.Commit{r_sha, "Revert \"feat!: x\"\n\nThis reverts commit cccccccccccccccccccccccccccccccccccccccc."}
	again := release.Commit{r2_sha, "Revert \"Revert\"\n\nThis reverts commit 1111111111111111111111111111111111111111."}

	both := release.commits_effective({original, revert})
	testing.expect_value(t, len(both), 0)
	testing.expect_value(t, release.commits_bump_of(both), release.Bump.Patch)

	restored := release.commits_effective({original, revert, again})
	testing.expect_value(t, len(restored), 1)

	if len(restored) == 1 {
		testing.expect_value(t, restored[0].sha, c_sha)
	}

	outside := release.commits_effective({revert})
	testing.expect_value(t, len(outside), 1)
}

@(test)
stable_break_compares_stable_lines :: proc(t: ^testing.T) {
	header := "# header\n# header\n"
	base := strings.concatenate({header, "stable\tA\tproc\tproc()\nstable\tB\tproc\tproc()\ninternal\tC\tproc\tproc()\n"}, context.temp_allocator)

	_, _, recorded := release.stable_break("# header\ninternal\tC\tproc\tproc()\n", base)
	testing.expect(t, !recorded)

	removed := strings.concatenate({header, "stable\tA\tproc\tproc()\ninternal\tC\tproc\tproc()\n"}, context.temp_allocator)
	missing, reordered, recorded_removed := release.stable_break(base, removed)
	testing.expect(t, recorded_removed)
	testing.expect(t, !reordered)
	testing.expect_value(t, len(missing), 1)

	if len(missing) == 1 {
		testing.expect_value(t, missing[0], "stable\tB\tproc\tproc()")
	}

	changed := strings.concatenate({header, "stable\tA\tproc\tproc()\nstable\tB\tproc\tproc(x: int)\ninternal\tC\tproc\tproc()\n"}, context.temp_allocator)
	missing, _, _ = release.stable_break(base, changed)
	testing.expect_value(t, len(missing), 1)

	if len(missing) == 1 {
		testing.expect_value(t, missing[0], "stable\tB\tproc\tproc()")
	}

	added := strings.concatenate({header, "stable\tA\tproc\tproc()\nstable\tB\tproc\tproc()\nstable\tD\tproc\tproc()\n"}, context.temp_allocator)
	missing, reordered, _ = release.stable_break(base, added)
	testing.expect_value(t, len(missing), 0)
	testing.expect(t, !reordered)

	swapped := strings.concatenate({header, "stable\tB\tproc\tproc()\nstable\tA\tproc\tproc()\ninternal\tC\tproc\tproc()\n"}, context.temp_allocator)
	missing, reordered, _ = release.stable_break(base, swapped)
	testing.expect_value(t, len(missing), 0)
	testing.expect(t, reordered)

	internal := strings.concatenate({header, "stable\tA\tproc\tproc()\nstable\tB\tproc\tproc()\ninternal\tC\tproc\tproc(y: int)\n"}, context.temp_allocator)
	missing, reordered, _ = release.stable_break(base, internal)
	testing.expect_value(t, len(missing), 0)
	testing.expect(t, !reordered)
}

@(test)
release_gate_requires_a_breaking_marker :: proc(t: ^testing.T) {
	missing := []string{"stable\tB\tproc\tproc()"}

	message := release.release_gate(.Minor, false, missing, false, true, "v0.1.0", "v0.1.0..abc")
	testing.expect(t, strings.contains(message, "stable\tB\tproc\tproc()"))
	testing.expect(t, strings.contains(message, "BREAKING CHANGE"))

	testing.expect_value(t, release.release_gate(.Major, false, missing, false, true, "v0.1.0", "r"), "")
	testing.expect_value(t, release.release_gate(.Minor, true, missing, false, true, "v0.1.0", "r"), "")
	testing.expect_value(t, release.release_gate(.Minor, false, missing, false, false, "v0.1.0", "r"), "")
	testing.expect_value(t, release.release_gate(.Patch, false, nil, false, true, "v0.1.0", "r"), "")
	testing.expect(t, release.release_gate(.Patch, false, nil, true, true, "v0.1.0", "r") != "")
}

@(test)
push_classify_names_the_problem :: proc(t: ^testing.T) {
	kind, _ := release.push_classify(2, true)
	testing.expect_value(t, kind, release.Push_Kind.Release_Merge)

	not_merge, message := release.push_classify(1, true)
	testing.expect_value(t, not_merge, release.Push_Kind.Not_A_Merge)
	testing.expect(t, strings.contains(message, "not a merge commit"))
	testing.expect(t, strings.contains(message, "docs/releases.md"))

	kind, _ = release.push_classify(2, false)
	testing.expect_value(t, kind, release.Push_Kind.Not_From_Develop)

	kind, _ = release.push_classify(3, true)
	testing.expect_value(t, kind, release.Push_Kind.Not_A_Merge)
}

scratch_git :: proc(dir: string, arguments: ..string) -> string {
	all := make([dynamic]string, context.temp_allocator)
	append(&all, "-c", "user.name=t", "-c", "user.email=t@example.invalid")
	append(&all, "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false")
	append(&all, ..arguments)

	return release.git(dir, ..all[:])
}

// scratch_release builds main with v0.1.0 holding two stable lines, a develop
// commit with the given subject that drops B, and the merge of develop into
// main. It returns the merge commit.
scratch_release :: proc(t: ^testing.T, dir, subject: string, fork := true) -> string {
	folder, _ := os.join_path({dir, "api"}, context.temp_allocator)
	snapshot, _ := os.join_path({folder, "async.txt"}, context.temp_allocator)
	scratch_git(dir, "init", "-b", "main")
	testing.expect(t, os.make_directory(folder) == nil)

	if fork {
		testing.expect(t, os.write_entire_file(os.join_path({dir, "ODIN_COMMIT"}, context.temp_allocator) or_else "", "0123456789abcdef\n") == nil)
	}

	testing.expect(t, os.write_entire_file(snapshot, "# header\n# header\nstable\tA\tproc\tproc()\nstable\tB\tproc\tproc()\n") == nil)
	scratch_git(dir, "add", "-A")
	scratch_git(dir, "commit", "-m", "feat: first")
	scratch_git(dir, "tag", "v0.1.0")
	scratch_git(dir, "branch", "develop")
	scratch_git(dir, "switch", "develop")
	testing.expect(t, os.write_entire_file(snapshot, "# header\n# header\nstable\tA\tproc\tproc()\n") == nil)
	scratch_git(dir, "add", "-A")
	scratch_git(dir, "commit", "-m", subject)
	scratch_git(dir, "switch", "main")
	scratch_git(dir, "merge", "--no-ff", "develop", "-m", "Merge pull request #1 from o/develop")
	scratch_git(dir, "update-ref", "refs/remotes/origin/develop", "develop")

	return scratch_git(dir, "rev-parse", "HEAD")
}

without_release :: proc(tag: string) -> bool {
	return false
}

with_release :: proc(tag: string) -> bool {
	return true
}

@(test)
publish_plan_in_a_scratch_repository :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)

	{
		dir, _ := os.make_directory_temp("", "release-*", context.temp_allocator)
		defer os.remove_all(dir)
		sha := scratch_release(t, dir, "fix: drop B")
		plan := release.publish_plan(dir, sha, without_release)
		testing.expect_value(t, plan.action, release.Publish_Action.Refuse)
		testing.expect(t, strings.contains(plan.message, "BREAKING CHANGE"))
	}

	{
		dir, _ := os.make_directory_temp("", "release-*", context.temp_allocator)
		defer os.remove_all(dir)
		sha := scratch_release(t, dir, "fix!: drop B")
		plan := release.publish_plan(dir, sha, without_release)
		testing.expect_value(t, plan.action, release.Publish_Action.Publish)
		testing.expect_value(t, plan.tag, "v0.2.0")
		testing.expect_value(t, plan.previous, "v0.1.0")
	}

	{
		dir, _ := os.make_directory_temp("", "release-*", context.temp_allocator)
		defer os.remove_all(dir)
		sha := scratch_release(t, dir, "fix!: drop B")
		scratch_git(dir, "tag", "v0.2.0")
		plan := release.publish_plan(dir, sha, without_release)
		testing.expect_value(t, plan.action, release.Publish_Action.Create_Release)
		testing.expect_value(t, plan.tag, "v0.2.0")
		plan = release.publish_plan(dir, sha, with_release)
		testing.expect_value(t, plan.action, release.Publish_Action.Nothing)
	}

	{
		dir, _ := os.make_directory_temp("", "release-*", context.temp_allocator)
		defer os.remove_all(dir)
		scratch_release(t, dir, "fix!: drop B")
		scratch_git(dir, "commit", "--allow-empty", "-m", "fix: direct")
		sha := scratch_git(dir, "rev-parse", "HEAD")
		plan := release.publish_plan(dir, sha, without_release)
		testing.expect_value(t, plan.action, release.Publish_Action.Refuse)
		testing.expect(t, strings.contains(plan.message, "not a merge commit"))
	}
}

@(test)
publish_notes_name_the_odin_fork_commit :: proc(t: ^testing.T) {
	dir, _ := os.make_directory_temp("", "release-*", context.temp_allocator)
	defer os.remove_all(dir)
	sha := scratch_release(t, dir, "fix!: drop B")
	plan := release.publish_plan(dir, sha, without_release)
	testing.expect_value(t, plan.action, release.Publish_Action.Publish)
	testing.expect_value(t, plan.notes, "Built and tested with the Odin fork github.com/dvrd/Odin at 0123456789abcdef.")

	line, found := release.fork_notes(dir, sha)
	testing.expect(t, found)
	testing.expect_value(t, line, plan.notes)
}

@(test)
publish_refuses_a_commit_without_odin_commit :: proc(t: ^testing.T) {
	dir, _ := os.make_directory_temp("", "release-*", context.temp_allocator)
	defer os.remove_all(dir)
	sha := scratch_release(t, dir, "fix!: drop B", fork = false)

	_, found := release.fork_notes(dir, sha)
	testing.expect(t, !found)

	plan := release.publish_plan(dir, sha, without_release)
	testing.expect_value(t, plan.action, release.Publish_Action.Refuse)
	testing.expect(t, strings.contains(plan.message, "ODIN_COMMIT"))
}
