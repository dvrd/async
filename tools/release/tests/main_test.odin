package release_tests

import release ".."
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
