package http

import "core:testing"

@(test)
conditional_entity_tag_grammar_and_weak_comparison :: proc(t: ^testing.T) {
	for item in ([]struct {
			value:          string,
			matches, valid: bool,
		} {
			{`"abc"`, true, true},
			{`W/"abc"`, true, true},
			{`"ABC"`, false, true},
			{`"a,b", W/"abc"`, true, true},
			{" \t*\t", true, true},
			{`, , "abc", ,`, true, true},
			{`""`, false, true},
			{`"a\b"`, false, true},
			{`"abc", broken`, false, false},
			{`"abc" "other"`, false, false},
			{`w/"abc"`, false, false},
			{`W/ "abc"`, false, false},
			{`"abc`, false, false},
			{`*, "abc"`, false, false},
			{`"abc", *`, false, false},
			{"\"abc\", \"bad\tvalue\"", false, false},
			{"", false, false},
			{", ,", false, false},
		}) {
		matches, valid := if_none_match(item.value, `"abc"`)
		testing.expect_value(t, matches, item.matches)
		testing.expect_value(t, valid, item.valid)
	}
}

@(test)
conditional_weak_current_entity_tag_matches :: proc(t: ^testing.T) {
	for item in ([]struct {
			value:          string,
			matches, valid: bool,
		}{{`W/"abc"`, true, true}, {`"abc"`, true, true}, {`"other", W/"abc"`, true, true}, {`W/"other"`, false, true}}) {
		matches, valid := if_none_match(item.value, `W/"abc"`)
		testing.expect_value(t, matches, item.matches)
		testing.expect_value(t, valid, item.valid)
	}
}
