package tools_tests

import tool ".."
import "core:os"
import "core:strings"
import "core:testing"

Fixture_File :: struct {
	path, text: string,
}

API_FIXTURE_ROOT :: `package fixture

import "core:time"
import cap "cap"

// A comment that must not show.
Config :: struct {
	endpoint:   string,
	a, b:       int,
	_hidden:    int,
	using base: cap.Base,
}

Kind :: enum u8 {
	First,
	Second = 4,
	Third,
}

Failure :: union #shared_nil {
	Kind,
	cap.Fault,
}

begin :: proc(
	c: ^Config,
	deadline := time.Duration(0),
	name: string = "x  y",
) -> Failure {
	return nil
}

step_a :: proc(c: ^Config) {}
step_b :: proc(k: Kind) {}

step :: proc {
	step_a,
	step_b,
}

Limits :: cap.Limits
make_limits :: cap.limits_make
Base :: cap.Base
Again :: cap.Again
Gone :: cap.Missing
Max :: cap.MAX
Wait :: time.Second

COUNT :: 8
WINDOW :: 1 << 24 - 16
RATIO :: 0.5
NAME :: "fixture"
TIMEOUT :: 5 * time.Second
NEG :: time.Duration(-1)
DEFAULTS :: Config{endpoint = "a"}
LEVEL :: cap.Level.Best

Handler :: #type proc(c: ^Config) -> bool
Ids :: distinct [4]u8

counter: u64 = 1
names := [1]string{"a"}

@(private)
hidden :: proc() {}

when ODIN_TEST {
	probe: proc()
}
`

API_FIXTURE_CAPSULE :: `package cap

Limits :: struct {
	bytes, streams: u64,
}

Base :: struct {
	id: int,
}

Fault :: enum {
	None,
	Lost,
}

Level :: enum {
	Fast,
	Best,
}

Again :: Base

MAX    :: 1024

limits_make :: proc(bytes: u64) -> Limits {
	return {bytes = bytes}
}
`

API_FIXTURE_EXPECTED :: tool.API_SNAPSHOT_HEADER + `internal	Again	alias	cap.Again
internal	Again	target	alias Base
internal	Base	alias	cap.Base
internal	Base	target	struct
internal	Base.id	field	int
internal	COUNT	const	untyped integer
internal	Config	struct	struct
internal	Config.endpoint	field	string
internal	Config.a	field	int
internal	Config.b	field	int
internal	Config.base	field	using cap.Base
internal	DEFAULTS	const	Config
internal	Failure	union	union #shared_nil
internal	Failure	variant	Kind
internal	Failure	variant	cap.Fault
internal	Gone	alias	cap.Missing
internal	Gone	target	unresolved
internal	Handler	type	#type proc(c: ^Config) -> bool
internal	Ids	type	distinct [4]u8
internal	Kind	enum	enum u8
internal	Kind.First	member	-
internal	Kind.Second	member	= 4
internal	Kind.Third	member	-
internal	LEVEL	const	cap.Level
internal	Limits	alias	cap.Limits
internal	Limits	target	struct
internal	Limits.bytes	field	u64
internal	Limits.streams	field	u64
internal	Max	alias	cap.MAX
internal	Max	target	untyped integer
internal	NAME	const	untyped string
internal	NEG	const	time.Duration
internal	RATIO	const	untyped float
internal	TIMEOUT	const	type_of(time.Second)
internal	WINDOW	const	untyped integer
internal	Wait	alias	time.Second
internal	begin	proc	proc(c: ^Config, deadline := time.Duration(0), name: string = "x  y") -> Failure
internal	counter	var	u64
internal	make_limits	alias	cap.limits_make
internal	make_limits	target	proc(bytes: u64) -> Limits
internal	names	var	[1]string
internal	step	group	proc
internal	step	procedure	step_a
internal	step	procedure	step_b
internal	step_a	proc	proc(c: ^Config)
internal	step_b	proc	proc(k: Kind)
`

api_fixture_root :: proc(t: ^testing.T, files: []Fixture_File) -> string {
	root, err := os.make_directory_temp("", "harness-api-*", context.temp_allocator)
	testing.expect(t, err == nil)

	for file in files {
		path := strings.concatenate({root, "/", file.path}, context.temp_allocator)
		testing.expect(t, os.make_directory_all(path[:strings.last_index_byte(path, '/')]) == nil)
		testing.expect(t, os.write_entire_file(path, transmute([]u8)file.text) == nil)
	}

	return root
}

API_FIXTURE_FILES := [?]Fixture_File{{"src/fixture.odin", API_FIXTURE_ROOT}, {"src/cap/cap.odin", API_FIXTURE_CAPSULE}}

@(test)
api_snapshot_records_what_freezes :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	root := api_fixture_root(t, API_FIXTURE_FILES[:])
	defer os.remove_all(root)

	testing.expect_value(t, tool.api_snapshot(root), API_FIXTURE_EXPECTED)
}

@(test)
api_snapshot_valid_rejects_a_reorder :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	root := api_fixture_root(t, API_FIXTURE_FILES[:])
	defer os.remove_all(root)

	testing.expect(t, os.make_directory_all(strings.concatenate({root, "/api"}, context.temp_allocator)) == nil)
	snapshot := strings.concatenate({root, "/", tool.API_SNAPSHOT}, context.temp_allocator)

	testing.expect(t, os.write_entire_file(snapshot, transmute([]u8)tool.api_snapshot(root)) == nil)
	testing.expect(t, tool.api_snapshot_valid(root))

	reordered, _ := strings.replace(
		tool.api_snapshot(root),
		"internal\tKind.First\tmember\t-\ninternal\tKind.Second\tmember\t= 4\n",
		"internal\tKind.Second\tmember\t= 4\ninternal\tKind.First\tmember\t-\n",
		1,
		context.temp_allocator,
	)
	testing.expect(t, os.write_entire_file(snapshot, transmute([]u8)reordered) == nil)
	testing.expect(t, !tool.api_snapshot_valid(root))
	testing.expect_value(
		t,
		strings.join(tool.api_snapshot_report(root), "\n"),
		"The internal tier of the root API differs from api/async.txt:\n" +
		"The same lines of the internal tier are in a different order: a field, a member, a variant or a procedure moved.\n" +
		"If the change is intended, run task api:update and commit it.",
	)
}

api_fixture_with_list :: proc(t: ^testing.T, list: string) -> string {
	files := [?]Fixture_File {
		{"src/fixture.odin", API_FIXTURE_ROOT},
		{"src/cap/cap.odin", API_FIXTURE_CAPSULE},
		{tool.API_STABLE_NAMES, list},
	}

	return api_fixture_root(t, files[:])
}

API_FIXTURE_TIERED :: tool.API_SNAPSHOT_HEADER + `stable	Config	struct	struct
stable	Config.endpoint	field	string
stable	Config.a	field	int
stable	Config.b	field	int
stable	Config.base	field	using cap.Base
stable	Failure	union	union #shared_nil
stable	Failure	variant	Kind
stable	Failure	variant	cap.Fault
stable	Kind	enum	enum u8
stable	Kind.First	member	-
stable	Kind.Second	member	= 4
stable	Kind.Third	member	-
stable	Limits	alias	cap.Limits
stable	Limits	target	struct
stable	begin	proc	proc(c: ^Config, deadline := time.Duration(0), name: string = "x  y") -> Failure
internal	Again	alias	cap.Again
internal	Again	target	alias Base
internal	Base	alias	cap.Base
internal	Base	target	struct
internal	Base.id	field	int
internal	COUNT	const	untyped integer
internal	DEFAULTS	const	Config
internal	Gone	alias	cap.Missing
internal	Gone	target	unresolved
internal	Handler	type	#type proc(c: ^Config) -> bool
internal	Ids	type	distinct [4]u8
internal	LEVEL	const	cap.Level
internal	Limits.bytes	field	u64
internal	Limits.streams	field	u64
internal	Max	alias	cap.MAX
internal	Max	target	untyped integer
internal	NAME	const	untyped string
internal	NEG	const	time.Duration
internal	RATIO	const	untyped float
internal	TIMEOUT	const	type_of(time.Second)
internal	WINDOW	const	untyped integer
internal	Wait	alias	time.Second
internal	counter	var	u64
internal	make_limits	alias	cap.limits_make
internal	make_limits	target	proc(bytes: u64) -> Limits
internal	names	var	[1]string
internal	step	group	proc
internal	step	procedure	step_a
internal	step	procedure	step_b
internal	step_a	proc	proc(c: ^Config)
internal	step_b	proc	proc(k: Kind)
`

@(test)
api_snapshot_marks_tiers :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	root := api_fixture_with_list(t, "# The stable names.\nConfig\nFailure\nKind\nopaque Limits\nbegin\n")
	defer os.remove_all(root)

	testing.expect_value(t, tool.api_snapshot(root), API_FIXTURE_TIERED)
}

@(test)
api_stable_names_rejects_bad_lists :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	Case :: struct {
		list, problem: string,
	}

	cases := [?]Case {
		{"Kind\nCOUNT\n", "api/stable-names.txt:2: COUNT is out of order (sorted by name, byte order)"},
		{"Kind\nKind\n", "api/stable-names.txt:2: Kind is listed twice"},
		{"# A comment.\n\nopaquely Kind\n", `api/stable-names.txt:3: expected "Name" or "opaque Name"`},
		{"Kind\nNope\n", "api/stable-names.txt:2: Nope is not a public root name (renamed or removed? a stable name changes only in a major release)"},
		{"hidden\n", "api/stable-names.txt:1: hidden is not a public root name (renamed or removed? a stable name changes only in a major release)"},
	}

	for c in cases {
		root := api_fixture_with_list(t, c.list)
		defer os.remove_all(root)

		problems := tool.api_stable_names_problems(root)
		testing.expect_value(t, strings.join(problems, "\n"), c.problem)
		testing.expect(t, !tool.api_stable_names_valid(root))
	}
}

@(test)
api_stable_closure_names_internal :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	Case :: struct {
		list:     string,
		problems: []string,
	}

	cases := [?]Case {
		{
			"begin\n",
			{
				`api/stable-names.txt: begin (stable) names Config, which is internal; list it as "Config" or "opaque Config"`,
				`api/stable-names.txt: begin (stable) names Failure, which is internal; list it as "Failure" or "opaque Failure"`,
			},
		},
		{
			"Config\nopaque Failure\nKind\nbegin\n",
			{`api/stable-names.txt: Config (stable) names Base, which is internal; list it as "Base" or "opaque Base"`},
		},
		{"Base\nConfig\nopaque Failure\nKind\nbegin\n", {}},
		{"opaque Config\nopaque Failure\nKind\nbegin\n", {}},
		{
			"opaque Config\nFailure\nKind\nbegin\n",
			{"api/stable-names.txt: Failure (stable) names cap.Fault, a capsule type with no root name; alias it in src/async.odin and list it"},
		},
		{"opaque Limits\n", {}},
		{
			"make_limits\n",
			{`api/stable-names.txt: make_limits (stable) names Limits, which is internal; list it as "Limits" or "opaque Limits"`},
		},
		{"opaque Limits\nmake_limits\n", {}},
	}

	for c in cases {
		root := api_fixture_with_list(t, c.list)
		defer os.remove_all(root)

		problems := tool.api_stable_names_problems(root)
		testing.expect_value(t, strings.join(problems, "\n"), strings.join(c.problems, "\n"))
		testing.expect_value(t, tool.api_stable_names_valid(root), len(c.problems) == 0)
	}
}

API_UNNAMED_ROOT :: `package fixture

import cap "cap"

Policy :: cap.Policy
Base :: cap.Base
`

API_UNNAMED_CAPSULE :: `package cap

Policy :: struct {
	early: ^Early,
	same:  Same,
	limit: int,
}

Early :: struct {
	on: bool,
}

Base :: struct {
	id: int,
}

Same :: Base
`

@(test)
api_stable_closure_rejects_unnamed_capsule_types :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	Case :: struct {
		list:     string,
		problems: []string,
	}

	cases := [?]Case {
		{
			"Policy\n",
			{
				`api/stable-names.txt: Policy (stable) names Base, which is internal; list it as "Base" or "opaque Base"`,
				"api/stable-names.txt: Policy.early (stable) names cap.Early, a capsule type with no root name; alias it in src/async.odin and list it",
			},
		},
		{
			"Base\nPolicy\n",
			{"api/stable-names.txt: Policy.early (stable) names cap.Early, a capsule type with no root name; alias it in src/async.odin and list it"},
		},
		{"opaque Policy\n", {}},
	}

	for c in cases {
		files := [?]Fixture_File {
			{"src/fixture.odin", API_UNNAMED_ROOT},
			{"src/cap/cap.odin", API_UNNAMED_CAPSULE},
			{tool.API_STABLE_NAMES, c.list},
		}
		root := api_fixture_root(t, files[:])
		defer os.remove_all(root)

		testing.expect_value(t, strings.join(tool.api_stable_names_problems(root), "\n"), strings.join(c.problems, "\n"))
	}
}

@(test)
api_snapshot_valid_reports_the_tier :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	root := api_fixture_with_list(t, "Config\nFailure\nKind\nopaque Limits\nbegin\n")
	defer os.remove_all(root)

	snapshot := strings.concatenate({root, "/", tool.API_SNAPSHOT}, context.temp_allocator)
	testing.expect(t, os.write_entire_file(snapshot, transmute([]u8)tool.api_snapshot(root)) == nil)
	testing.expect_value(t, len(tool.api_snapshot_report(root)), 0)

	changed, _ := strings.replace(
		tool.api_snapshot(root),
		"internal\tCOUNT\tconst\tuntyped integer\n",
		"internal\tCOUNT\tconst\tuntyped float\n",
		1,
		context.temp_allocator,
	)
	testing.expect(t, os.write_entire_file(snapshot, transmute([]u8)changed) == nil)
	testing.expect(t, !tool.api_snapshot_valid(root))
	testing.expect_value(
		t,
		strings.join(tool.api_snapshot_report(root), "\n"),
		"The internal tier of the root API differs from api/async.txt:\n" +
		"- internal\tCOUNT\tconst\tuntyped float\n" +
		"+ internal\tCOUNT\tconst\tuntyped integer\n" +
		"If the change is intended, run task api:update and commit it.",
	)

	changed, _ = strings.replace(
		tool.api_snapshot(root),
		"stable\tKind.Second\tmember\t= 4\n",
		"stable\tKind.Second\tmember\t= 5\n",
		1,
		context.temp_allocator,
	)
	testing.expect(t, os.write_entire_file(snapshot, transmute([]u8)changed) == nil)
	testing.expect_value(
		t,
		strings.join(tool.api_snapshot_report(root), "\n"),
		"The stable tier of the root API differs from api/async.txt (the v1 promise: from v1.0.0 a removed or changed stable line needs a major release):\n" +
		"- stable\tKind.Second\tmember\t= 5\n" +
		"+ stable\tKind.Second\tmember\t= 4\n" +
		"If the change is intended, run task api:update and commit it.",
	)
}

@(test)
api_normalize_collapses_layout :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	Case :: struct {
		text, normal: string,
	}

	cases := [?]Case {
		{"proc(\n\ta: int,\n\tb := \"x  y\",\n) -> int", "proc(a: int, b := \"x  y\") -> int"},
		{"[1]string{ ALPN_HTTP1 }", "[1]string{ALPN_HTTP1}"},
		{"union  #shared_nil", "union #shared_nil"},
	}

	for c in cases {
		testing.expect_value(t, tool.api_normalize(c.text), c.normal)
	}
}

@(test)
api_const_type_reads_the_value :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	Case :: struct {
		value, type: string,
	}

	cases := [?]Case {
		{"64", "untyped integer"},
		{"1 << 24 - 16", "untyped integer"},
		{"0x10c", "untyped integer"},
		{"65_536", "untyped integer"},
		{"0.5", "untyped float"},
		{"\"h2\"", "untyped string"},
		{"30 * time.Second", "type_of(time.Second)"},
		{"16 * mem.Kilobyte", "type_of(mem.Kilobyte)"},
		{"time.Duration(-1)", "time.Duration"},
		{"compress_api.Brotli_Level(11)", "compress_api.Brotli_Level"},
		{"deflate.Deflate_Level.Best", "deflate.Deflate_Level"},
		{"Deadline{at = max(i64), epoch = 0}", "Deadline"},
		{"time.Time{_nsec = max(i64)}", "time.Time"},
		{"WS_Ops{.Read}", "WS_Ops"},
	}

	for c in cases {
		testing.expect_value(t, tool.api_const_type(c.value), c.type)
	}
}

@(test)
api_line_references_skip_declared_names :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	public: map[string]bool

	for name in ([]string{"Config", "Kind", "step", "names"}) {
		public[name] = true
	}

	Case :: struct {
		detail, references: string,
	}

	cases := [?]Case {
		{"proc(c: ^Config, step, names: bool) -> Kind", "Config Kind"},
		{"proc(c: Config, names: int) -> (step: Kind)", "Config Kind"},
		{"proc(Config, Kind)", "Config Kind"},
		{"proc(a: Config, step: Kind)", "Config Kind"},
		{"proc(s: step) -> names", "step names"},
	}

	for c in cases {
		line := tool.Api_Line {
			declaration = "begin",
			detail      = c.detail,
		}
		references, _ := tool.api_line_references(line, public, {})
		testing.expect_value(t, strings.join(references[:], " "), c.references)
	}
}

ZERO_FIXTURE_CAPSULE :: `package cap

Mode :: enum {
	None,
	Closed,
}

Cause :: enum {
	Closed,
	Open,
}

Code :: enum u32 {
	No_Error = 0,
	Broken,
}

Error :: union #shared_nil {
	Mode,
}
`

ZERO_FIXTURE_ROOT :: `package fixture

import "core:net"
import cap "cap"

Local :: enum {
	None = 0,
	Late,
}

Error :: union #shared_nil {
	Local,
	net.Network_Error,
	cap.Mode,
}
`

ZERO_FIXTURE_BAD_ROOT :: `package fixture

import "core:net"
import cap "cap"

Local :: enum {
	Late,
	None,
}

Error :: union #shared_nil {
	Local,
	net.Network_Error,
	cap.Cause,
	cap.Code,
}
`

@(test)
zero_none_report_accepts_enums_that_start_with_none :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	root := api_fixture_root(t, {{"src/fixture.odin", ZERO_FIXTURE_ROOT}, {"src/cap/cap.odin", ZERO_FIXTURE_CAPSULE}})
	defer os.remove_all(root)

	testing.expect_value(t, len(tool.zero_none_report(root)), 0)
}

@(test)
zero_none_report_names_an_enum_that_starts_with_another_member :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	root := api_fixture_root(t, {{"src/fixture.odin", ZERO_FIXTURE_BAD_ROOT}, {"src/cap/cap.odin", ZERO_FIXTURE_CAPSULE}})
	defer os.remove_all(root)

	report := tool.zero_none_report(root)

	testing.expect_value(t, len(report), 3)
	testing.expect_value(
		t,
		strings.join(report, "\n"),
		"src/cap/cap.odin: Cause is a variant of a union #shared_nil and starts with Closed, so a value of it compares equal to nil: start it with None\n" +
		"src/cap/cap.odin: Code is a variant of a union #shared_nil and starts with No_Error, so a value of it compares equal to nil: start it with None\n" +
		"src/fixture.odin: Local is a variant of a union #shared_nil and starts with Late, so a value of it compares equal to nil: start it with None",
	)
}

@(test)
api_snapshot_resolves_a_platform_name_by_file_name :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	files := [?]Fixture_File {
		{"src/fixture.odin", "package fixture\n\nimport cap \"cap\"\n\nmark :: cap.mark\n"},
		{"src/cap/z_posix.odin", "package cap\n\nmark :: proc(socket: int) {}\n"},
	}
	root := api_fixture_root(t, files[:])
	defer os.remove_all(root)

	stub := strings.concatenate({root, "/src/cap/a_stub.odin"})
	testing.expect(t, os.write_entire_file(stub, "package cap\n\nmark :: proc(_: int) {}\n") == nil)

	testing.expect(t, strings.contains(tool.api_snapshot(root), "internal\tmark\ttarget\tproc(_: int)\n"))
}
