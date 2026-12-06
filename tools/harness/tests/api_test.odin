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

API_FIXTURE_EXPECTED :: tool.API_SNAPSHOT_HEADER + `Again	alias	cap.Again
Again	target	alias Base
Base	alias	cap.Base
Base	target	struct
Base.id	field	int
COUNT	const	untyped integer
Config	struct	struct
Config.endpoint	field	string
Config.a	field	int
Config.b	field	int
Config.base	field	using cap.Base
DEFAULTS	const	Config
Failure	union	union #shared_nil
Failure	variant	Kind
Failure	variant	cap.Fault
Gone	alias	cap.Missing
Gone	target	unresolved
Handler	type	#type proc(c: ^Config) -> bool
Ids	type	distinct [4]u8
Kind	enum	enum u8
Kind.First	member	-
Kind.Second	member	= 4
Kind.Third	member	-
LEVEL	const	cap.Level
Limits	alias	cap.Limits
Limits	target	struct
Limits.bytes	field	u64
Limits.streams	field	u64
Max	alias	cap.MAX
Max	target	untyped integer
NAME	const	untyped string
NEG	const	time.Duration
RATIO	const	untyped float
TIMEOUT	const	type_of(time.Second)
WINDOW	const	untyped integer
Wait	alias	time.Second
begin	proc	proc(c: ^Config, deadline := time.Duration(0), name: string = "x  y") -> Failure
counter	var	u64
make_limits	alias	cap.limits_make
make_limits	target	proc(bytes: u64) -> Limits
names	var	[1]string
step	group	proc
step	procedure	step_a
step	procedure	step_b
step_a	proc	proc(c: ^Config)
step_b	proc	proc(k: Kind)
`

api_fixture_root :: proc(t: ^testing.T, files: []Fixture_File) -> string {
	root, err := os.make_directory_temp("", "harness-api-*", context.temp_allocator)
	testing.expect(t, err == nil)
	testing.expect(t, os.make_directory_all(strings.concatenate({root, "/src/cap"}, context.temp_allocator)) == nil)

	for file in files {
		path := strings.concatenate({root, "/", file.path}, context.temp_allocator)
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
		"Kind.First\tmember\t-\nKind.Second\tmember\t= 4\n",
		"Kind.Second\tmember\t= 4\nKind.First\tmember\t-\n",
		1,
		context.temp_allocator,
	)
	testing.expect(t, os.write_entire_file(snapshot, transmute([]u8)reordered) == nil)
	testing.expect(t, !tool.api_snapshot_valid(root))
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
