package hpack

import rt "base:runtime"
import "core:testing"

// Original linear scan of indices 1..static+dynamic, the oracle for encoder_find.
find_reference :: proc(table: ^Table, field: Field) -> (full, name: u64) {
	scratch: [256]u8

	for index := u64(1); index <= STATIC_TABLE_SIZE + u64(table._count); index += 1 {
		candidate, _ := table_get(table, index, scratch[:])

		if candidate.name == field.name {
			if name == 0 {
				name = index
			}

			if candidate.value == field.value {
				return index, name
			}
		}
	}

	return 0, name
}

@(test)
hpack_static_find_matches_linear_scan :: proc(t: ^testing.T) {
	empty: Table
	testing.expect_value(t, table_init(&empty, 0, {}).kind, Error_Kind.None)
	defer table_destroy(&empty)
	values := [?]string{"", "GET", "POST", "/", "/index.html", "http", "https", "200", "204", "206", "304", "400", "404", "500", "gzip, deflate", "gzip", "x"}

	for row in HPACK_STATIC_TABLE {
		probes := [?]string{row.name, "", "x", "ages", "Age", "acceptt"}

		for name in probes {
			for value in values {
				field := Field {
					name  = name,
					value = value,
				}
				want_full, want_name := find_reference(&empty, field)
				got_full, got_name := encoder_find(&empty, field)
				testing.expectf(
					t,
					want_full == got_full && want_name == got_name,
					"%q=%q want (%d,%d) got (%d,%d)",
					name,
					value,
					want_full,
					want_name,
					got_full,
					got_name,
				)
			}
		}
	}
}

@(test)
hpack_encoder_find_with_dynamic_entries :: proc(t: ^testing.T) {
	table: Table
	testing.expect_value(t, table_init(&table, 4096, rt.heap_allocator()).kind, Error_Kind.None)
	defer table_destroy(&table)
	inserted := [?]Field {
		{"x-a", "1", false},
		{":method", "PATCH", false},
		{"x-a", "2", false},
		{"cookie", "k=v", false},
		{"x-b", "", false},
	}

	for field in inserted {
		testing.expect_value(t, table_insert(&table, field).kind, Error_Kind.None)
	}

	probes := [?]Field {
		{"x-a", "1", false},
		{"x-a", "2", false},
		{"x-a", "3", false},
		{":method", "PATCH", false},
		{":method", "GET", false},
		{"cookie", "k=v", false},
		{"cookie", "", false},
		{"x-b", "", false},
		{"x-c", "", false},
		{"", "", false},
	}

	for field in probes {
		want_full, want_name := find_reference(&table, field)
		got_full, got_name := encoder_find(&table, field)
		testing.expectf(
			t,
			want_full == got_full && want_name == got_name,
			"%q=%q want (%d,%d) got (%d,%d)",
			field.name,
			field.value,
			want_full,
			want_name,
			got_full,
			got_name,
		)
	}
}
