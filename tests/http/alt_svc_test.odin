package http

import "core:testing"

@(test)
alt_svc_parse_reads_alternatives_and_parameters :: proc(t: ^testing.T) {
	out: [4]Alt_Svc
	count, clear, error := alt_svc_parse(`h3=":443"; ma=3600, h3-29="alt.example:8443";persist=1 , h2="[::1]:443"`, out[:])
	testing.expect_value(t, error.kind, Error_Kind.None)
	testing.expect(t, !clear)
	testing.expect_value(t, count, 3)
	testing.expect_value(t, out[0], Alt_Svc{protocol = "h3", host = "", port = 443, max_age = 3600})
	testing.expect_value(
		t,
		out[1],
		Alt_Svc{protocol = "h3-29", host = "alt.example", port = 8443, max_age = ALT_SVC_DEFAULT_MAX_AGE, persist = true},
	)
	testing.expect_value(t, out[2], Alt_Svc{protocol = "h2", host = "::1", port = 443, max_age = 86400})

	// Unknown parameters, quoted parameter values, upper-case names, an
	// overflowing ma and empty list elements.
	count, clear, error = alt_svc_parse(` , h3=":8443"; v="1,2"; MA=99999999999; Persist=0 ,`, out[:])
	testing.expect_value(t, error.kind, Error_Kind.None)
	testing.expect_value(t, count, 1)
	testing.expect_value(t, out[0], Alt_Svc{protocol = "h3", port = 8443, max_age = max(u32)})
}

@(test)
alt_svc_parse_reports_clear_and_drops_alternatives_past_out :: proc(t: ^testing.T) {
	count, clear, error := alt_svc_parse(" clear ", nil)
	testing.expect(t, clear && count == 0 && error.kind == .None)

	one: [1]Alt_Svc
	count, clear, error = alt_svc_parse(`h3=":443", h3=":444"`, one[:])
	testing.expect(t, !clear && count == 1 && error.kind == .None)
	testing.expect_value(t, one[0].port, 443)

	// Alternatives past out are still validated.
	count, clear, error = alt_svc_parse(`h3=":443", h3=":0"`, one[:])
	testing.expect_value(t, error.kind, Error_Kind.Invalid_Header)
	testing.expect_value(t, count, 0)
}

@(test)
alt_svc_parse_refuses_malformed_values :: proc(t: ^testing.T) {
	out: [2]Alt_Svc
	for value in ([]string {
			"",
			" , ",
			"Clear",
			"clear, h3=\":443\"",
			"h3",
			"h3=",
			"h3=:443",
			"h3=\":443",
			"h3=\"443\"",
			"h3=\":\"",
			"h3=\":65536\"",
			"h3=\":0\"",
			"h3=\":4a3\"",
			"h3=\"a\\b:443\"",
			"h3=\"a b:443\"",
			"h3=\"[::1:443\"",
			"h3=\"[]:443\"",
			"=\":443\"",
			"h3=\":443\" h2=\":443\"",
			"h3=\":443\"; ma",
			"h3=\":443\"; ma=",
			"h3=\":443\"; ma=-1",
			"h3=\":443\"; ma=1h",
			"h3=\":443\"; =1",
			"h3=\":443\"; v=\"unterminated",
		}) {
		count, clear, error := alt_svc_parse(value, out[:])
		testing.expectf(t, error.kind == .Invalid_Header && count == 0 && !clear, "%q: %v %v %v", value, count, clear, error.kind)
	}
}
