package http

// One alternative service from an Alt-Svc field value (RFC 7838 section 3).
// protocol is the raw ALPN token as sent (percent-encoding is not decoded:
// "h3" stays "h3"). host is empty when the alternative is on the origin's
// host; an IPv6 host has its brackets removed. Strings borrow the parsed value.
Alt_Svc :: struct {
	protocol: string,
	host:     string,
	port:     int,
	max_age:  u32,
	persist:  bool,
}

// The freshness lifetime of an alternative without an "ma" parameter.
ALT_SVC_DEFAULT_MAX_AGE :: 86400

// Parses an Alt-Svc field value into out. "clear" returns clear = true and no
// alternatives. A malformed value returns .Invalid_Header and count 0. Every
// alternative is validated; those past len(out) are dropped. Unknown parameters
// are ignored, ma is clamped to max(u32), and persist is set by "persist=1".
alt_svc_parse :: proc(value: string, out: []Alt_Svc) -> (count: int, clear: bool, error: Error) {
	at := alt_svc_ows(value, 0)
	end := len(value)

	for end > at && (value[end - 1] == ' ' || value[end - 1] == '\t') {
		end -= 1
	}

	if value[at:end] == "clear" {
		return 0, true, {}
	}

	seen := 0

	for at < end {
		if value[at] == ',' {
			at = alt_svc_ows(value, at + 1)
			continue
		}

		entry: Alt_Svc
		ok: bool
		entry, at, ok = alt_svc_alternative(value, at, end)
		if !ok {
			return 0, false, .Invalid_Header
		}

		seen += 1
		if count < len(out) {
			out[count] = entry
			count += 1
		}

		at = alt_svc_ows(value, at)
		if at < end {
			if value[at] != ',' {
				return 0, false, .Invalid_Header
			}
		}
	}

	if seen == 0 {
		return 0, false, .Invalid_Header
	}

	return count, false, {}
}

@(private)
alt_svc_ows :: proc(value: string, at: int) -> int {
	i := at

	for i < len(value) && (value[i] == ' ' || value[i] == '\t') {
		i += 1
	}

	return i
}

@(private)
alt_svc_token :: proc(value: string, at, end: int) -> (string, int) {
	i := at

	for i < end && is_token_char(rune(value[i])) {
		i += 1
	}

	return value[at:i], i
}

// A quoted-string starting at value[at] == '"'. raw is its content without
// the quotes; escaped reports a quoted-pair inside it.
@(private)
alt_svc_quoted :: proc(value: string, at, end: int) -> (raw: string, next: int, escaped, ok: bool) {
	if at >= end || value[at] != '"' {
		return
	}

	i := at + 1

	for i < end {
		c := value[i]

		switch {
		case c == '"':
			return value[at + 1:i], i + 1, escaped, true
		case c == '\\':
			if i + 1 >= end || !alt_svc_qdtext(value[i + 1], true) {
				return
			}

			escaped = true
			i += 2
		case alt_svc_qdtext(c, false):
			i += 1
		case:
			return
		}
	}

	return
}

// RFC 9110 section 5.6.4 qdtext (or quoted-pair content when pair is set).
@(private)
alt_svc_qdtext :: proc(c: u8, pair: bool) -> bool {
	if c == '\t' || c == ' ' || c >= 0x80 {
		return true
	}

	if c < 0x21 || c == 0x7f {
		return false
	}

	return pair || (c != '"' && c != '\\')
}

@(private)
alt_svc_alternative :: proc(value: string, at, end: int) -> (entry: Alt_Svc, next: int, ok: bool) {
	protocol, i := alt_svc_token(value, at, end)

	if len(protocol) == 0 || i >= end || value[i] != '=' {
		return
	}

	authority, after, escaped, quoted := alt_svc_quoted(value, i + 1, end)

	if !quoted || escaped {
		return
	}

	host, port, authority_ok := alt_svc_authority(authority)

	if !authority_ok {
		return
	}

	entry = {
		protocol = protocol,
		host     = host,
		port     = port,
		max_age  = ALT_SVC_DEFAULT_MAX_AGE,
	}

	i = after
	for {
		j := alt_svc_ows(value, i)

		if j >= end || value[j] != ';' {
			break
		}

		j = alt_svc_ows(value, j + 1)
		name: string
		name, j = alt_svc_token(value, j, end)
		if len(name) == 0 || j >= end || value[j] != '=' {
			return
		}

		j += 1
		parameter: string
		if j < end && value[j] == '"' {
			parameter_escaped, parameter_ok: bool
			parameter, j, parameter_escaped, parameter_ok = alt_svc_quoted(value, j, end)
			if !parameter_ok {
				return
			}

			if parameter_escaped && (alt_svc_name_is(name, "ma") || alt_svc_name_is(name, "persist")) {
				return
			}

		} else {
			parameter, j = alt_svc_token(value, j, end)
			if len(parameter) == 0 {
				return
			}
		}

		if alt_svc_name_is(name, "ma") {
			age, age_ok := alt_svc_delta_seconds(parameter)

			if !age_ok {
				return
			}

			entry.max_age = age
		} else if alt_svc_name_is(name, "persist") {
			entry.persist = parameter == "1"
		}

		i = j
	}

	return entry, i, true
}

@(private)
alt_svc_name_is :: proc(name, want: string) -> bool {
	if len(name) != len(want) {
		return false
	}

	for i in 0 ..< len(name) {
		c := name[i]

		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}

		if c != want[i] {
			return false
		}
	}

	return true
}

// delta-seconds (RFC 9111 section 1.2.2), clamped to max(u32).
@(private)
alt_svc_delta_seconds :: proc(text: string) -> (u32, bool) {
	if len(text) == 0 {
		return 0, false
	}

	total: u64
	for i in 0 ..< len(text) {
		if !is_digit(text[i]) {
			return 0, false
		}

		if total <= u64(max(u32)) {
			total = total * 10 + u64(text[i] - '0')
		}
	}

	return u32(min(total, u64(max(u32)))), true
}

// alt-authority = [ uri-host ] ":" port. The host is a reg-name, an IPv4
// address or a bracketed IPv6 address; brackets are removed.
@(private)
alt_svc_authority :: proc(authority: string) -> (host: string, port: int, ok: bool) {
	colon := -1

	if len(authority) > 0 && authority[0] == '[' {
		close := -1

		for i in 1 ..< len(authority) {
			if authority[i] == ']' {
				close = i
				break
			}
		}

		if close < 2 || close + 1 >= len(authority) || authority[close + 1] != ':' {
			return
		}

		for i in 1 ..< close {
			c := authority[i]

			if !(is_alphanumeric(c) || c == ':' || c == '.') {
				return
			}
		}

		host = authority[1:close]
		colon = close + 1
	} else {
		for i := len(authority) - 1; i >= 0; i -= 1 {
			if authority[i] == ':' {
				colon = i
				break
			}
		}

		if colon < 0 {
			return
		}

		host = authority[:colon]
		for i in 0 ..< len(host) {
			c := host[i]

			if c == ':' || c == '[' || c == ']' || is_authority_forbidden(rune(c)) {
				return
			}
		}
	}

	digits := authority[colon + 1:]

	if len(digits) == 0 || len(digits) > 5 {
		return
	}

	for i in 0 ..< len(digits) {
		if !is_digit(digits[i]) {
			return
		}

		port = port * 10 + int(digits[i] - '0')
	}

	if port == 0 || port > 65535 {
		return "", 0, false
	}

	return host, port, true
}
