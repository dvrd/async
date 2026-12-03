package http

import "core:strings"

// A content coding this library encodes and decodes (RFC 9110 section 8.4.1).
Content_Coding :: enum {
	Identity,
	Gzip,
	Brotli,
}

// The coding's token for Content-Encoding: "identity", "gzip" or "br".
content_coding_token :: proc(coding: Content_Coding) -> string {
	switch coding {
	case .Gzip:
		return "gzip"
	case .Brotli:
		return "br"
	case .Identity:
	}

	return "identity"
}

// Accept-Encoding preferences as q-values in thousandths; -1 means the coding
// is not listed. present: a field was seen. valid: false after a malformed
// value, in which case the caller stays identity and adds no Vary.
Accept_Encoding :: struct {
	gzip, brotli, identity, star: int,
	present, valid:               bool,
}

// Parses one Accept-Encoding field value. The first entry for a coding wins.
accept_encoding_from_value :: proc(value: string) -> Accept_Encoding {
	choice := accept_encoding_empty()
	choice.present = true
	if !accept_encoding_parse(&choice, value) do return accept_encoding_malformed()
	return choice
}

// Parses every Accept-Encoding field in headers, matching names without regard
// to case, as one list. x-gzip counts as gzip.
accept_encoding_from_headers :: proc(headers: []Header) -> Accept_Encoding {
	choice := accept_encoding_empty()

	for header in headers {
		if !ascii_equal_fold(header.name, "Accept-Encoding") do continue
		choice.present = true
		if !accept_encoding_parse(&choice, header.value) do return accept_encoding_malformed()
	}

	return choice
}

// The coding to use among offered: the highest acceptable q-value, Brotli on a
// tie. Identity when the field is absent or malformed, or nothing offered is
// acceptable. A coding not listed takes the wildcard's q-value; one ranked
// below identity loses to it.
accept_encoding_negotiate :: proc(
	choice: Accept_Encoding,
	offered := bit_set[Content_Coding]{ .Gzip, .Brotli },
) -> Content_Coding {
	if !choice.present || !choice.valid do return .Identity
	brotli, gzip := 0, 0

	if .Brotli in offered do brotli = accept_encoding_quality(choice, choice.brotli)
	if .Gzip in offered do gzip = accept_encoding_quality(choice, choice.gzip)
	if brotli > 0 && brotli >= gzip do return .Brotli
	if gzip > 0 do return .Gzip
	return .Identity
}

// Parses a Content-Encoding field value naming one coding: identity, gzip,
// x-gzip or br, without regard to case or surrounding whitespace. ok is false
// for any other coding, an empty value or a list.
content_encoding_parse :: proc(value: string) -> (coding: Content_Coding, ok: bool) {
	name := strings.trim(value, " \t")

	switch {
	case ascii_equal_fold(name, "identity"):
		return .Identity, true
	case ascii_equal_fold(name, "gzip"), ascii_equal_fold(name, "x-gzip"):
		return .Gzip, true
	case ascii_equal_fold(name, "br"):
		return .Brotli, true
	}

	return .Identity, false
}

// What a request's own fields say about a client's automatic decoding, on
// every protocol. caller_accept: the request carries Accept-Encoding, so the
// caller chose the codings and reads the body as sent; the client adds none
// and decodes nothing for it, as Go's transport does. ranged: the request
// carries Range, so the client offers no coding (a range of a coded
// representation cannot be decoded on its own, RFC 9110 section 15.3.7).
request_coding_fields :: proc(headers: []Header) -> (caller_accept, ranged: bool) {
	for header in headers {
		switch {
		case ascii_equal_fold(header.name, "Accept-Encoding"):
			caller_accept = true
		case ascii_equal_fold(header.name, "Range"):
			ranged = true
		}
	}

	return
}

@(private)
accept_encoding_empty :: proc() -> Accept_Encoding {
	return { gzip = -1, brotli = -1, identity = -1, star = -1, valid = true }
}

@(private)
accept_encoding_malformed :: proc() -> Accept_Encoding {
	return { gzip = -1, brotli = -1, identity = -1, star = -1, present = true }
}

// Effective q-value of one coding: explicit, else the wildcard, else refused.
// An identity entry ranked above the coding makes identity the better answer.
@(private)
accept_encoding_quality :: proc(choice: Accept_Encoding, explicit: int) -> int {
	quality := explicit

	if quality < 0 do quality = max(choice.star, 0)
	if quality <= 0 do return 0
	if choice.identity > quality do return 0
	return quality
}

@(private)
accept_encoding_blank :: proc(c: u8) -> bool {
	return c == ' ' || c == '\t'
}

// #( codings [ OWS ";" OWS "q=" qvalue ] ), with empty list elements allowed.
@(private)
accept_encoding_parse :: proc(choice: ^Accept_Encoding, value: string) -> bool {
	index := 0

	for index < len(value) {
		for index < len(value) && (accept_encoding_blank(value[index]) || value[index] == ',') {
			index += 1
		}

		if index >= len(value) do return true
		start := index

		if value[index] == '*' {
			index += 1
		} else {
			for index < len(value) && is_token_char(rune(value[index])) {
				index += 1
			}

			if index == start do return false
		}

		name := value[start:index]
		quality := 1000
		cursor := index

		for cursor < len(value) && accept_encoding_blank(value[cursor]) {
			cursor += 1
		}

		if cursor < len(value) && value[cursor] == ';' {
			cursor += 1
			for cursor < len(value) && accept_encoding_blank(value[cursor]) {
				cursor += 1
			}

			if cursor + 1 >= len(value) || (value[cursor] != 'q' && value[cursor] != 'Q') || value[cursor + 1] != '=' {
				return false
			}

			parsed, consumed, ok := accept_encoding_qvalue(value[cursor + 2:])

			if !ok do return false
			quality = parsed
			cursor += 2 + consumed
			index = cursor
		}

		// The element ends here: whitespace or a comma comes next.
		if index < len(value) && !accept_encoding_blank(value[index]) && value[index] != ',' {
			return false
		}

		accept_encoding_record(choice, name, quality)
	}

	return true
}

// qvalue = ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] ), in thousandths.
@(private)
accept_encoding_qvalue :: proc(value: string) -> (q, consumed: int, ok: bool) {
	if len(value) == 0 do return
	index := 1

	switch value[0] {
	case '1':
		q = 1000
		if index < len(value) && value[index] == '.' {
			index += 1
			for digits := 0; digits < 3 && index < len(value) && is_digit(value[index]); digits += 1 {
				if value[index] != '0' do return
				index += 1
			}
		}
	case '0':
		if index < len(value) && value[index] == '.' {
			index += 1
			weight := 100

			for digits := 0; digits < 3 && index < len(value) && is_digit(value[index]); digits += 1 {
				q += int(value[index] - '0') * weight
				weight /= 10
				index += 1
			}
		}
	case:
		return
	}

	if index < len(value) && is_digit(value[index]) do return 0, 0, false
	return q, index, true
}

@(private)
accept_encoding_record :: proc(choice: ^Accept_Encoding, name: string, q: int) {
	slot: ^int
	switch {
	case name == "*":
		slot = &choice.star
	case ascii_equal_fold(name, "gzip"), ascii_equal_fold(name, "x-gzip"):
		slot = &choice.gzip
	case ascii_equal_fold(name, "br"):
		slot = &choice.brotli
	case ascii_equal_fold(name, "identity"):
		slot = &choice.identity
	case:
		return
	}

	if slot^ < 0 do slot^ = q
}
