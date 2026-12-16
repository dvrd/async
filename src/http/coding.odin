package http

import "core:strings"

Content_Coding :: enum {
	Identity,
	Gzip,
	Brotli,
}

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

Accept_Encoding :: struct {
	gzip, brotli, identity, star: int,
	present, valid:               bool,
}

accept_encoding_from_value :: proc(value: string) -> Accept_Encoding {
	choice := accept_encoding_empty()
	choice.present = true
	if !accept_encoding_parse(&choice, value) do return accept_encoding_malformed()
	return choice
}

accept_encoding_from_headers :: proc(headers: []Header) -> Accept_Encoding {
	choice := accept_encoding_empty()

	for header in headers {
		if !ascii_equal_fold(header.name, "Accept-Encoding") do continue
		choice.present = true
		if !accept_encoding_parse(&choice, header.value) do return accept_encoding_malformed()
	}

	return choice
}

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

accept_encoding_empty :: proc() -> Accept_Encoding {
	return { gzip = -1, brotli = -1, identity = -1, star = -1, valid = true }
}

accept_encoding_malformed :: proc() -> Accept_Encoding {
	return { gzip = -1, brotli = -1, identity = -1, star = -1, present = true }
}

accept_encoding_quality :: proc(choice: Accept_Encoding, explicit: int) -> int {
	quality := explicit

	if quality < 0 do quality = max(choice.star, 0)
	if quality <= 0 do return 0
	if choice.identity > quality do return 0
	return quality
}

accept_encoding_parse :: proc(choice: ^Accept_Encoding, value: string) -> bool {
	index := 0

	for index < len(value) {
		for index < len(value) && (is_blank(value[index]) || value[index] == ',') {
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

		for cursor < len(value) && is_blank(value[cursor]) {
			cursor += 1
		}

		if cursor < len(value) && value[cursor] == ';' {
			cursor += 1
			for cursor < len(value) && is_blank(value[cursor]) {
				cursor += 1
			}

			if cursor + 1 >= len(value) { return false }
			if (value[cursor] != 'q' && value[cursor] != 'Q') { return false }
			if value[cursor + 1] != '=' { return false }

			parsed, consumed, ok := accept_encoding_qvalue(value[cursor + 2:])

			if !ok do return false
			quality = parsed
			cursor += 2 + consumed
			index = cursor
		}

		if index < len(value) && !is_blank(value[index]) && value[index] != ',' {
			return false
		}

		accept_encoding_record(choice, name, quality)
	}

	return true
}

accept_encoding_qvalue :: proc(value: string) -> (q, consumed: int, ok: bool) {
	if len(value) == 0 do return
	index := 1

	switch value[0] {
	case '1':
		q = 1000
		if index < len(value) && value[index] == '.' {
			index += 1
			for digits := 0;
			    digits < 3 && index < len(value) && is_digit(value[index]);
			    digits += 1 {
				if value[index] != '0' do return
				index += 1
			}
		}
	case '0':
		if index < len(value) && value[index] == '.' {
			index += 1
			weight := 100

			for digits := 0;
			    digits < 3 && index < len(value) && is_digit(value[index]);
			    digits += 1 {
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
