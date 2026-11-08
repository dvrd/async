package async

import "core:mem"
import "core:net"

DNS_Name :: struct {
	bytes: [255]u8,
	count: int,
}

@(private)
dns_u16 :: proc(p: []u8, i: int) -> int {return int(p[i]) << 8 | int(p[i + 1])}
@(private)
dns_put16 :: proc(p: []u8, i, v: int) {p[i] = u8(v >> 8); p[i + 1] = u8(v)}
@(private)
dns_lower :: proc(c: u8) -> u8 {return c + 32 if c >= 'A' && c <= 'Z' else c}
@(private)
dns_equal :: proc(a, b: ^DNS_Name) -> bool {
	if a.count != b.count do return false
	for i in 0 ..< a.count {if dns_lower(a.bytes[i]) != dns_lower(b.bytes[i]) do return false}
	return true
}
@(private)
dns_host :: proc(host: string, out: ^DNS_Name) -> bool {
	name := host
	if len(name) > 0 && name[len(name) - 1] == '.' do name = name[:len(name) - 1]
	if len(name) == 0 || len(name) > 253 do return false
	label := 0
	for c, i in transmute([]u8)name {
		if c == '.' {
			if label == 0 || label > 63 do return false; label = 0
		} else {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') do return false
			label += 1
		}
		out.bytes[i] = dns_lower(c)
	}
	if label == 0 || label > 63 do return false
	out.count = len(name); return true
}

// A bounded, allocation-free decoder. Backward pointers plus a step cap reject
// indirect compression cycles and keep attacker-controlled work finite.
@(private)
dns_read_name :: proc(p: []u8, start: int, out: ^DNS_Name) -> (int, bool) {
	if start < 0 || start >= len(p) do return 0, false
	cur, used, n, expanded := start, 0, 0, 0
	jumped := false
	for _ in 0 ..< 256 {
		if cur >= len(p) do return 0, false
		v := int(p[cur])
		if v == 0 {
			if !jumped do used += 1; out.count = n; return used, expanded + 1 <= 255
		}
		if v & 0xc0 == 0xc0 {
			if cur + 1 >= len(p) do return 0, false
			target := (v & 63) << 8 | int(p[cur + 1]); if target >= cur do return 0, false
			if !jumped do used += 2
			cur = target; jumped = true; continue
		}
		if v > 63 || v > len(p) - cur - 1 do return 0, false
		expanded += v + 1
		if expanded >= 255 do return 0, false
		if n > 0 {
			out.bytes[n] = '.'; n += 1
		}
		if n + v > 253 do return 0, false
		for c in p[cur + 1:cur + 1 + v] {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') do return 0, false
		}
		copy(out.bytes[n:n + v], p[cur + 1:cur + 1 + v]); n += v
		if !jumped do used += v + 1
		cur += v + 1
	}
	return 0, false
}

@(private)
dns_encode :: proc(q: ^DNS_Query) {
	p := q._work.tx; dns_put16(p, 0, int(q._ids[q._sent])); dns_put16(p, 2, 0x100)
	for i in 4 ..< 12 {p[i] = 0}; p[5] = 1
	n := &q._work.aliases[q._aliases - 1]; at, label := 12, 0
	p[at] = 0; at += 1
	for c in n.bytes[:n.count] {
		if c == '.' {
			p[at - label - 1] = u8(label); label = 0; p[at] = 0
		} else {
			label += 1; p[at] = c
		}; at += 1
	}
	p[at - label - 1] = u8(label); p[at] = 0; at += 1
	dns_put16(p, at, q._type); dns_put16(p, at + 2, 1); q._tx_count = at + 4
	q._id = q._ids[q._sent]; q._sent += 1
}

@(private)
DNS_RR :: struct {
	owner:                  DNS_Name,
	kind, class, data, end: int,
}
@(private)
dns_rr :: proc(p: []u8, at: int) -> (DNS_RR, bool) {
	r: DNS_RR
	n, ok := dns_read_name(p, at, &r.owner)
	if !ok || n > len(p) - at || len(p) - at - n < 10 do return {}, false
	h := at + n; r.kind = dns_u16(p, h); r.class = dns_u16(p, h + 2); r.data = h + 10
	size := dns_u16(p, h + 8); if size > len(p) - r.data do return {}, false
	r.end = r.data + size; return r, true
}

// Ignore means the datagram does not belong to this question. Matching but
// malformed responses fail closed. Authority/additional records are validated
// structurally but never supply addresses.
@(private)
dns_decode :: proc(q: ^DNS_Query, p: []u8) -> DNS_Status {
	if len(p) < 2 || dns_u16(p, 0) != int(q._id) do return .Ignore
	if len(p) < 12 do return .Malformed
	flags := dns_u16(p, 2)
	if flags & 0x8000 == 0 || flags & 0x7800 != 0 || flags & 0x0040 != 0 || dns_u16(p, 4) != 1 do return .Malformed
	question: DNS_Name; n, ok := dns_read_name(p, 12, &question)
	if !ok || len(p) - 12 - n < 4 do return .Malformed
	if !dns_equal(&question, &q._work.aliases[q._aliases - 1]) || dns_u16(p, 12 + n) != q._type || dns_u16(p, 14 + n) != 1 do return .Ignore
	if flags & 0x200 != 0 do return .Truncated
	rcode := flags & 15
	if rcode == 3 do return .Name_Error
	if rcode == 2 || rcode == 5 do return .Retry
	if rcode != 0 do return .Response_Error
	answers := dns_u16(p, 6); total := answers + dns_u16(p, 8) + dns_u16(p, 10)
	if total > 64 do return .Limit
	start := 16 + n; cur := start
	for _ in 0 ..< total {
		rr, valid := dns_rr(p, cur); if !valid do return .Malformed; cur = rr.end
	}
	if cur != len(p) do return .Malformed
	// Re-scan the bounded answer section for each link: answer ordering is not
	// trusted and no record table allocation is needed.
	for _ in 0 ..< 9 {
		current := &q._work.aliases[q._aliases - 1]
		alias: DNS_Name; have_alias, have_address, have_requested_address := false, false, false
		cur = start
		for _ in 0 ..< answers {
			rr, _ := dns_rr(p, cur); cur = rr.end
			if rr.class != 1 || !dns_equal(&rr.owner, current) do continue
			if rr.kind == 5 {
				target: DNS_Name; size, valid := dns_read_name(p, rr.data, &target)
				if !valid || rr.data + size != rr.end || target.count == 0 do return .Malformed
				if have_alias && !dns_equal(&alias, &target) do return .Malformed
				alias = target; have_alias = true
			}
			// CNAME coexistence is invalid with either address family,
			// independently of which family this question can collect.
			if rr.kind == 1 || rr.kind == 28 {
				expected := 4 if rr.kind == 1 else 16
				if rr.end - rr.data != expected do return .Malformed
				have_address = true
				if rr.kind == q._type do have_requested_address = true
			}
		}
		if have_alias && have_address do return .Malformed
		if have_alias {
			for i in 0 ..< q._aliases {if dns_equal(&alias, &q._work.aliases[i]) do return .Alias_Cycle}
			if q._aliases >= len(q._work.aliases) || q._aliases >= 9 do return .Limit
			q._work.aliases[q._aliases] = alias; q._aliases += 1; continue
		}
		if !have_requested_address {
			return .Follow_Alias if q._aliases > q._question_aliases else .No_Data
		}
		cur = start
		for _ in 0 ..< answers {
			rr, _ := dns_rr(p, cur); cur = rr.end
			if rr.class != 1 || rr.kind != q._type || !dns_equal(&rr.owner, current) do continue
			if q._count >= len(q._work.results) do return .Limit
			address: net.Address
			if q._type == 1 {
				a: net.IP4_Address; copy(mem.slice_to_bytes(a[:]), p[rr.data:rr.end]); address = a
			} else {
				a: net.IP6_Address; copy(mem.slice_to_bytes(a[:]), p[rr.data:rr.end]); address = a
			}
			q._work.results[q._count] = {address, q._port}; q._count += 1
		}
		return .Success
	}
	return .Limit
}
