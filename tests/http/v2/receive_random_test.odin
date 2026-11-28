package http2

// The receive path under a random peer (from the review of plan 079): a peer
// that obeys the windows it reads from the server's output, against an
// application that reads, drops, resets, reaps and changes
// SETTINGS_INITIAL_WINDOW_SIZE at random. After every round it checks the
// exact connection accounting (the budget is the connection window, held
// credit, discard credit, every stream's unread octets and the credit in
// progress), the peer's view of the windows against ours, unread octets
// within the budget and each stream's window, allocation within
// receive_buffer_slack, and that every frame the server writes is well
// formed; at the end, that every stream the application read has window
// again and that the allocator is back at zero. Each run logs its seed
// first, and every failure names it.

import rt "base:runtime"
import "core:log"
import "core:mem"
import "core:testing"

@(private = "file")
NS :: 512

@(private = "file")
Rz :: struct {
	c:            Connection,
	inbox:        [dynamic]u8,
	at:           int,
	out:          [dynamic]u8,
	parsed:       int,
	rng:          u64,
	conn_avail:   i64,
	peer_iw:      i64,
	settings_rx:  int,
	stream_avail: [NS]i64,
	peer_open:    [NS]bool,
	opened:       [NS]bool,
	handles:      [NS]Stream_Handle,
	dropped:      [NS]bool,
	sent:         [NS]i64,
	got:          [NS]i64,
	next_id:      u32,
	scratch:      [70000]u8,
	budget:       i64,
	max_unread:   i64,
	max_alloc:    int,
	max_stream:   i64,
	delay_parse:  bool,
	terminal:     bool,
	t:            ^testing.T,
	iw_changes:   int,
	checks:       int,
	max_iw:       i64,
	seed:         u64,
}

@(private = "file")
rz_rand :: proc(f: ^Rz, n: int) -> int {
	f.rng ~= f.rng << 13
	f.rng ~= f.rng >> 7
	f.rng ~= f.rng << 17
	if n <= 0 {
		return 0
	}
	return int(f.rng % u64(n))
}

@(private = "file")
rz_frame :: proc(f: ^Rz, kind: u8, flags: u8, stream: u32, payload: []u8) {
	n := len(payload)
	header := [9]u8{u8(n >> 16), u8(n >> 8), u8(n), kind, flags, u8(stream >> 24), u8(stream >> 16), u8(stream >> 8), u8(stream)}
	append(&f.inbox, ..header[:])
	append(&f.inbox, ..payload)
}

@(private = "file")
rz_get32 :: proc(b: []u8) -> u32 {
	return u32(b[0]) << 24 | u32(b[1]) << 16 | u32(b[2]) << 8 | u32(b[3])
}

@(private = "file")
rz_take :: proc(f: ^Rz) -> bool {
	progress := false
	for {
		parts: [8][]u8
		token, count := connection_output_gather(&f.c, parts[:])
		if count == 0 {
			break
		}
		n := 0
		for part in parts[:count] {
			append(&f.out, ..part)
			n += len(part)
		}
		assert(connection_output_advance(&f.c, token, n).kind == .None)
		progress = true
	}
	if f.delay_parse {
		return progress
	}
	for f.parsed + 9 <= len(f.out) {
		b := f.out[f.parsed:]
		n := int(b[0]) << 16 | int(b[1]) << 8 | int(b[2])
		if f.parsed + 9 + n > len(f.out) {
			break
		}
		testing.expectf(f.t, n <= 16384, "seed %d: frame of %d octets past the peer's max frame size, type %d", f.seed, n, b[3])
		id := rz_get32(b[5:9]) & 0x7fffffff
		payload := b[9:9 + n]
		switch b[3] {
		case 8:
			testing.expectf(f.t, n == 4, "seed %d: WINDOW_UPDATE of length %d", f.seed, n)
			increment := i64(rz_get32(payload) & 0x7fffffff)
			testing.expectf(f.t, increment >= 1, "seed %d: WINDOW_UPDATE increment %d on %d", f.seed, increment, id)
			if id == 0 {
				f.conn_avail += increment
				testing.expectf(f.t, f.conn_avail <= 0x7fffffff, "seed %d: connection window %d", f.seed, f.conn_avail)
				testing.expectf(f.t, f.conn_avail <= f.budget, "seed %d: peer connection window %d above budget %d", f.seed, f.conn_avail, f.budget)
			} else if int(id) < NS {
				f.stream_avail[id] += increment
				testing.expectf(f.t, f.stream_avail[id] <= 0x7fffffff, "seed %d: stream %d window %d", f.seed, id, f.stream_avail[id])
				f.max_stream = max(f.max_stream, f.stream_avail[id])
			}
		case 6:
			testing.expectf(f.t, n == 8, "seed %d: PING of length %d", f.seed, n)
		case 3:
			testing.expectf(f.t, n == 4, "seed %d: RST_STREAM of length %d", f.seed, n)
			if int(id) < NS {
				f.peer_open[id] = false
			}
		case 7:
			f.terminal = true
		case 4:
			testing.expectf(f.t, n % 6 == 0, "seed %d: SETTINGS of length %d", f.seed, n)
			if b[4] & 1 == 0 {
				f.settings_rx += 1
				for i := 0; i + 6 <= n; i += 6 {
					if u16(payload[i]) << 8 | u16(payload[i + 1]) == 4 {
						iw := i64(rz_get32(payload[i + 2:i + 6]))
						for &avail in f.stream_avail {
							avail += iw - f.peer_iw
						}
						f.peer_iw = iw
					}
				}
				rz_frame(f, 4, 1, 0, nil)
			}
		}
		f.parsed += 9 + n
	}
	return progress
}

@(private = "file")
rz_round :: proc(f: ^Rz) -> bool {
	progress := rz_take(f)
	if f.at < len(f.inbox) {
		result := connection_feed(&f.c, f.inbox[f.at:], 1 << 20)
		if result.error.kind != .None {
			log.errorf("seed %d: feed error %v", f.seed, result.error)
			f.terminal = true
		}
		f.at += result.consumed
		progress = progress || result.consumed > 0
		if result.status == .Backpressure && result.reason == .Metadata {
			stats, _ := connection_stats(&f.c)
			if stats.metadata_capacity < stats.max_stream_capacity {
				assert(connection_reserve_streams(&f.c, min(stats.max_stream_capacity, 2 * stats.metadata_capacity)).kind == .None)
				progress = true
			}
		}
	}
	for {
		view, ok := connection_poll(&f.c)
		if !ok {
			break
		}
		progress = true
		#partial switch event in view.payload {
		case Headers_Event:
			if int(event.wire_stream_id) < NS {
				f.handles[event.wire_stream_id] = event.stream
			}
		case Data_Event:
			id := event.wire_stream_id
			f.handles[id] = event.stream
			switch rz_rand(f, 4) {
			case 0:
			// leave unread
			case 1:
				n, _ := connection_read(&f.c, event.stream, f.scratch[:rz_rand(f, int(event.octets) + 1)])
				f.got[id] += i64(n)
			case:
				n, _ := connection_read(&f.c, event.stream, f.scratch[:])
				f.got[id] += i64(n)
			}
		case Terminal_Event:
			f.terminal = true
		}
		assert(connection_event_release(&f.c, view.token).kind == .None)
	}
	idle := connection_feed(&f.c, nil, 1 << 20)
	if idle.error.kind != .None {
		log.errorf("seed %d: idle feed error %v", f.seed, idle.error)
		f.terminal = true
	}
	flushed := connection_flush(&f.c, 1 << 20)
	life := connection_lifecycle(&f.c, 1 << 20)
	if life.error.kind != .None || flushed.error.kind != .None {
		log.errorf("seed %d: lifecycle error %v, flush error %v", f.seed, life.error, flushed.error)
		f.terminal = true
	}
	if idle.status == .Yield || flushed.status == .Yield || life.status == .Yield {
		progress = true
	}
	return rz_take(f) || progress
}

@(private = "file")
rz_settle :: proc(f: ^Rz) {
	for _ in 0 ..< 2000 {
		if !rz_round(f) {
			return
		}
	}
	testing.expectf(f.t, false, "seed %d: the engine did not settle", f.seed)
}

// Exact connection accounting: every octet of the budget is in the window the
// peer may use, held credit, discard credit, a pending credit transaction, a
// frame being processed, or a stream's unread buffer.
@(private = "file")
rz_check :: proc(f: ^Rz) {
	s := f.c._state
	r := &s._inbound
	unread := i64(0)
	allocated, holding := 0, 0
	f.max_iw = max(f.max_iw, i64(s._local_settings._acknowledged.initial_window_size))
	for runtime in s._runtime {
		if runtime == nil {
			continue
		}
		b := runtime._receive_buffer._bytes
		unread += i64(b)
		allocated += runtime._receive_buffer._allocated
		if runtime._receive_buffer._allocated > 0 {
			holding += 1
		}
		if runtime._handle != {} && b > 0 {
			window := f.max_iw + runtime._receive_grown
			testing.expectf(f.t, i64(b) <= window, "seed %d: stream %d unread %d > window %d", f.seed, runtime._handle.stream_id, b, window)
		}
	}
	slack := receive_buffer_slack(int(unread), holding)
	testing.expectf(f.t, allocated <= int(unread) + slack, "seed %d: %d allocated for %d unread, over the slack %d", f.seed, allocated, unread, slack)
	f.max_unread = max(f.max_unread, unread)
	f.max_alloc = max(f.max_alloc, allocated)
	testing.expectf(f.t, unread <= f.budget, "seed %d: unread %d > budget %d", f.seed, unread, f.budget)
	total := r._receive_window + r._receive_held + i64(r._discard_credit) + unread
	tx := r._credit
	if tx.source == .Padding && tx.phase == .Connection_Update {
		total += i64(tx.amount)
	}
	if tx.source == .Connection_Discard && (tx.phase == .Stream_Update || tx.phase == .Commit) {
		total -= i64(tx.amount)
	}
	if r._frame_connection_charged && !r._data_committed {
		total += i64(r._header.length)
	}
	if !f.terminal {
		testing.expectf(f.t, total == f.budget,
			"seed %d: accounting %d != budget %d (window %d held %d discard %d unread %d tx %v charged %v committed %v)", f.seed,
			total,
			f.budget,
			r._receive_window,
			r._receive_held,
			r._discard_credit,
			unread,
			tx.phase,
			r._frame_connection_charged,
			r._data_committed,
		)
	}
	f.checks += 1
	// The peer's view of the connection window, once both sides saw all.
	if !f.delay_parse && f.at == len(f.inbox) && f.parsed == len(f.out) && !f.terminal {
		testing.expectf(f.t, f.conn_avail == r._receive_window, "seed %d: peer connection window %d, ours %d", f.seed, f.conn_avail, r._receive_window)
		stats, _ := connection_stats(&f.c)
		if stats.local_settings_pending == 0 {
			for id in 1 ..< NS {
				if !f.peer_open[id] || f.handles[id] == {} {
					continue
				}
				runtime := receive_runtime(s, f.handles[id])
				if runtime == nil {
					continue
				}
				info, _ := stream_map_get(&s._streams, f.handles[id])
				if info.state != .Open && info.state != .Half_Closed_Local {
					continue
				}
				testing.expectf(f.t, f.stream_avail[id] == runtime._receive_window, "seed %d: stream %d peer window %d ours %d", f.seed, id, f.stream_avail[id], runtime._receive_window)
			}
		}
	}
}

@(private = "file")
rz_open :: proc(f: ^Rz) {
	id := f.next_id
	if int(id) >= NS {
		return
	}
	f.next_id += 2
	block := [6]u8{0x83, 0x87, 0x84, 0x41, 0x01, 'a'}
	rz_frame(f, 1, FLAG_END_HEADERS, id, block[:])
	f.peer_open[id] = true
	f.opened[id] = true
	f.stream_avail[id] = f.peer_iw
}

@(private = "file")
rz_data :: proc(f: ^Rz, id: u32) {
	avail := min(f.conn_avail, f.stream_avail[id], 16384)
	if avail < 0 {
		avail = 0
	}
	padded := rz_rand(f, 4) == 0 && avail >= 2
	total := 0
	if rz_rand(f, 30) != 0 {
		total = rz_rand(f, int(avail) + 1)
		if rz_rand(f, 3) == 0 {
			total = int(avail)
		}
	}
	end := rz_rand(f, 40) == 0
	if total == 0 && !end && !padded {
		total = min(1, int(avail))
		if total == 0 {
			return
		}
	}
	payload: [16384]u8
	flags := u8(FLAG_END_STREAM if end else 0)
	if padded && total >= 1 {
		pad := rz_rand(f, total)
		payload[0] = u8(min(pad, 255))
		pad = int(payload[0])
		data := total - 1 - pad
		for i in 0 ..< data {
			payload[1 + i] = u8(f.sent[id] + i64(i))
		}
		flags |= FLAG_PADDED
	} else {
		for i in 0 ..< total {
			payload[i] = u8(f.sent[id] + i64(i))
		}
	}
	rz_frame(f, 0, flags, id, payload[:total])
	f.conn_avail -= i64(total)
	f.stream_avail[id] -= i64(total)
	f.sent[id] += i64(total)
	if end {
		f.peer_open[id] = false
	}
}

@(private = "file")
rz_app :: proc(f: ^Rz) {
	s := f.c._state
	id := u32(1 + 2 * rz_rand(f, NS / 2))
	if int(id) >= NS || f.handles[id] == {} {
		return
	}
	handle := f.handles[id]
	switch rz_rand(f, 40) {
	case 0:
		_ = connection_read_drop(&f.c, handle)
		f.dropped[id] = true
	case 1:
		_ = connection_reset(&f.c, handle, .Cancel)
	case 2, 3:
		_ = connection_reap(&f.c, handle)
	case 4:
		view, error := connection_read_view(&f.c, handle)
		if error.kind == .None && len(view) > 0 {
			k := rz_rand(f, len(view) + 1)
			assert(connection_read_advance(&f.c, handle, k).kind == .None)
			f.got[id] += i64(k)
			// advance past the view is rejected only past what is unread
			rec, _ := connection_stream_receive(&f.c, handle)
			testing.expectf(f.t, connection_read_advance(&f.c, handle, rec.unread + 1).kind == .Invalid_Input, "seed %d: an advance past the unread octets was taken", f.seed)
		}
	case 5:
		if f.iw_changes < 6 && rz_rand(f, 4) == 0 {
			values := [4]u32{16384, 32768, 65536, 131072}
			if _, error := connection_submit_settings(&f.c, []Setting{{.Initial_Window_Size, values[rz_rand(f, 4)]}}); error.kind == .None {
				f.iw_changes += 1
			}
		}
	case:
		n, _ := connection_read(&f.c, handle, f.scratch[:rz_rand(f, len(f.scratch))])
		f.got[id] += i64(n)
	}
	_ = s
}

@(private = "file")
rz_run :: proc(t: ^testing.T, seed: u64, limits: Limits, steps: int) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, rt.heap_allocator(), rt.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	f := new(Rz, rt.heap_allocator())
	defer free(f, rt.heap_allocator())
	f.t = t
	f.seed = seed
	f.rng = seed | 1
	log.infof("random receive: seed %d, %d steps, budget %d", seed, steps, receive_window_effective(limits))
	f.inbox.allocator, f.out.allocator = rt.heap_allocator(), rt.heap_allocator()
	defer delete(f.inbox)
	defer delete(f.out)
	f.budget = receive_window_effective(limits)
	assert(connection_init(&f.c, {role = .Server, limits = limits}, {}, allocator).kind == .None)
	f.conn_avail, f.peer_iw = INITIAL_WINDOW_SIZE, INITIAL_WINDOW_SIZE
	for &a in f.stream_avail {
		a = INITIAL_WINDOW_SIZE
	}
	f.next_id = 1
	append(&f.inbox, CLIENT_PREFACE)
	rz_frame(f, 4, 0, 0, nil)
	// Streams opened before the peer saw our SETTINGS (pre-ack windows).
	f.delay_parse = true
	for _ in 0 ..< 3 {
		rz_open(f)
	}
	rz_settle(f)
	f.delay_parse = false
	rz_settle(f)
	open_count := 0
	for step in 0 ..< steps {
		if f.terminal {
			break
		}
		r := rz_rand(f, 100)
		open_count = 0
		for id in 1 ..< NS {
			if f.peer_open[id] {
				open_count += 1
			}
		}
		if r < 6 && open_count < 24 {
			rz_open(f)
		} else if r < 70 {
			if open_count > 0 {
				pick := rz_rand(f, open_count)
				for id in 1 ..< NS {
					if f.peer_open[id] {
						if pick == 0 {
							rz_data(f, u32(id))
							break
						}
						pick -= 1
					}
				}
			}
		} else if r < 72 {
			for id in 1 ..< NS {
				if f.peer_open[id] && rz_rand(f, 8) == 0 {
					rz_frame(f, 3, 0, u32(id), []u8{0, 0, 0, 8})
					f.peer_open[id] = false
					break
				}
			}
		} else {
			rz_app(f)
		}
		f.delay_parse = rz_rand(f, 10) == 0
		for _ in 0 ..< 1 + rz_rand(f, 3) {
			rz_round(f)
			rz_check(f)
		}
		f.delay_parse = false
		if step % 64 == 0 {
			_ = connection_unproductive_refill(&f.c, 256)
		}
	}
	f.delay_parse = false
	rz_settle(f)
	rz_check(f)
	// Liveness: the application reads every stream; an open stream that was
	// never dropped then has window, and so does the connection.
	if !f.terminal {
		for id in 1 ..< NS {
			if f.handles[id] != {} {
				for {
					n, error := connection_read(&f.c, f.handles[id], f.scratch[:])
					if n == 0 || error.kind != .None {
						break
					}
				}
			}
		}
		rz_settle(f)
		rz_check(f)
		testing.expectf(t, f.conn_avail > 0, "seed %d: connection left without window %d", seed, f.conn_avail)
		for id in 1 ..< NS {
			if f.peer_open[id] && !f.dropped[id] && f.handles[id] != {} {
				testing.expectf(t, f.stream_avail[id] > 0, "seed %d: stream %d left without window", seed, id)
			}
		}
	}
	log.debugf(
		"random receive: seed %d terminal %v checks %d max_unread %d max_alloc %d budget %d max_stream_window %d iw_changes %d",
		seed,
		f.terminal,
		f.checks,
		f.max_unread,
		f.max_alloc,
		f.budget,
		f.max_stream,
		f.iw_changes,
	)
	testing.expectf(t, !f.terminal, "seed %d ended in a terminal error", seed)
	_ = connection_abort(&f.c)
	_ = connection_destroy(&f.c)
	testing.expect_value(t, track.current_memory_allocated, i64(0))
}

// The seeds are fixed: a failure names its seed, and running that seed again
// reproduces it.
RZ_SEEDS :: 8

@(test)
h2_receive_random_default_limits :: proc(t: ^testing.T) {
	for seed in u64(1) ..= RZ_SEEDS {
		limits := DEFAULT_LIMITS
		limits.events = 4 + int(seed % 5)
		rz_run(t, seed * 7919, limits, 4000)
	}
}

// A small budget and windows that grow, with two event slots.
@(test)
h2_receive_random_small_limits :: proc(t: ^testing.T) {
	for seed in u64(1) ..= RZ_SEEDS {
		limits := DEFAULT_LIMITS
		limits.receive_window_bytes = 200000
		limits.retained_body_bytes = 200000
		limits.stream_receive_window_bytes = 20000
		limits.stream_receive_window_max_bytes = 90000
		limits.events = 2
		rz_run(t, seed * 104729, limits, 4000)
	}
}
