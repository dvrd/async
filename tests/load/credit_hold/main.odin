package main

import "core:fmt"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:time"
import async "shared:async"
import http3 "shared:async/http/v3"
import "shared:async/quic"
import raw "../../support/quic_raw"

CERT :: #load("../../testdata/credentials/p256-valid.pem")
NAME :: "synthetic.invalid"
HANDSHAKE_WAIT :: 30 * time.Second
PACKET_FRAMES :: 16
EARN_MOST :: 1 << 29
HOLD_LEAST :: 2 * quic.POOL_BLOCK
TURN_PACKETS :: 8
TURN :: time.Millisecond
QUIET :: 100 * time.Millisecond
STATUS :: time.Second

HEAD_MOST :: 16 << 10
HEAD_FIELD :: 1 << 10
PATH_MOST :: 126

Mode :: enum {
	Blocks,
	Streams,
	Heads,
	Requests,
	Answers,
}

Options :: struct {
	port:    int,
	mode:    Mode,
	streams: int,
	conns:   int,
	ramp:    time.Duration,
	hold:    time.Duration,
	ping:    time.Duration,
	earn:    int,
	head:    int,
	path:    string,
}

Phase :: enum {
	Waiting,
	Handshake,
	Earning,
	Filling,
	Holding,
	Dead,
}

Attacker :: struct {
	client:        ^http3.Client,
	phase:         Phase,
	owed:          int,
	hold:          raw.Hold,
	streams:       int,
	credit:        u64,
	packet:        [quic.K_MIN_INITIAL_DATAGRAM]u8,
	packet_bytes:  int,
	packet_frames: int,
	frames:        int,
	ping_at:       time.Tick,
}

Run :: struct {
	options:   Options,
	roots:     async.Cert_Pool,
	attackers: []Attacker,
	fds:       []posix.pollfd,
	opened:    int,
	began:     time.Tick,
	max_data:  u64,
	head:      []u8,
}

options_parse :: proc() -> Options {
	o := Options {
		port    = 8443,
		mode    = .Blocks,
		streams = 100,
		conns   = 1,
		ramp    = time.Second,
		hold    = 60 * time.Second,
		ping    = 10 * time.Second,
		head    = 100,
	}

	for arg in os.args[1:] {
		key, _, value := strings.partition(arg, "=")
		number, _ := strconv.parse_i64(value)

		switch key {
		case "port":
			o.port = int(number)
		case "streams":
			o.streams = int(number)
		case "conns":
			o.conns = int(number)
		case "ramp":
			o.ramp = time.Duration(number) * time.Second
		case "hold":
			o.hold = time.Duration(number) * time.Second
		case "ping":
			o.ping = time.Duration(number) * time.Second
		case "earn":
			o.earn = int(min(number, EARN_MOST))
		case "head":
			o.head = int(clamp(number, 0, HEAD_MOST))
		case "path":
			o.path = value
		case "mode":
			switch value {
			case "blocks":
				o.mode = .Blocks
			case "streams":
				o.mode = .Streams
			case "heads":
				o.mode = .Heads
			case "requests":
				o.mode = .Requests
			case "answers":
				o.mode = .Answers
			case:
				fmt.eprintln("unknown mode", value)
				os.exit(2)
			}
		case:
			fmt.eprintln("unknown option", arg)
			os.exit(2)
		}
	}

	positive := o.port > 0 && o.streams > 0 && o.conns > 0 && o.ping > 0 && o.head > 0

	if !positive || o.ramp < 0 || o.hold < 0 || o.earn < 0 {
		fmt.eprintln("port, streams, conns, ping and head are positive; ramp, hold and earn are not negative")
		os.exit(2)
	}

	if o.path == "" {
		o.path = "/page" if o.mode == .Answers else "/up"
	}

	if len(o.path) > PATH_MOST {
		fmt.eprintln("path is longer than", PATH_MOST)
		os.exit(2)
	}

	return o
}

seconds :: proc(run: ^Run, now: time.Tick) -> f64 {
	return time.duration_seconds(time.tick_diff(run.began, now))
}

attacker_open :: proc(run: ^Run, index: int, now: time.Tick) {
	a := &run.attackers[index]
	a.client = new(http3.Client)
	request := http3.Client_Request {
		method    = "GET",
		target    = "/",
		authority = NAME,
	}
	started := http3.client_start_open(
		a.client,
		{ net.IP4_Loopback, run.options.port },
		NAME,
		run.roots.roots[:run.roots.count],
		time.time_add(time.now(), HANDSHAKE_WAIT),
		&request,
		{},
		true,
	)

	a.phase = .Handshake

	if !started {
		attacker_end(run, index, now)
	}
}

attacker_end :: proc(run: ^Run, index: int, now: time.Tick) {
	a := &run.attackers[index]
	c := a.client
	code, application, closed := quic.peer_close(&c.transport)
	fmt.printf(
		"dead t=%.1f conn=%d phase=%v frames=%d error=%v reason=%q " +
		"peer_closed=%v code=%d application=%v\n",
		seconds(run, now),
		index,
		a.phase,
		a.frames,
		c.err,
		string(c.reason_buf[:c.reason_len]),
		closed,
		code,
		application,
	)
	os.flush(os.stdout)
	http3.client_close(c)
	free(c)
	a.client = nil
	a.phase = .Dead
}

attacker_plan :: proc(run: ^Run, a: ^Attacker) -> (more: bool) {
	transport := &a.client.transport
	allowed := min(u64(run.options.streams), transport.peer_bidi_streams)
	streams := int(allowed) - a.streams

	if streams <= 0 {
		return false
	}

	switch run.options.mode {
	case .Blocks:
		window := transport.peer_bidi_remote
		credit := transport.model.max_data - transport.model.data_sent - a.credit

		if min(window, credit) < HOLD_LEAST {
			return false
		}

		streams = min(streams, int(max(credit / window, 1)))
		a.hold = raw.hold_blocks(streams, window, credit)
	case .Streams:
		a.hold = raw.hold_streams(streams)
	case .Heads, .Requests, .Answers:
		return true
	}

	a.hold.from = a.streams
	a.streams += streams
	a.credit += u64(streams) * (raw.hold_offset(a.hold, raw.hold_frames(a.hold) - 1) + 1)

	return true
}

attacker_ask :: proc(run: ^Run, a: ^Attacker) {
	if run.options.earn == 0 {
		return
	}

	head := [?]u8{ 0x01, 11 + len(NAME), 0, 0, 0xd4, 0xd7, 0x51, 3, '/', 'u', 'p', 0x50, len(NAME) }
	name := NAME
	size := u32be(run.options.earn + 1) | 0x80000000
	body := [5]u8{}
	size_octets := transmute([4]u8)size
	copy(body[1:], size_octets[:])

	for part in ([3][]u8{ head[:], transmute([]u8)name, body[:] }) {
		n, failed := quic.write(&a.client.transport, 0, part, false)
		assert(failed == .None && n == len(part))
	}

	a.streams = 1
	a.owed = run.options.earn
}

attacker_earned :: proc(a: ^Attacker) -> bool {
	chunk: [quic.POOL_BLOCK]u8
	transport := &a.client.transport

	for a.owed > 0 {
		n, failed := quic.write(transport, 0, chunk[:min(len(chunk), a.owed)], false)

		if failed != .None || n == 0 {
			return false
		}

		a.owed -= n
	}

	sent := quic.find_buf(transport, 0)

	return sent == nil || sent.n == 0
}

attacker_heads :: proc(run: ^Run, a: ^Attacker) -> (done: bool) {
	transport := &a.client.transport
	allowed := min(u64(run.options.streams), transport.peer_bidi_streams)

	for {
		if a.owed == 0 && u64(a.streams) >= allowed {
			return true
		}

		if a.owed == 0 {
			a.streams += 1
			a.owed = len(run.head)
			a.client.next_bidi = u64(a.streams) << 2
		}

		rest := run.head[len(run.head) - a.owed:]
		part := rest[:min(len(rest), quic.CONNECTION_STREAM_BYTES)]
		last := run.options.mode == .Answers && len(part) == len(rest)
		n, failed := quic.write(transport, u64(a.streams - 1) << 2, part, last)

		if failed != .None || n == 0 {
			return false
		}

		a.owed -= n
	}
}

head_build :: proc(options: Options) -> []u8 {
	section := make([dynamic]u8)
	method := u8(0xd1 if options.mode == .Answers else 0xd4)
	append(&section, 0, 0, method, 0xd7, 0x51, u8(len(options.path)))
	append(&section, options.path)
	append(&section, 0x50, len(NAME))
	append(&section, NAME)

	for len(section) < options.head {
		value := min(options.head - len(section), HEAD_FIELD)
		append(&section, 0x21, 'x', 0x7f, u8(value & 0x7f) | 0x80, u8(value >> 7))

		for _ in 0 ..< value + 0x7f {
			append(&section, 'a')
		}
	}

	size := transmute([4]u8)(u32be(len(section)) | 0x80000000)
	frame := make([dynamic]u8)
	append(&frame, 1)
	append(&frame, ..size[:])
	append(&frame, ..section[:])
	delete(section)

	return frame[:len(frame) - int(options.mode == .Heads)]
}

attacker_ready :: proc(c: ^http3.Client) -> bool {
	return c.adopted && quic.established(&c.transport) && quic.connection_confirmed(&c.transport)
}

attacker_fill :: proc(run: ^Run, index: int, now: time.Tick) {
	a := &run.attackers[index]
	c := a.client

	for _ in 0 ..< TURN_PACKETS {
		if a.packet_bytes == 0 {
			bytes, frames := raw.hold_packet(&c.transport, &a.hold, a.packet[:], PACKET_FRAMES)

			if frames == 0 {
				a.phase = .Holding
				a.ping_at = time.tick_add(now, run.options.ping)
				return
			}

			a.packet_bytes = bytes
			a.packet_frames = frames
		}

		written, failed := net.send_udp(c.socket, a.packet[:a.packet_bytes], c.peer)

		if failed == .Would_Block {
			return
		}

		if failed != nil || written != a.packet_bytes {
			c.err = .Network
			c.reason_len = copy(c.reason_buf[:], "hold packet send")
			attacker_end(run, index, now)
			return
		}

		a.frames += a.packet_frames
		a.packet_bytes = 0
	}
}

attacker_step :: proc(run: ^Run, index: int, now: time.Tick) {
	a := &run.attackers[index]

	if a.phase == .Waiting || a.phase == .Dead {
		return
	}

	c := a.client

	if alive, _ := http3.client_pump_once(c); !alive {
		attacker_end(run, index, now)
		return
	}

	run.max_data = max(run.max_data, c.transport.model.max_data)

	switch a.phase {
	case .Waiting, .Dead:
	case .Handshake:
		if attacker_ready(c) {
			a.phase = .Earning
			a.ping_at = time.tick_add(now, run.options.ping)
			attacker_ask(run, a)
		}
	case .Earning:
		if attacker_earned(a) {
			a.phase = .Filling if attacker_plan(run, a) else .Holding
		}
	case .Filling:
		if len(run.head) == 0 {
			attacker_fill(run, index, now)
		} else if attacker_heads(run, a) {
			a.phase = .Holding
			a.ping_at = time.tick_add(now, run.options.ping)
		}
	case .Holding:
		if attacker_plan(run, a) {
			a.phase = .Filling
		} else if time.tick_diff(a.ping_at, now) >= 0 {
			_ = quic.queue_ping(&c.transport)
			a.ping_at = time.tick_add(now, run.options.ping)
		}
	}
}

run_wait :: proc(run: ^Run, limit: time.Duration) {
	wait := limit
	count := 0

	for &a in run.attackers[:run.opened] {
		if a.phase == .Dead {
			continue
		}

		c := a.client
		socket, usable := http3.client_socket(c)

		if !usable {
			wait = 0
			continue
		}

		next, armed, write := http3.client_next_wait(c)

		if armed {
			wait = min(wait, next)
		}

		if a.phase == .Filling {
			wait = min(wait, TURN)
		}

		fd := posix.pollfd {
			fd     = posix.FD(socket),
			events = { .IN },
		}

		if write || a.packet_bytes > 0 {
			fd.events += { .OUT }
		}

		run.fds[count] = fd
		count += 1
	}

	milliseconds := i32((max(wait, 0) + time.Millisecond - 1) / time.Millisecond)

	if count == 0 {
		time.sleep(time.Duration(milliseconds) * time.Millisecond)
		return
	}

	posix.poll(raw_data(run.fds), posix.nfds_t(count), milliseconds)
}

run_report :: proc(run: ^Run, now: time.Tick) {
	counts: [Phase]int
	frames, streams := 0, 0

	for a in run.attackers {
		counts[a.phase] += 1
		frames += a.frames
		streams += a.streams
	}

	fmt.printf(
		"stat t=%.0f opened=%d alive=%d handshake=%d earning=%d filling=%d holding=%d dead=%d " +
		"streams=%d frames=%d max_data=%d\n",
		seconds(run, now),
		run.opened,
		run.opened - counts[.Dead],
		counts[.Handshake],
		counts[.Earning],
		counts[.Filling],
		counts[.Holding],
		counts[.Dead],
		streams,
		frames,
		run.max_data,
	)
	os.flush(os.stdout)
}

main :: proc() {
	run := new(Run)
	run.options = options_parse()
	added, roots_error := async.cert_pool_parse(&run.roots, CERT)

	assert(added && roots_error == nil)

	if run.options.mode >= .Heads {
		run.head = head_build(run.options)
	}

	run.attackers = make([]Attacker, run.options.conns)
	run.fds = make([]posix.pollfd, run.options.conns)
	run.began = time.tick_now()
	fmt.printf(
		"begin port=%d mode=%v streams=%d conns=%d ramp=%v hold=%v ping=%v earn=%d head=%d path=%s\n",
		run.options.port,
		run.options.mode,
		run.options.streams,
		run.options.conns,
		run.options.ramp,
		run.options.hold,
		run.options.ping,
		run.options.earn,
		run.options.head,
		run.options.path,
	)
	os.flush(os.stdout)
	reported := run.began
	ramped := time.Duration(run.options.conns - 1) * run.options.ramp
	finish := time.tick_add(run.began, ramped + run.options.hold)

	for {
		now := time.tick_now()

		if time.tick_diff(finish, now) >= 0 {
			break
		}

		for run.opened < run.options.conns {
			due := time.tick_add(run.began, time.Duration(run.opened) * run.options.ramp)

			if time.tick_diff(due, now) < 0 {
				break
			}

			attacker_open(run, run.opened, now)
			run.opened += 1
		}

		for index in 0 ..< run.opened {
			attacker_step(run, index, now)
		}

		limit := QUIET

		if time.tick_diff(reported, now) >= STATUS {
			run_report(run, now)
			reported = time.tick_add(reported, STATUS)
		}

		limit = min(limit, STATUS - time.tick_diff(reported, now))
		run_wait(run, limit)
	}

	now := time.tick_now()
	run_report(run, now)

	for index in 0 ..< run.opened {
		if run.attackers[index].phase != .Dead {
			http3.client_close(run.attackers[index].client)
		}
	}

	fmt.printf("end t=%.1f\n", seconds(run, now))
}
