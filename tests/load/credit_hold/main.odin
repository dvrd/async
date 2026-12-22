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
TURN_PACKETS :: 8
TURN :: time.Millisecond
QUIET :: 100 * time.Millisecond
STATUS :: time.Second

Mode :: enum {
	Blocks,
	Streams,
}

Options :: struct {
	port:    int,
	mode:    Mode,
	streams: int,
	conns:   int,
	ramp:    time.Duration,
	hold:    time.Duration,
	ping:    time.Duration,
}

Phase :: enum {
	Waiting,
	Handshake,
	Filling,
	Holding,
	Dead,
}

Attacker :: struct {
	client:        ^http3.Client,
	phase:         Phase,
	hold:          raw.Hold,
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
}

options_parse :: proc() -> Options {
	o := Options {
		port    = 8443,
		mode    = .Blocks,
		streams = 16,
		conns   = 1,
		ramp    = time.Second,
		hold    = 60 * time.Second,
		ping    = 10 * time.Second,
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
		case "mode":
			switch value {
			case "blocks":
				o.mode = .Blocks
			case "streams":
				o.mode = .Streams
			case:
				fmt.eprintln("unknown mode", value)
				os.exit(2)
			}
		case:
			fmt.eprintln("unknown option", arg)
			os.exit(2)
		}
	}

	positive := o.port > 0 && o.streams > 0 && o.conns > 0 && o.ping > 0

	if !positive || o.ramp < 0 || o.hold < 0 {
		fmt.eprintln("port, streams, conns and ping are positive; ramp and hold are not negative")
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

attacker_plan :: proc(run: ^Run, a: ^Attacker) -> raw.Hold {
	transport := &a.client.transport
	streams := int(min(u64(run.options.streams), transport.peer_bidi_streams))

	credit := transport.model.max_data - transport.model.data_sent

	switch run.options.mode {
	case .Blocks:
		return raw.hold_blocks(streams, transport.peer_bidi_remote, credit)
	case .Streams:
		return raw.hold_streams(streams)
	}

	unreachable()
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
			a.hold = attacker_plan(run, a)
			a.phase = .Filling
		}
	case .Filling:
		attacker_fill(run, index, now)
	case .Holding:
		if time.tick_diff(a.ping_at, now) >= 0 {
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
	frames := 0

	for a in run.attackers {
		counts[a.phase] += 1
		frames += a.frames
	}

	fmt.printf(
		"stat t=%.0f opened=%d alive=%d handshake=%d filling=%d holding=%d dead=%d " +
		"frames=%d max_data=%d\n",
		seconds(run, now),
		run.opened,
		counts[.Handshake] + counts[.Filling] + counts[.Holding],
		counts[.Handshake],
		counts[.Filling],
		counts[.Holding],
		counts[.Dead],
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
	run.attackers = make([]Attacker, run.options.conns)
	run.fds = make([]posix.pollfd, run.options.conns)
	run.began = time.tick_now()
	fmt.printf(
		"begin port=%d mode=%v streams=%d conns=%d ramp=%v hold=%v ping=%v\n",
		run.options.port,
		run.options.mode,
		run.options.streams,
		run.options.conns,
		run.options.ramp,
		run.options.hold,
		run.options.ping,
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
