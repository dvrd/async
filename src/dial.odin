package async

import "core:crypto"
import "core:crypto/x509"
import "core:mem"
import "core:net"
import "core:time"
import tls_api "tls"

Dial_TLS :: struct {
	server_name:        string,
	root_cas:                    ^Cert_Pool,
	next_protos:                 []string,
	session:                     ^Session,
	client_session_cache:        ^Session_Cache,
	remember_tickets:            bool,
	certificates:                []^Certificate,
	get_client_certificate:      Get_Client_Certificate,
	get_client_certificate_user: rawptr,
}

Dial_Config :: struct {
	host:                  string,
	port:                  int,
	deadline:              Deadline,
	nameservers:           []net.Endpoint,
	dns_ids:               []u16,
	dns_rounds:            int,
	dns_attempt_timeout:   time.Duration,
	dns_resolution_delay:  time.Duration,
	family:                Maybe(DNS_Family),
	connect_attempt_delay: time.Duration,
	address_policy:        Address_Policy,
	address_policy_user:   rawptr,
	tls:                   Maybe(Dial_TLS),
	stream:                Stream_Config,
}

dial_platform_roots: [1]^x509.Certificate

DIAL_DNS_IDS :: 64

DIAL_DEFAULT_DNS_ROUNDS :: 2
DIAL_DEFAULT_DNS_ATTEMPT_TIMEOUT :: time.Second
DIAL_DNS_MESSAGES :: 64

DIAL_DNS_TX :: 512
DIAL_DNS_RX :: 2048
DIAL_DNS_ALIASES :: 8
DIAL_DNS_RESULTS :: 16

DIAL_HOST_MAX :: 253

Resolve :: struct {
	_self:      ^Resolve,
	_task:      ^Task,
	_query:     DNS_Query,
	_workspace: DNS_Workspace,
	_allocator: mem.Allocator,
	_policy:    Address_Policy,
	_user:      rawptr,
	_host:      string,
	_error:     Error,
	_dns_error: DNS_Error,
	_addresses: []net.Endpoint,
	_resume:    Resume_Result,
	_done:      bool,
	_host_data: [DIAL_HOST_MAX]u8,
	_id_data:   [DIAL_DNS_IDS]u16,
}

Stream_Dial :: struct {
	resolve:     Resolve,
	connect:     DNS_Connect,
	resolving:   bool,
	connecting:  bool,
	delay:       time.Duration,
	tls:         Maybe(Dial_TLS),
	deadline:    Deadline,
	server_name: [DIAL_HOST_MAX]u8,
	name_size:   int,
}

dial_begin :: proc(s: ^Stream, task: ^Task, config: Dial_Config) -> Error {
	if error := stream_begin_check(s, task); error != nil {
		return error
	}

	r := task.runtime
	settings, valid := stream_config(r, config.stream)
	_, secure := config.tls.?

	if !valid || (secure && task.on_cancel == nil) || config.connect_attempt_delay < 0 {
		return General_Error.Invalid_Config
	}

	s^ = {
		kind       = .TLS_Client if secure else .TCP,
		_self      = s,
		_runtime   = r,
		_task      = task,
		_phase     = .Resolving,
		_allocator = settings.allocator,
		_config    = settings,
		_deadline  = config.deadline,
		_resume    = .Yield,
	}

	d, allocation := new(Stream_Dial, settings.allocator)

	if allocation != nil {
		return stream_unwind(s, allocation)
	}

	s._dial = d
	d.tls, d.deadline, d.delay = config.tls, config.deadline, config.connect_attempt_delay

	if options, ok := config.tls.?; ok {
		name := options.server_name if options.server_name != "" else config.host

		if len(name) == 0 || len(name) > DIAL_HOST_MAX {
			return stream_unwind(s, General_Error.Invalid_Config)
		}

		d.name_size = copy(d.server_name[:], name)
	}

	resolve := config
	resolve.stream.allocator = settings.allocator

	if error := resolve_begin(&d.resolve, task, resolve); error != nil {
		return stream_unwind(s, error)
	}

	d.resolving = true

	return {}
}

dial_finish :: proc(s: ^Stream) -> Error {
	if !stream_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(s._task); error != nil {
		return error
	}

	if s.kind == .TLS_Server {
		return General_Error.Invalid_Config
	}

	if error := stream_drive(s); error != nil {
		return error
	}

	d := s._dial

	if s._phase == .Resolving {
		_, error := resolve_finish(&d.resolve)

		if error == .Pending {
			s._resume = d.resolve._resume
			return error
		}

		if error != nil {
			s._dns_error = d.resolve._dns_error
			stream_dial_release(s)
			return stream_fail(s, error)
		}

		if begin := begin_dns_connect(&d.connect, &d.resolve._query, d.delay);
		   begin.status != .Success {
			s._dns_error = begin
			stream_dial_release(s)
			return stream_fail(s, error_from_dns(begin))
		}

		d.connecting = true
		s._phase = .Connecting
	}

	if s._phase == .Connecting {
		socket, result, error := finish_dns_connect(&d.connect)

		if result != .Done {
			s._resume = result
			return .Pending
		}

		d.connecting = false
		stream_dial_release(s)

		if error.status != .Success {
			s._dns_error = error
			return stream_fail(s, error_from_dns(error))
		}

		s._socket = socket

		if _, secure := d.tls.?; !secure {
			s._phase, s._deadline = .Open, {}
			return {}
		}

		s._phase = .Handshaking

		if error := stream_dial_tls(s); error != nil {
			return error
		}

		s._yield_requested = true
		return .Pending
	}

	if s._phase == .Handshaking {
		t, b := s._tls, s._bridge

		if !t.handshake_done && deadline_expired(s._runtime, s._deadline) {
			for _ in 0 ..< HANDSHAKE_DEADLINE_PASSES {
				if t.handshake_done || !connection_local_work(&b.executor) {
					break
				}

				if error := stream_drive(s); error != nil {
					return error
				}
			}
		}

		if !t.handshake_done {
			if deadline_expired(s._runtime, s._deadline) {
				return stream_fail(s, .Deadline_Exceeded)
			}

			return .Pending
		}

		b.executor._input_first = false
		if error := stream_handshake_error(s); error != nil {
			return error
		}

		state := tls_api.async_connection_state(t.client)
		stream_set_protocol(s, state.negotiated_protocol)
		s._phase, s._deadline = .Open, {}
		return {}
	}

	return stream_phase_error(s)
}

dial_wait :: proc(s: ^Stream) -> Error {
	if !stream_valid(s) {
		return .Not_Initialized
	}

	if error := task_check(s._task); error != nil {
		return error
	}

	if s.kind == .TLS_Server {
		return General_Error.Invalid_Config
	}

	return stream_wait(s, false, false, s._deadline)
}

stream_dial_tls :: proc(s: ^Stream) -> Error {
	d := s._dial
	options := d.tls.?
	failed :: proc(s: ^Stream, error: Error, failure: TLS_Error = nil) -> Error {
		allocator := s._allocator

		if t := s._tls; t != nil {
			if t.client != nil {
				tls_api.async_abandon(t.client)
			}

			stream_tls_free(t, allocator)
			s._tls = nil
		}

		if b := s._bridge; b != nil {
			free(b, allocator)
			s._bridge = nil
		}

		_ = close_stream(s._socket)
		s._socket = {}
		return stream_fail(s, error, failure)
	}

	if error := stream_tls_new(s); error != nil {
		return failed(s, error)
	}

	if error := stream_bind(s); error != nil {
		return failed(s, error)
	}

	t, b := s._tls, s._bridge
	allocation: mem.Allocator_Error
	t.client, allocation = new(tls_api.Async_Conn, s._allocator)

	if allocation != nil {
		return failed(s, allocation)
	}

	left := time.Duration(s._deadline.at - deadline_after(s._runtime, 0).at)

	if left <= 0 {
		return failed(s, .Deadline_Exceeded)
	}

	config := tls_api.Config {
		server_name                 = string(d.server_name[:d.name_size]),
		next_protos                 = options.next_protos,
		session                     = options.session,
		client_session_cache        = options.client_session_cache,
		remember_tickets            = options.remember_tickets,
		certificates                = options.certificates,
		get_client_certificate      = options.get_client_certificate,
		get_client_certificate_user = options.get_client_certificate_user,
	}

	if options.root_cas != nil {
		config.root_cas = options.root_cas.roots[:options.root_cas.count]
		config.no_system_roots = true
	} else {
		config.root_cas = dial_platform_roots[:0]
	}

	if failure := tls_api.async_client(
		t.client,
		connection_stream(&b.transport),
		connection_executor(&b.executor),
		config,
		s._allocator,
	); failure != nil {
		free(t.client, s._allocator)
		t.client = nil
		return failed(s, stream_tls_error(s, failure), failure)
	}

	t.client_handshake = {
		callback  = stream_client_handshake_done,
		user_data = s,
	}

	b.executor._input_first = true

	if failure := tls_api.async_handshake(
		t.client,
		&t.client_handshake,
		deadline_to_time(s._runtime, s._deadline),
	);
	   failure != nil {
		return failed(s, stream_tls_error(s, failure), failure)
	}

	return {}
}

stream_client_handshake_done :: proc(op: ^tls_api.Async_Handshake_Operation) {
	s := cast(^Stream)op.user_data
	t := s._tls
	t.handshake_done = true
	t.handshake_error = op.err
	t.handshake_failed = tls_api.async_handshake_error(op)
}

stream_dial_release :: proc(s: ^Stream) {
	d := s._dial

	if d == nil {
		return
	}

	if d.connecting {
		_ = close_dns_connect(&d.connect)
		d.connecting = false
	}

	if d.resolving {
		resolve_destroy(&d.resolve)
		d.resolving = false
	}
}

resolve_begin :: proc(r: ^Resolve, task: ^Task, config: Dial_Config) -> Error {
	if r == nil || task == nil || task.runtime == nil {
		return General_Error.Invalid_Config
	}

	if r._self != nil {
		return General_Error.Already_Initialized
	}

	if !is_current_task(task) {
		return .Wrong_Task
	}

	runtime := task.runtime

	if config.deadline == {} || !deadline_valid(runtime, config.deadline) {
		return General_Error.Invalid_Config
	}

	if len(config.host) == 0 { return General_Error.Invalid_Config }
	if len(config.host) > DIAL_HOST_MAX { return General_Error.Invalid_Config }
	if config.port <= 0 { return General_Error.Invalid_Config }
	if config.port > 65535 { return General_Error.Invalid_Config }

	allocator := config.stream.allocator

	if allocator.procedure == nil {
		allocator = context.allocator
	}

	r^ = {
		_self      = r,
		_task      = task,
		_allocator = allocator,
		_policy    = config.address_policy,
		_user      = config.address_policy_user,
		_resume    = .Yield,
	}

	r._host = string(r._host_data[:copy(r._host_data[:], config.host)])

	if error := resolve_workspace(r); error != nil {
		resolve_free(r)
		return error
	}

	family := config.family.? or_else DNS_Family.Both_A_First
	ids := config.dns_ids

	if len(ids) == 0 {
		crypto.rand_bytes(mem.slice_to_bytes(r._id_data[:]))
		ids = r._id_data[:]
	}

	dns := DNS_Config {
		nameservers      = config.nameservers,
		ids              = ids,
		max_queries      = len(ids),
		rounds           = config.dns_rounds if config.dns_rounds != 0 else DIAL_DEFAULT_DNS_ROUNDS,
		attempt_timeout  =
			config.dns_attempt_timeout if config.dns_attempt_timeout != 0 else
			DIAL_DEFAULT_DNS_ATTEMPT_TIMEOUT,
		max_messages     = DIAL_DNS_MESSAGES,
		resolution_delay = config.dns_resolution_delay,
	}

	if error := begin_dns(
		runtime,
		task,
		&r._query,
		r._host,
		config.port,
		family,
		dns,
		r._workspace,
		config.deadline,
	);
	   error.status != .Success {
		resolve_free(r)
		return error_from_dns(error)
	}

	return {}
}

resolve_finish :: proc(r: ^Resolve) -> (addresses: []net.Endpoint, error: Error) {
	if r == nil || r._self != r {
		return nil, .Not_Initialized
	}

	if r._done {
		return r._addresses, r._error
	}

	if !is_current_task(r._task) {
		return nil, .Wrong_Task
	}

	result, failure := finish_dns(&r._query)
	r._resume = result

	if result != .Done {
		return nil, .Pending
	}

	r._done = true

	if failure.status != .Success {
		r._dns_error = failure
		r._error = error_from_dns(failure)
		return nil, r._error
	}

	results := dns_results(&r._query)

	if r._policy != nil && !r._policy(r._host, results, r._user) {
		r._error = .Policy_Refused
		return nil, r._error
	}

	r._addresses = results

	return results, {}
}

resolve_wait :: proc(r: ^Resolve) -> Error {
	if r == nil || r._self != r {
		return .Not_Initialized
	}

	if error := task_check(r._task); error != nil {
		return error
	}

	if r._done || r._resume != .Waiting {
		return {}
	}

	return .Pending
}

resolve_destroy :: proc(r: ^Resolve) {
	if r == nil || r._self != r || !owner_or_idle(r._task, "resolve_destroy") {
		return
	}

	if r._query._self == &r._query {
		if closed := close_dns(&r._query); closed.status == .Network && closed.cause == .Task_Busy {
			wrong_task("resolve_destroy")
			return
		}
	}

	resolve_free(r)
}

resolve_workspace :: proc(r: ^Resolve) -> Error {
	allocation: mem.Allocator_Error
	w := &r._workspace
	w.tx, allocation = make([]u8, DIAL_DNS_TX, r._allocator)
	if allocation == nil {
		w.rx, allocation = make([]u8, DIAL_DNS_RX, r._allocator)
	}

	if allocation == nil {
		w.aliases, allocation = make([]DNS_Name, DIAL_DNS_ALIASES, r._allocator)
	}

	if allocation == nil {
		w.results, allocation = make([]net.Endpoint, DIAL_DNS_RESULTS, r._allocator)
	}

	if allocation != nil {
		return allocation
	}

	return {}
}

resolve_free :: proc(r: ^Resolve) {
	w := r._workspace
	allocator := r._allocator
	delete(w.tx, allocator)
	delete(w.rx, allocator)
	delete(w.aliases, allocator)
	delete(w.results, allocator)
	r^ = {}
}

error_from_dns :: proc(e: DNS_Error) -> Error {
	#partial switch e.status {
	case .Success:
		return {}
	case .Pending:
		return .Pending
	case .Timeout:
		return .Deadline_Exceeded
	case .Cancelled:
		return .Host_Cancelled
	case .Invalid_Config:
		return General_Error.Invalid_Config
	case .Busy:
		return .Capacity
	case .Network:
		if e.cause != nil {
			return error_from_runtime(e.cause)
		}
	}

	return net.Resolve_Error.Unable_To_Resolve
}

address_public_only :: proc(host: string, addresses: []net.Endpoint, user: rawptr) -> bool {
	ip4_refused :: proc(ip: net.IP4_Address) -> bool {
		switch {
		case ip[0] == 0 || ip[0] == 10 || ip[0] == 127:
			return true
		case ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127:
			return true
		case ip[0] == 169 && ip[1] == 254:
			return true
		case ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31:
			return true
		case ip[0] == 192 && ip[1] == 0 && (ip[2] == 0 || ip[2] == 2):
			return true
		case ip[0] == 192 && ip[1] == 88 && ip[2] == 99:
			return true
		case ip[0] == 192 && ip[1] == 168:
			return true
		case ip[0] == 198 && (ip[1] == 18 || ip[1] == 19):
			return true
		case ip[0] == 198 && ip[1] == 51 && ip[2] == 100:
			return true
		case ip[0] == 203 && ip[1] == 0 && ip[2] == 113:
			return true
		case ip[0] >= 224:
			return true
		}

		return false
	}

	ip6_refused :: proc(ip: net.IP6_Address) -> bool {
		w: [8]u16
		for word, i in ip {
			w[i] = u16(word)
		}

		embedded :: proc(hi, lo: u16) -> net.IP4_Address {
			return { u8(hi >> 8), u8(hi), u8(lo >> 8), u8(lo) }
		}

		switch {
		case w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[4] == 0:
			switch w[5] {
			case 0:
				return true
			case 0xffff:
				return ip4_refused(embedded(w[6], w[7]))
			}

			return false
		case w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[4] == 0xffff && w[5] == 0:
			return true
		case w[0] == 0x0064 && w[1] == 0xff9b && w[2] == 0 && w[3] == 0 && w[4] == 0 && w[5] == 0:
			return true
		case w[0] == 0x0064 && w[1] == 0xff9b && w[2] == 1:
			return true
		case w[0] == 0x0100 && w[1] == 0 && w[2] == 0 && (w[3] == 0 || w[3] == 1):
			return true
		case w[0] == 0x2001 && (w[1] == 0 || w[1] == 0x0db8):
			return true
		case w[0] == 0x2001 && w[1] == 2 && w[2] == 0:
			return true
		case w[0] == 0x2002:
			return ip4_refused(embedded(w[1], w[2]))
		case w[0] == 0x3fff && w[1] & 0xf000 == 0:
			return true
		case w[0] == 0x5f00:
			return true
		case w[0] & 0xfe00 == 0xfc00 || w[0] & 0xff80 == 0xfe80 || w[0] & 0xff00 == 0xff00:
			return true
		}

		return false
	}

	if len(addresses) == 0 {
		return false
	}

	for address in addresses {
		switch ip in address.address {
		case net.IP4_Address:
			if ip4_refused(ip) {
				return false
			}
		case net.IP6_Address:
			if ip6_refused(ip) {
				return false
			}
		case:
			return false
		}
	}

	return true
}
