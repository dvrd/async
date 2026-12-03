package budget

import rt "base:runtime"
import "core:mem"
import "core:sync"

MAX_DEPTH :: 8
Limits :: struct {
	bytes, streams, jobs: u64,
}

Cost :: struct {
	bytes, streams, jobs: u64,
}

Usage :: struct {
	bytes, streams, jobs, queued, running, held: u64,
}

Job_Phase :: enum {
	None,
	Queued,
	Running,
	Held,
}

Scope_Error :: enum {
	None,
	Invalid_Config,
	Invalid_Handle,
	Limit_Exceeded,
	Closed,
	Depth_Exceeded,
	Allocation_Failed,
	Foreign_Root,
	Overflow,
}

// Scope copies are aliases; retain_scope creates another owner. A child and
// every lease retain their nodes independently of request/runtime storage.
Scope :: struct {
	_node: ^Node,
}

// Move-only by convention. Copies do not own another reservation. Mutating or
// releasing aliases concurrently is unsupported, as with owned memory chunks.
Lease :: struct {
	_node:  ^Node,
	_cost:  Cost,
	_phase: Job_Phase,
}

Snapshot :: struct {
	limits:                            Limits,
	used, peak:                        Usage,
	rejected:                          u64,
	closed:                            bool,
	depth:                             int,
	// Whole-hierarchy control metadata, separate from charged payload bytes.
	scope_nodes, scope_metadata_bytes: u64,
}

@(private)
Node :: struct {
	root, parent:                      ^Node,
	mu:                                sync.Mutex,
	references:                        u64,
	limits:                            Limits,
	used, peak:                        Usage,
	rejected:                          u64,
	closed:                            bool,
	depth:                             int,
	allocator:                         mem.Allocator,
	// Only the root stores hierarchy-wide control-node accounting.
	scope_nodes, scope_metadata_bytes: u64,
}

// Explicit zero limits permit no resource usage. The metadata allocator must
// support thread-safe allocation/free and outlive every child, lease and owner.
create_root :: proc(limits: Limits, allocator: mem.Allocator = {}) -> (Scope, Scope_Error) {
	backing := allocator

	if backing.procedure == nil do backing = rt.heap_allocator()
	node, error := new(Node, backing)

	if error != nil || node == nil do return {}, .Allocation_Failed
	node.root, node.references, node.limits, node.depth = node, 1, limits, 1
	node.allocator = backing
	node.scope_nodes, node.scope_metadata_bytes = 1, size_of(Node)
	return { node }, .None
}

create_child :: proc(parent: Scope, limits: Limits) -> (Scope, Scope_Error) {
	source := parent._node

	if source == nil do return {}, .Invalid_Handle
	if source.depth >= MAX_DEPTH do return {}, .Depth_Exceeded
	root := source.root
	node, error := new(Node, root.allocator)

	if error != nil || node == nil do return {}, .Allocation_Failed
	node.root, node.parent, node.references = root, source, 1
	node.limits, node.depth, node.allocator = limits, source.depth + 1, root.allocator
	sync.lock(&root.mu)
	result: Scope_Error
	identities_full := source.references == max(u64) || root.scope_nodes == max(u64)
	metadata_full := root.scope_metadata_bytes > max(u64) - size_of(Node)

	if path_closed(source) do result = .Closed
	else if identities_full || metadata_full {
		result = .Overflow
	}

	if result != .None {
		sync.unlock(&root.mu)
		free(node, root.allocator)
		return {}, result
	}

	source.references += 1
	root.scope_nodes += 1
	root.scope_metadata_bytes += size_of(Node)
	sync.unlock(&root.mu)
	return { node }, .None
}

retain_scope :: proc(source: Scope) -> (Scope, Scope_Error) {
	node := source._node

	if node == nil do return {}, .Invalid_Handle
	root := node.root
	sync.lock(&root.mu)
	defer sync.unlock(&root.mu)
	if node.references == max(u64) do return {}, .Overflow
	node.references += 1
	return source, .None
}

// Clears before releasing. Final frees occur after unlocking; no allocator or
// destructor executes under the hierarchy lock, including cascading parents.
release_scope :: proc(owner: ^Scope) {
	if owner == nil do return
	node := owner._node
	owner^ = {}
	if node == nil do return
	root := node.root
	retired: [MAX_DEPTH]^Node
	count := 0
	sync.lock(&root.mu)
	for node != nil {
		assert(node.references > 0)
		node.references -= 1
		if node.references != 0 do break
		assert(node.used == (Usage{}))
		retired[count] = node
		count += 1
		root.scope_nodes -= 1
		root.scope_metadata_bytes -= size_of(Node)
		node = node.parent
	}

	sync.unlock(&root.mu)
	for dead in retired[:count] do free(dead, dead.allocator)
}

close :: proc(scope: Scope) -> Scope_Error {
	node := scope._node

	if node == nil do return .Invalid_Handle
	sync.lock(&node.root.mu)
	node.closed = true
	sync.unlock(&node.root.mu)
	return .None
}

snapshot :: proc(scope: Scope) -> (Snapshot, Scope_Error) {
	node := scope._node

	if node == nil do return {}, .Invalid_Handle
	root := node.root
	sync.lock(&root.mu)
	defer sync.unlock(&root.mu)
	return {
			limits = node.limits,
			used = node.used,
			peak = node.peak,
			rejected = node.rejected,
			closed = path_closed(node),
			depth = node.depth,
			scope_nodes = root.scope_nodes,
			scope_metadata_bytes = root.scope_metadata_bytes,
		},
		.None
}

same_scope :: proc(a, b: Scope) -> bool { return a._node != nil && a._node == b._node }

// Whether scope refers to a scope node (not the zero Scope). release_scope
// zeroes the Scope it releases; copies taken before the release are not
// detected.
managed :: proc(scope: Scope) -> bool { return same_scope(scope, scope) }

same_root :: proc(a, b: Scope) -> bool {
	return a._node != nil && b._node != nil && a._node.root == b._node.root
}

// True only when required is charged itself or an ancestor of charged. Merely
// sharing a root is insufficient: sibling/descendant admission requires rebind.
covers :: proc(charged, required: Scope) -> bool {
	return same_root(charged, required) && in_path(required._node, charged._node)
}

@(private)
in_path :: proc(needle, start: ^Node) -> bool {
	node := start

	for node != nil {
		if node == needle do return true
		node = node.parent
	}

	return false
}

@(private)
path_closed :: proc(start: ^Node) -> bool {
	node := start

	for node != nil {
		if node.closed do return true
		node = node.parent
	}

	return false
}

reserve :: proc(scope: Scope, cost: Cost, phase: Job_Phase = .None) -> (Lease, Scope_Error) {
	node := scope._node

	if node == nil do return {}, .Invalid_Handle
	if !phase_valid(cost, phase) do return {}, .Invalid_Config
	root := node.root
	sync.lock(&root.mu)
	defer sync.unlock(&root.mu)
	error: Scope_Error
	if path_closed(node) do error = .Closed
	else if node.references == max(u64) do error = .Overflow
	if error == .None {
		for ancestor := node; ancestor != nil; ancestor = ancestor.parent {
			error = admit(ancestor, {}, cost)
			if error != .None do break
		}
	}

	if error != .None {
		reject(node)
		return {}, error
	}

	for ancestor := node; ancestor != nil; ancestor = ancestor.parent {
		change_usage(ancestor, {}, cost, .None, phase)
	}

	node.references += 1
	return { node, cost, phase }, .None
}

// Atomically replace all three resource counts. Increasing costs after close
// rejects; reducing/refunding remains possible. The existing job phase persists.
replace :: proc(owner: ^Lease, cost: Cost) -> Scope_Error {
	if owner == nil || owner._node == nil do return .Invalid_Handle
	node := owner._node
	old := owner._cost
	phase := owner._phase

	if cost.jobs == 0 do phase = .None
	if !phase_valid(cost, phase) do return .Invalid_Config
	sync.lock(&node.root.mu)
	defer sync.unlock(&node.root.mu)
	error: Scope_Error
	if (cost.bytes > old.bytes || cost.streams > old.streams || cost.jobs > old.jobs) && path_closed(node) {
		error = .Closed
	}

	if error == .None {
		for ancestor := node; ancestor != nil; ancestor = ancestor.parent {
			error = admit(ancestor, old, cost)
			if error != .None do break
		}
	}

	if error != .None {
		reject(node)
		return error
	}

	for ancestor := node; ancestor != nil; ancestor = ancestor.parent {
		change_usage(ancestor, old, cost, owner._phase, phase)
	}

	owner._cost, owner._phase = cost, phase
	return .None
}

// Combined jobs were admitted once; phase changes never acquire capacity, even
// after closure. The same lease persists through queue, execution and held result.
set_job_phase :: proc(owner: ^Lease, phase: Job_Phase) -> Scope_Error {
	if owner == nil || owner._node == nil do return .Invalid_Handle
	if !phase_valid(owner._cost, phase) do return .Invalid_Config
	node := owner._node
	sync.lock(&node.root.mu)
	defer sync.unlock(&node.root.mu)
	for ancestor := node; ancestor != nil; ancestor = ancestor.parent {
		change_usage(ancestor, owner._cost, owner._cost, owner._phase, phase)
	}

	owner._phase = phase
	return .None
}

// Destination admission excludes common ancestors, which already hold this
// charge. Failure, including a foreign root, preserves the original lease.
rebind :: proc(owner: ^Lease, destination: Scope) -> Scope_Error {
	if owner == nil || owner._node == nil || destination._node == nil do return .Invalid_Handle
	old, target := owner._node, destination._node

	if old.root != target.root do return .Foreign_Root
	if old == target do return .None
	root := old.root
	sync.lock(&root.mu)
	common := old

	for !in_path(common, target) do common = common.parent
	error: Scope_Error
	if path_closed(target) do error = .Closed
	else if target.references == max(u64) do error = .Overflow
	if error == .None {
		for ancestor := target; ancestor != common; ancestor = ancestor.parent {
			error = admit(ancestor, {}, owner._cost)
			if error != .None do break
		}
	}

	if error != .None {
		reject(target)
		sync.unlock(&root.mu)
		return error
	}

	for ancestor := old; ancestor != common; ancestor = ancestor.parent {
		change_usage(ancestor, owner._cost, {}, owner._phase, .None)
	}

	for ancestor := target; ancestor != common; ancestor = ancestor.parent {
		change_usage(ancestor, {}, owner._cost, .None, owner._phase)
	}

	target.references += 1
	owner._node = target
	sync.unlock(&root.mu)
	previous := Scope{ old }
	release_scope(&previous)
	return .None
}

release :: proc(owner: ^Lease) {
	if owner == nil do return
	old := owner^
	owner^ = {}
	if old._node == nil do return
	node := old._node
	sync.lock(&node.root.mu)
	for ancestor := node; ancestor != nil; ancestor = ancestor.parent {
		change_usage(ancestor, old._cost, {}, old._phase, .None)
	}

	sync.unlock(&node.root.mu)
	scope := Scope{ node }
	release_scope(&scope)
}

// These return borrowed views; retaining scope_of explicitly creates an owner.
scope_of :: proc(source: Lease) -> Scope {return { source._node }}
cost_of :: proc(source: Lease) -> Cost { return source._cost }
phase_of :: proc(source: Lease) -> Job_Phase { return source._phase }

@(private)
phase_valid :: proc(cost: Cost, phase: Job_Phase) -> bool {
	if cost.jobs == 0 do return phase == .None
	return phase == .Queued || phase == .Running || phase == .Held
}

@(private)
admit :: proc(node: ^Node, remove, add: Cost) -> Scope_Error {
	assert(
		node.used.bytes >= remove.bytes &&
		node.used.streams >= remove.streams &&
		node.used.jobs >= remove.jobs,
	)
	bytes := node.used.bytes - remove.bytes
	streams := node.used.streams - remove.streams
	jobs := node.used.jobs - remove.jobs

	if add.bytes > max(u64) - bytes { return .Overflow }
	if add.streams > max(u64) - streams { return .Overflow }
	if add.jobs > max(u64) - jobs { return .Overflow }
	if add.bytes > node.limits.bytes - bytes { return .Limit_Exceeded }
	if add.streams > node.limits.streams - streams { return .Limit_Exceeded }
	if add.jobs > node.limits.jobs - jobs { return .Limit_Exceeded }

	return .None
}

@(private)
change_usage :: proc(node: ^Node, remove, add: Cost, before, after: Job_Phase) {
	node.used.bytes = node.used.bytes - remove.bytes + add.bytes
	node.used.streams = node.used.streams - remove.streams + add.streams
	node.used.jobs = node.used.jobs - remove.jobs + add.jobs
	switch before {
	case .None:
	case .Queued:
		node.used.queued -= remove.jobs
	case .Running:
		node.used.running -= remove.jobs
	case .Held:
		node.used.held -= remove.jobs
	}

	switch after {
	case .None:
	case .Queued:
		node.used.queued += add.jobs
	case .Running:
		node.used.running += add.jobs
	case .Held:
		node.used.held += add.jobs
	}

	node.peak.bytes = max(node.peak.bytes, node.used.bytes)
	node.peak.streams = max(node.peak.streams, node.used.streams)
	node.peak.jobs = max(node.peak.jobs, node.used.jobs)
	node.peak.queued = max(node.peak.queued, node.used.queued)
	node.peak.running = max(node.peak.running, node.used.running)
	node.peak.held = max(node.peak.held, node.used.held)
}

@(private)
reject :: proc(start: ^Node) {
	node := start

	for node != nil {
		if node.rejected != max(u64) do node.rejected += 1
		node = node.parent
	}
}
