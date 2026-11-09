package async

import "core:sync"

// A point-in-time receive-queue observation, never a promise that a peer remains
// healthy. Errors have no probe value and must not be treated as Empty.
Stream_Probe :: enum {Invalid, Empty, Data, Closed}

// Inspect one byte without consuming it or changing readiness/timers. Call only
// on the owning task with a live stream and no concurrent reader. All adopted
// descriptors are nonblocking. Data includes incomplete protocol records; callers
// that require a clean boundary should retire conservatively. No retry or wait.
probe_stream :: proc(socket:Socket)->(Stream_Probe,Error) {
 r:=socket._runtime
 if r==nil do return .Invalid,{kind=.Closed}
 sync.lock(&r.reactor.mu)
 defer sync.unlock(&r.reactor.mu)
 slot,_,error:=lookup_socket_locked(socket)
 if error.kind!=.None do return .Invalid,error
 if slot.kind!=.Stream do return .Invalid,{kind=.Invalid_Socket}
 if slot.task!=_current_task do return .Invalid,{kind=.Wrong_Task}
 if cancelled(slot.task) do return .Invalid,{kind=.Cancelled}
 return socket_probe_once(slot.socket)
}
