package async

import "core:sync"
import "core:thread"
import "core:time"

// Explicit reserve observations, not a background profiler. Durations are
// monotonic wall intervals, including observer clock overhead. both_locked_ns
// spans acquisition of both locks through immediately before scheduler unlock;
// it includes allocation, copy/commit and old-storage free, as reserve does.
// copy_commit_ns also includes swaps and new free-index initialization.
Reserve_Metrics :: struct {
 before,after:Capacity,
 changed:bool,
 reactor_wait_ns,scheduler_wait_ns,both_locked_ns:i64,
 allocation_ns,copy_commit_ns,free_ns,total_ns:i64,
 copied_ready_bytes,copied_io_bytes,copied_free_index_bytes:u64,
 // New logical slots zero-initialized by allocation, and new free indices
 // written by commit. Copy byte counts above describe only actual copies.
 initialized_io_slots,initialized_free_indices:int,
}

// Preserves reserve's errors, ownership and atomic commit. Only this explicit
// path reads profiling clocks; ordinary reserve keeps its original signature.
reserve_measured :: proc(r:^Runtime,requested:Capacity)->(error:Error,metrics:Reserve_Metrics) {
 start:=time.tick_now()
 if r==nil {return {kind=.Invalid_Config},metrics}
 error=reserve_internal(r,requested,&metrics)
 metrics.total_ns=i64(time.tick_diff(start,time.tick_now()))
 return
}

Runtime_Snapshot :: struct {
 task_capacity,io_capacity:int,
 registered_tasks,retiring_tasks,ready_tasks,running_callbacks:int,
 io_reserved,workers_configured:int,
 // Actual currently owned backing for ready/IO/free-index/worker-pointer
 // arrays, excluding Runtime/Task payloads, OS allocations and allocator cache.
 bookkeeping_storage_bytes:u64,
}

// Runtime lifetime remains externally owned, as with capacity. Does not race
// init/destroy. Snapshot is coherent under reactor -> scheduler locks and never
// calls user callbacks. io_reserved includes listeners and open idle sockets;
// it is not a count of armed readiness waits or active application connections.
runtime_snapshot :: proc(r:^Runtime)->(Runtime_Snapshot,Error) {
 if r==nil {return {},{kind=.Invalid_Config}}
 sync.lock(&r.reactor.mu);defer sync.unlock(&r.reactor.mu)
 sync.lock(&r.scheduler.mu);defer sync.unlock(&r.scheduler.mu)
 s:=&r.scheduler;rx:=&r.reactor
 if !s.initialized {return {},{kind=.Not_Initialized}}
 return {task_capacity=len(s.ready),io_capacity=len(rx.slots),
  registered_tasks=s.registered,retiring_tasks=s.retiring,ready_tasks=s.count,
  running_callbacks=s.active,io_reserved=len(rx.slots)-rx.free_count,
  workers_configured=len(s.threads),
  bookkeeping_storage_bytes=u64(len(s.ready))*u64(size_of(^Task))+
   u64(len(rx.slots))*u64(size_of(Waiter))+u64(len(rx.free_slots))*u64(size_of(int))+
   u64(len(s.threads))*u64(size_of(^thread.Thread))},{}
}
