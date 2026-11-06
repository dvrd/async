/*
Package async provides bounded, stackless cooperative tasks, timers and
nonblocking TCP sockets. It uses a shared pool whose workers can execute an
entire connection state machine; no per-connection native stack is required.

Task callbacks explicitly return Waiting, Yield or Done. I/O returning Pending
has armed readiness: preserve caller-owned state and return Waiting. Buffers are
never retained across I/O calls. Task-owned sockets close before on_done.

See README.md for ownership, cancellation, allocator/context and platform
contracts, and examples/echo for a complete server that shuts down cleanly.
*/
package async
