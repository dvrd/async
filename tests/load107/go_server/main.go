// Owned Go runtime baseline for OKAMI-107. No production transport dependency.
package main

/*
#include <errno.h>
#include <time.h>
static int bench_block_two_ms(void) {
    struct timespec left = {0, 2000000}, remaining;
    for (int attempt = 0; attempt < 64; attempt++) {
        if (nanosleep(&left, &remaining) == 0) return 0;
        if (errno != EINTR) return errno;
        left = remaining;
    }
    return EINTR;
}
*/
import "C"

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const ceiling = 64

type host struct {
	protocol, metricScope string
	payload               []byte
	header                []byte
	workers, initial      int
	listener              net.Listener
	mu                    sync.Mutex
	connections           map[net.Conn]struct{}
	closing               bool
	wait                  sync.WaitGroup
	accepted, rejected    atomic.Uint64
	requests, blocking    atomic.Uint64
	errors, blockErrors   atomic.Uint64
}

func emit(kind string, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s %s\n", kind, data)
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) != 0 {
		n, err := writer.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
		data = data[n:]
	}
	return nil
}

func readHTTP(reader *bufio.Reader) (bool, error) {
	used, first := 0, true
	blocking := false
	for used < 4096 {
		line, err := reader.ReadSlice('\n')
		used += len(line)
		if err != nil {
			return false, err
		}
		if used > 4096 || len(line) < 2 || line[len(line)-2] != '\r' {
			return false, errors.New("invalid bounded HTTP head")
		}
		if first {
			first = false
			switch string(line) {
			case "GET /cheap HTTP/1.1\r\n":
			case "GET /block HTTP/1.1\r\n":
				blocking = true
			default:
				return false, errors.New("unsupported request line")
			}
		} else if len(line) == 2 {
			return blocking, nil
		} else {
			name, value, ok := strings.Cut(strings.TrimSuffix(string(line), "\r\n"), ":")
			if !ok || strings.EqualFold(name, "Transfer-Encoding") ||
				strings.EqualFold(name, "Content-Length") && strings.TrimSpace(value) != "0" {
				return false, errors.New("unsupported request framing")
			}
		}
	}
	return false, errors.New("request head limit")
}

func (h *host) serve(conn net.Conn) {
	defer h.wait.Done()
	defer func() {
		conn.Close()
		h.mu.Lock()
		delete(h.connections, conn)
		h.mu.Unlock()
	}()
	reader := bufio.NewReaderSize(conn, 4096)
	var frame [8]byte
	for {
		blocking := false
		var err error
		if h.protocol == "tcp" {
			_, err = io.ReadFull(reader, frame[:])
			if err == nil {
				route := binary.BigEndian.Uint32(frame[4:])
				if route > 1 {
					err = errors.New("invalid route")
				}
				blocking = route == 1
			}
		} else {
			blocking, err = readHTTP(reader)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				h.errors.Add(1)
			}
			return
		}
		if blocking {
			// cgo enters the Go scheduler's syscall path: this really blocks an
			// OS thread, while Go may release its P and create replacement Ms.
			// That scheduler difference is measured, not hidden as time.Sleep.
			if result := C.bench_block_two_ms(); result != 0 {
				h.blockErrors.Add(1)
				return
			}
			h.blocking.Add(1)
		}
		if h.protocol == "http1" {
			if err = writeAll(conn, h.header); err != nil {
				h.errors.Add(1)
				return
			}
		}
		if err = writeAll(conn, h.payload); err != nil {
			h.errors.Add(1)
			return
		}
		h.requests.Add(1)
	}
}

func (h *host) accept() {
	defer h.wait.Done()
	for {
		conn, err := h.listener.Accept()
		if err != nil {
			return
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			if err := tcp.SetNoDelay(true); err != nil {
				h.errors.Add(1)
				h.rejected.Add(1)
				conn.Close()
				continue
			}
		}
		h.mu.Lock()
		if h.closing || len(h.connections) >= ceiling {
			h.mu.Unlock()
			h.rejected.Add(1)
			conn.Close()
			continue
		}
		h.connections[conn] = struct{}{}
		h.accepted.Add(1)
		h.wait.Add(1)
		h.mu.Unlock()
		go h.serve(conn)
	}
}

func (h *host) state() map[string]any {
	h.mu.Lock()
	active := len(h.connections)
	h.mu.Unlock()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	na := map[string]string{}
	for _, field := range []string{"task_capacity", "io_capacity", "registered_tasks", "retiring_tasks", "ready_tasks", "running_callbacks", "io_reserved"} {
		na[field] = "Go runtime does not expose a comparable internal capacity/task-slot snapshot"
	}
	na["allocator_peak_live_bytes"] = "MemStats has no exact peak allocated-live-object byte counter"
	na["allocator_backend_retained_bytes"] = "No uniform backend-retention metric; explicit Go heap fields reported separately"
	return map[string]any{
		"runtime": "go", "active_connections": active, "workers_configured": h.workers,
		"task_capacity": nil, "io_capacity": nil, "registered_tasks": nil,
		"retiring_tasks": nil, "ready_tasks": nil, "running_callbacks": nil, "io_reserved": nil,
		"allocator_live_bytes": memory.HeapAlloc, "allocator_peak_live_bytes": nil,
		"allocator_backend_retained_bytes": nil, "allocator_metric_scope": h.metricScope,
		"metrics_not_applicable": na, "goroutines": runtime.NumGoroutine(),
		"accepted_connections": h.accepted.Load(), "rejected_connections": h.rejected.Load(),
		"completed_requests": h.requests.Load(), "blocking_requests": h.blocking.Load(),
		"io_errors": h.errors.Load(), "blocking_errors": h.blockErrors.Load(),
		"memstats": map[string]any{
			"HeapAlloc": memory.HeapAlloc, "HeapSys": memory.HeapSys, "HeapInuse": memory.HeapInuse,
			"HeapIdle": memory.HeapIdle, "HeapReleased": memory.HeapReleased,
			"TotalAlloc": memory.TotalAlloc, "Mallocs": memory.Mallocs, "Frees": memory.Frees, "NumGC": memory.NumGC,
		},
	}
}

func (h *host) stop() {
	h.mu.Lock()
	h.closing = true
	peers := make([]net.Conn, 0, len(h.connections))
	for conn := range h.connections {
		peers = append(peers, conn)
	}
	h.mu.Unlock()
	h.listener.Close()
	for _, conn := range peers {
		conn.Close()
	}
	h.wait.Wait()
	state := h.state()
	state["clean_shutdown"] = state["active_connections"] == 0
	emit("stopped", state)
}

func main() {
	protocol := flag.String("protocol", "tcp", "tcp or http1")
	payload := flag.Int("payload", 1024, "1024 or65536 response bytes")
	workers := flag.Int("workers", 2, "Go GOMAXPROCS, not OS-thread limit")
	capacity := flag.Int("capacity", 32, "common reference connection capacity, not a Go runtime reservation")
	flag.Parse()
	if (*protocol != "tcp" && *protocol != "http1") || (*payload != 1024 && *payload != 65536) || *workers != 2 || *capacity != 32 {
		fmt.Fprintln(os.Stderr, "invalid workload configuration")
		os.Exit(2)
	}
	runtime.GOMAXPROCS(*workers)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	h := &host{
		protocol: *protocol, workers: *workers, initial: *capacity, listener: listener,
		payload: make([]byte, *payload), connections: make(map[net.Conn]struct{}),
		metricScope: "runtime.MemStats.HeapAlloc: allocated Go heap-object bytes, including not-yet-collected dead objects; excludes C allocations and is not reachability or RSS",
	}
	for index := range h.payload {
		h.payload[index] = byte(index % 251)
	}
	h.header = []byte("HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(*payload) + "\r\nContent-Type: application/octet-stream\r\n\r\n")
	h.wait.Add(1)
	go h.accept()
	emit("ready", map[string]any{
		"runtime": "go", "port": listener.Addr().(*net.TCPAddr).Port, "protocol": *protocol,
		"payload": *payload, "workers": *workers, "initial_capacity": *capacity, "max_connections": ceiling,
		"blocking_operation": "cgo nanosleep2ms with bounded EINTR remainder retries; OS thread blocks, Go may hand off its P",
	})
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		switch strings.TrimSpace(scanner.Text()) {
		case "p":
			emit("state", h.state())
		case "g64":
			emit("growth", map[string]any{"runtime": "go", "applicable": false, "error": nil,
				"reason": "Go runtime capacity is opaque; fixed64 connection safety ceiling is unchanged",
				"before": nil, "after": nil, "metrics": nil})
		case "s":
			h.stop()
			return
		default:
			emit("error", map[string]any{"error": "unsupported control command"})
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	h.stop()
}
