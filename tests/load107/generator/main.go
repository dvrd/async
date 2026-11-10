// One owned load generator for all OKAMI-107 backends. Closed loop; no
// coordinated-omission correction. Source data and payload buffers are prepared.
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxConnections = 64
const requestTimeout = 5 * time.Second

type connection struct {
	id       int
	sequence uint32
	conn     net.Conn
	reader   *bufio.Reader
	body     []byte
	lastEnd  time.Time
}

type requestRow struct {
	ID            uint64 `json:"id"`
	Connection    int    `json:"connection"`
	Sequence      uint32 `json:"sequence"`
	Route         string `json:"route"`
	ScheduledNS   int64  `json:"scheduled_ns"`
	StartNS       int64  `json:"start_ns"`
	EndNS         int64  `json:"end_ns"`
	BytesExpected int    `json:"bytes_expected"`
	BytesReceived int    `json:"bytes_received"`
	Error         string `json:"error"`
	PayloadOK     bool   `json:"payload_ok"`
}

type measureOptions struct {
	Phase      string `json:"phase"`
	DurationMS int64  `json:"duration_ms"`
	WarmupMS   int64  `json:"warmup_ms"`
	ThinkUS    int64  `json:"think_us"`
	Mixed      bool   `json:"mixed"`
	Output     string `json:"output"`
}

type aggregate struct {
	Requests, Received, Errors, PayloadErrors uint64
	Bytes                                     uint64
	Latencies                                 []int64
}

type generator struct {
	port     int
	protocol string
	payload  []byte
	origin   time.Time
	clients  []*connection
	nextID   atomic.Uint64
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

func (g *generator) ns(at time.Time) int64 { return at.Sub(g.origin).Nanoseconds() }

func (g *generator) setConnections(count int) error {
	if count < 0 || count > maxConnections {
		return errors.New("connection count outside0..64")
	}
	for len(g.clients) > count {
		last := len(g.clients) - 1
		g.clients[last].conn.Close()
		g.clients[last] = nil
		g.clients = g.clients[:last]
	}
	for len(g.clients) < count {
		// The same bounded1ms connection ramp is used for every implementation.
		if len(g.clients) != 0 {
			time.Sleep(time.Millisecond)
		}
		conn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(g.port)), requestTimeout)
		if err != nil {
			return err
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			if err := tcp.SetNoDelay(true); err != nil {
				conn.Close()
				return fmt.Errorf("configure TCP_NODELAY: %w", err)
			}
		}
		g.clients = append(g.clients, &connection{
			id: len(g.clients), conn: conn, reader: bufio.NewReaderSize(conn, 4096), body: make([]byte, len(g.payload)),
		})
	}
	return nil
}

func responseHead(reader *bufio.Reader, payload int) error {
	used, first, lengthSeen := 0, true, false
	for used < 4096 {
		line, err := reader.ReadSlice('\n')
		used += len(line)
		if err != nil {
			return err
		}
		if used > 4096 || len(line) < 2 || line[len(line)-2] != '\r' {
			return errors.New("invalid bounded response head")
		}
		if first {
			first = false
			if string(line) != "HTTP/1.1 200 OK\r\n" {
				return errors.New("unexpected HTTP status")
			}
		} else if len(line) == 2 {
			if !lengthSeen {
				return errors.New("missing response Content-Length")
			}
			return nil
		} else {
			name, value, ok := strings.Cut(strings.TrimSuffix(string(line), "\r\n"), ":")
			if !ok || strings.EqualFold(name, "Transfer-Encoding") ||
				strings.EqualFold(name, "Connection") && strings.EqualFold(strings.TrimSpace(value), "close") {
				return errors.New("unsupported response framing")
			}
			if strings.EqualFold(name, "Content-Length") {
				n, err := strconv.Atoi(strings.TrimSpace(value))
				if err != nil || lengthSeen || n != payload {
					return errors.New("invalid response Content-Length")
				}
				lengthSeen = true
			}
		}
	}
	return errors.New("response head limit")
}

func (g *generator) exchange(c *connection, mixed bool, scheduled, admitted time.Time) requestRow {
	sequence := c.sequence
	c.sequence++
	blocking := mixed && (uint64(sequence)+uint64(c.id))%10 == 0
	route := "cheap"
	if blocking {
		route = "block"
	}
	started := admitted
	row := requestRow{Connection: c.id, Sequence: sequence, Route: route,
		ScheduledNS: g.ns(scheduled), StartNS: g.ns(started), BytesExpected: len(g.payload)}
	err := c.conn.SetDeadline(started.Add(requestTimeout))
	if err == nil && g.protocol == "tcp" {
		var frame [8]byte
		binary.BigEndian.PutUint32(frame[:4], sequence)
		if blocking {
			binary.BigEndian.PutUint32(frame[4:], 1)
		}
		err = writeAll(c.conn, frame[:])
	} else if err == nil {
		request := "GET /" + route + " HTTP/1.1\r\nHost: loopback\r\nContent-Length: 0\r\n\r\n"
		err = writeAll(c.conn, []byte(request))
	}
	if err == nil && g.protocol == "http1" {
		err = responseHead(c.reader, len(g.payload))
	}
	if err == nil {
		row.BytesReceived, err = io.ReadFull(c.reader, c.body)
	}
	row.PayloadOK = err == nil && bytes.Equal(c.body, g.payload)
	if err != nil {
		row.Error = err.Error()
	} else if !row.PayloadOK {
		row.Error = "payload mismatch"
	}
	ended := time.Now()
	c.lastEnd = ended
	row.EndNS = g.ns(ended)
	return row
}

func add(a *aggregate, row requestRow) {
	a.Requests++
	a.Bytes += uint64(row.BytesReceived)
	a.Latencies = append(a.Latencies, row.EndNS-row.StartNS)
	if row.Error != "" || !row.PayloadOK || row.BytesReceived != row.BytesExpected {
		a.Errors++
		if row.Error == "payload mismatch" {
			a.PayloadErrors++
		}
	} else {
		a.Received++
	}
}

func percentile(sorted []int64, fraction float64) any {
	if len(sorted) == 0 {
		return nil
	}
	index := int(math.Ceil(fraction*float64(len(sorted)))) - 1
	return sorted[max(0, index)]
}

func summary(a aggregate, elapsed int64) map[string]any {
	sort.Slice(a.Latencies, func(i, j int) bool { return a.Latencies[i] < a.Latencies[j] })
	rate := float64(0)
	if elapsed > 0 {
		rate = float64(a.Received) * 1e9 / float64(elapsed)
	}
	return map[string]any{
		"requests": a.Requests, "requested": a.Requests, "received": a.Received,
		"error_count": a.Errors, "errors": a.Errors, "payload_error_count": a.PayloadErrors,
		"bytes_received": a.Bytes, "p50_ns": percentile(a.Latencies, .50),
		"p95_ns": percentile(a.Latencies, .95), "p99_ns": percentile(a.Latencies, .99),
		"throughput_rps": rate,
	}
}

func (g *generator) measure(options measureOptions) error {
	if options.Phase == "" || options.DurationMS < 1 || options.DurationMS > 60000 ||
		options.WarmupMS < 0 || options.WarmupMS > 10000 || options.ThinkUS < 1 || options.ThinkUS > 1000000 ||
		options.Output == "" || len(g.clients) == 0 {
		return errors.New("invalid measurement configuration")
	}
	if err := os.MkdirAll(filepath.Dir(options.Output), 0700); err != nil {
		return err
	}
	file, err := os.OpenFile(options.Output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	think := time.Duration(options.ThinkUS) * time.Microsecond
	warmupEnd := time.Now().Add(time.Duration(options.WarmupMS) * time.Millisecond)
	var warmupErrors atomic.Uint64
	var wait sync.WaitGroup
	for _, client := range g.clients {
		wait.Add(1)
		go func(c *connection) {
			defer wait.Done()
			for time.Now().Before(warmupEnd) {
				now := time.Now()
				row := g.exchange(c, options.Mixed, now, now)
				if row.Error != "" {
					warmupErrors.Add(1)
					return
				}
				next := c.lastEnd.Add(think)
				if !next.Before(warmupEnd) {
					return
				}
				time.Sleep(time.Until(next))
			}
		}(client)
	}
	wait.Wait()
	if left := time.Until(warmupEnd); left > 0 {
		time.Sleep(left)
	}
	start := time.Now()
	requestedDuration := time.Duration(options.DurationMS) * time.Millisecond
	launchStop := start.Add(requestedDuration)
	emit("measuring", map[string]any{"phase": options.Phase, "measurement_start_ns": g.ns(start), "requested_duration_ns": requestedDuration.Nanoseconds()})
	rows := make(chan requestRow, maxConnections*8)
	var aborted atomic.Bool
	abortSignal := make(chan struct{})
	abort := func() {
		if aborted.CompareAndSwap(false, true) {
			close(abortSignal)
		}
	}
	if warmupErrors.Load() != 0 {
		abort()
	}
	all, cheap, block := aggregate{}, aggregate{}, aggregate{}
	var writerError error
	written := make(chan struct{})
	go func() {
		defer close(written)
		buffer := bufio.NewWriterSize(file, 64<<10)
		encoder := json.NewEncoder(buffer)
		for row := range rows {
			add(&all, row)
			if all.Errors*10 > all.Requests {
				abort()
			}
			if row.Route == "block" {
				add(&block, row)
			} else {
				add(&cheap, row)
			}
			if writerError == nil {
				writerError = encoder.Encode(row)
				if writerError != nil {
					abort()
				}
			}
		}
		if err := buffer.Flush(); writerError == nil {
			writerError = err
		}
	}()
	for _, client := range g.clients {
		wait.Add(1)
		go func(c *connection) {
			defer wait.Done()
			scheduled := start
			if c.lastEnd.Add(think).After(scheduled) {
				scheduled = c.lastEnd.Add(think)
			}
			for !aborted.Load() {
				if !scheduled.Before(launchStop) {
					return
				}
				if delay := time.Until(scheduled); delay > 0 {
					time.Sleep(delay)
				}
				admitted := time.Now()
				if !admitted.Before(launchStop) || aborted.Load() {
					return
				}
				id := g.nextID.Add(1)
				row := g.exchange(c, options.Mixed, scheduled, admitted)
				row.ID = id
				rows <- row
				scheduled = c.lastEnd.Add(think)
			}
		}(client)
	}
	wait.Wait()
	// A think interval can make every worker ineligible before the requested
	// observation window ends. Keep observing through the real cutoff, while
	// an asynchronous logger error can still abort promptly. Timestamp before
	// flushing raw output so serialization is outside the request denominator.
	if remaining := time.Until(launchStop); remaining > 0 {
		timer := time.NewTimer(remaining)
		select {
		case <-timer.C:
		case <-abortSignal:
		}
		timer.Stop()
	}
	end := time.Now()
	close(rows)
	<-written
	if writerError != nil {
		return writerError
	}
	elapsed := end.Sub(start).Nanoseconds()
	result := summary(all, elapsed)
	result["phase"] = options.Phase
	result["connections"] = len(g.clients)
	result["measurement_start_ns"] = g.ns(start)
	result["measurement_end_ns"] = g.ns(end)
	result["requested_duration_ns"] = requestedDuration.Nanoseconds()
	result["duration_ns"], result["elapsed_ns"] = elapsed, elapsed
	result["warmup_ms"], result["think_us"], result["mixed"] = options.WarmupMS, options.ThinkUS, options.Mixed
	result["warmup_error_count"] = warmupErrors.Load()
	result["aborted"] = aborted.Load()
	result["clock"] = "go_monotonic_since_process_origin"
	result["output"] = options.Output
	result["per_route"] = map[string]any{"cheap": summary(cheap, elapsed), "block": summary(block, elapsed)}
	emit("measured", result)
	return nil
}

func main() {
	port := flag.Int("port", 0, "owned loopback server port")
	protocol := flag.String("protocol", "tcp", "tcp or http1")
	payload := flag.Int("payload", 1024, "1024 or65536 response bytes")
	flag.Parse()
	if *port < 1 || *port > 65535 || (*protocol != "tcp" && *protocol != "http1") || (*payload != 1024 && *payload != 65536) {
		fmt.Fprintln(os.Stderr, "invalid generator configuration")
		os.Exit(2)
	}
	runtime.GOMAXPROCS(2)
	g := generator{port: *port, protocol: *protocol, origin: time.Now(), payload: make([]byte, *payload)}
	for index := range g.payload {
		g.payload[index] = byte(index % 251)
	}
	emit("ready", map[string]any{"implementation": "go-generator", "pid": os.Getpid(), "port": *port,
		"protocol": *protocol, "payload": *payload, "clock": "go_monotonic_since_process_origin",
		"clock_origin_unix_ns": g.origin.UnixNano(), "request_timeout_ms": 5000,
		"ramp_interval_us": 1000, "max_connections": maxConnections, "coordinated_omission_correction": false})
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 65536)
	for scanner.Scan() {
		command := scanner.Text()
		kind, rest, _ := strings.Cut(command, " ")
		switch kind {
		case "set", "drain":
			count, err := strconv.Atoi(strings.TrimSpace(rest))
			if err == nil {
				err = g.setConnections(count)
			}
			if err != nil {
				emit("error", map[string]any{"error": err.Error()})
			} else {
				emit("connections", map[string]any{"connections": len(g.clients), "command": kind})
			}
		case "measure":
			var options measureOptions
			err := json.Unmarshal([]byte(rest), &options)
			if err == nil {
				err = g.measure(options)
			}
			if err != nil {
				emit("error", map[string]any{"error": err.Error()})
			}
		case "stop":
			g.setConnections(0)
			emit("stopped", map[string]any{"connections": 0, "clean_shutdown": true})
			return
		default:
			emit("error", map[string]any{"error": "unsupported control command"})
		}
	}
	g.setConnections(0)
	if err := scanner.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}
