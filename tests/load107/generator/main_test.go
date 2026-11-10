package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type measuredWindow struct {
	Start    int64  `json:"measurement_start_ns"`
	End      int64  `json:"measurement_end_ns"`
	Elapsed  int64  `json:"elapsed_ns"`
	Planned  int64  `json:"requested_duration_ns"`
	Requests uint64 `json:"requests"`
	Errors   uint64 `json:"error_count"`
	Aborted  bool   `json:"aborted"`
}

// Exercise the public measurement path against an owned persistent peer. Pipe
// reads/writes still require the generator's real framing and payload checks.
func measurementPeer(t *testing.T, delay time.Duration, corrupt bool) *generator {
	t.Helper()
	client, server := net.Pipe()
	payload := make([]byte, 1024)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	response := bytes.Clone(payload)
	if corrupt {
		response[0] ^= 1
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		var frame [8]byte
		for {
			if _, err := io.ReadFull(server, frame[:]); err != nil {
				return
			}
			time.Sleep(delay)
			if err := writeAll(server, response); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		client.Close()
		server.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("owned peer did not stop")
		}
	})
	return &generator{protocol: "tcp", payload: payload, origin: time.Now(), clients: []*connection{{
		conn: client, reader: bufio.NewReader(client), body: make([]byte, len(payload)),
	}}}
}

func measureWindow(t *testing.T, g *generator, durationMS, thinkUS int64) (measuredWindow, []requestRow) {
	t.Helper()
	directory := t.TempDir()
	control, err := os.Create(filepath.Join(directory, "control"))
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = control
	err = g.measure(measureOptions{Phase: t.Name(), DurationMS: durationMS, ThinkUS: thinkUS,
		Output: filepath.Join(directory, "requests.jsonl")})
	os.Stdout = previous
	control.Close()
	if err != nil {
		t.Fatal(err)
	}
	output, err := os.ReadFile(control.Name())
	if err != nil {
		t.Fatal(err)
	}
	var result measuredWindow
	var ack struct {
		Start int64 `json:"measurement_start_ns"`
	}
	var haveAck, haveMeasured bool
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		kind, value, _ := strings.Cut(line, " ")
		switch kind {
		case "measuring":
			err = json.Unmarshal([]byte(value), &ack)
			haveAck = true
		case "measured":
			err = json.Unmarshal([]byte(value), &result)
			haveMeasured = true
		default:
			t.Fatalf("unexpected control output %q", line)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !haveAck || !haveMeasured || ack.Start != result.Start || result.End-result.Start != result.Elapsed {
		t.Fatalf("inconsistent actual window: %+v ack=%+v", result, ack)
	}
	raw, err := os.ReadFile(filepath.Join(directory, "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []requestRow
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		var row requestRow
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		if row.StartNS < result.Start || row.EndNS < row.StartNS || row.EndNS > result.End {
			t.Fatalf("raw completion outside actual window: %+v", row)
		}
		rows = append(rows, row)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if uint64(len(rows)) != result.Requests {
		t.Fatalf("lost raw completions: %d != %d", len(rows), result.Requests)
	}
	t.Logf("elapsed_ns=%d planned_ns=%d rows=%d aborted=%v", result.Elapsed, result.Planned, len(rows), result.Aborted)
	return result, rows
}

func TestMeasurementWaitsThroughThinkGap(t *testing.T) {
	g := measurementPeer(t, 0, false)
	first, rows := measureWindow(t, g, 200, 300000)
	if first.Aborted || first.Errors != 0 || len(rows) != 1 || first.Elapsed < first.Planned {
		t.Fatalf("successful think-gap window ended early: %+v rows=%d", first, len(rows))
	}
	// The same connection has no eligible next request within this window.
	second, rows := measureWindow(t, g, 200, 1000000)
	if second.Aborted || len(rows) != 0 || second.Elapsed < second.Planned {
		t.Fatalf("zero-eligible window ended early: %+v rows=%d", second, len(rows))
	}
}

func TestMeasurementRetainsResponseOverrun(t *testing.T) {
	g := measurementPeer(t, 250*time.Millisecond, false)
	window, rows := measureWindow(t, g, 100, 1000)
	if window.Aborted || window.Errors != 0 || len(rows) != 1 || !rows[0].PayloadOK || window.Elapsed < 250_000_000 {
		t.Fatalf("response overrun omitted: %+v rows=%+v", window, rows)
	}
}

func TestMeasurementCorruptionAbortsPromptly(t *testing.T) {
	g := measurementPeer(t, 0, true)
	window, rows := measureWindow(t, g, 1000, 1000)
	if !window.Aborted || window.Errors != 1 || len(rows) != 1 || rows[0].Error != "payload mismatch" || rows[0].PayloadOK || window.Elapsed >= 500_000_000 {
		t.Fatalf("corruption not retained or abort delayed: %+v rows=%+v", window, rows)
	}
}

type observedDeadline struct {
	net.Conn
	deadline time.Time
}

func (c *observedDeadline) SetDeadline(deadline time.Time) error {
	c.deadline = deadline
	return c.Conn.SetDeadline(deadline)
}

func TestExchangeUsesAdmissionTimestamp(t *testing.T) {
	g := measurementPeer(t, 0, false)
	c := g.clients[0]
	observed := &observedDeadline{Conn: c.conn}
	c.conn = observed
	admitted := time.Now()
	// Model descheduling after the worker's cutoff check. That interval belongs
	// to the admitted request's latency and must not move its start past cutoff.
	time.Sleep(30 * time.Millisecond)
	row := g.exchange(c, false, admitted, admitted)
	if row.Error != "" || !row.PayloadOK || row.StartNS != g.ns(admitted) || row.EndNS-row.StartNS < 30_000_000 {
		t.Fatalf("admission/preemption interval lost: admitted=%d row=%+v", g.ns(admitted), row)
	}
	if !observed.deadline.Equal(admitted.Add(requestTimeout)) {
		t.Fatalf("request deadline moved after admission: %v", observed.deadline)
	}
	t.Logf("admitted_ns=%d start_ns=%d latency_ns=%d", g.ns(admitted), row.StartNS, row.EndNS-row.StartNS)
}
