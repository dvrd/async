# Connection-load measurements

This harness measures owned loopback servers using the native async Runtime,
Go and Tokio. It retains raw requests, independent process samples, capacity
observations and instrumented growth timings. It does not tune the Runtime or
claim production capacity, performance parity, or zero regression.

Use the matching compiler and standard library described in the repository's
Webtools toolchain guide. Go, Cargo and pinned cached Tokio dependencies are
required. The independent process sampler currently requires Darwin libproc;
other platforms require their own actual measurement evidence.

```sh
python3 async/tests/load107/run.py \
  --odin /absolute/path/to/matching/odin \
  --core-root /absolute/path/to/matching/Odin \
  --shared-root /absolute/path/to/shared \
  --report /tmp/fresh-load107/receipt.json
```

The report directory must not already exist. Each invocation owns its listeners,
children and evidence. A development smoke run can select `--smoke
--repetitions 1 --duration-ms 200 --warmup-ms 50`; it always remains
`acceptance:false`. Add `--smoke-all` to exercise all configurations briefly.
Complete measurements require the entire matrix and the
independent raw-evidence validator. Failed attempts remain available for diagnosis.
Do not run other benchmarks, sanitizer matrices or compiler jobs during final
measurements. The driver rotates runtime order across repetitions/configurations.

## Workload and declared budgets

The matrix contains TCP fixed-frame and persistent HTTP/1.1 variants, 1 KiB and
64 KiB response bodies, and cheap versus mixed routes. The mixed workload uses
one actual two-millisecond blocking call per ten requests, offset by connection
index. The Go cgo call allows Go to compensate for a blocked OS thread; Tokio and
Odin worker callbacks block their current runtime worker. Actual process thread
counts are measured rather than equated to the two configured workers. This is
a measured scheduling difference, not identical internal scheduler behavior.

Each fresh server/generator pair executes six phases in the same process:
1, 16, 32, 33 and 64 connections, then drains to the original one-connection
workload. Connections ramp in paced batches. Each phase has 250 ms warmup,
two seconds of measurement, one millisecond client think time, a five-second
request timeout and exact verification against a prepared byte pattern. Every
configuration runs at least three times on each runtime: 72 process pairs and
432 phase cells at the default settings. Collection stops when a cell exceeds
10% errors; errors are retained rather than omitted from latency evidence.

The native Runtime starts with capacity for 32 connections plus explicit
listener bookkeeping. During the 32-connection measurement, its controller grows
capacity to 64 while existing requests continue. The low-load phase after drain
retains that high-water capacity. Go and Tokio do not expose an equivalent
Runtime reservation API; their growth result explicitly says not applicable.
The connection counts use Odin's initial capacity as a shared reference point,
and do not imply equivalent internal storage capacities in other runtimes.

HTTP/1.1 uses bounded request heads and no pipelining; fixed TCP uses an eight-byte
sequence/route request. Both return the same immutable payload. This matrix
contains no TLS, HTTP/2 or HTTP/3 performance evidence. All hosts explicitly
enable TCP_NODELAY on accepted sockets. Darwin's existing native accept path
does not currently apply its default option, so the fixture sets it directly;
this harness does not repair that separate Core behavior.

## Measurements and limits

Raw requests retain IDs, route classes, timestamps, byte counts, verification
results and errors. Percentiles use nearest rank, including failed outcomes;
throughput denominators use the generator's actual measurement duration.
Request start is one admission timestamp checked against the launch cutoff;
latency includes any later setup or scheduling preemption. Successful observation
continues through the declared cutoff even when no further request is eligible.
Started response overruns remain included; error aborts can end promptly. The
end timestamp precedes raw-log draining and percentile serialization.
Repetitions remain separate, with median, range, standard deviation and CV.
Cheap-route latency remains separate from blocking-route latency.

The generator is closed-loop. Its measurements retain coordinated omission and
can be limited by the generator or the shared host. The independent sampler
records both processes every 50 ms: process identity, cumulative user/system
CPU, RSS, physical footprint and OS thread count. CPU deltas use the sampled
phase envelope; it includes command and warmup boundaries and is not an exact
per-request CPU attribution. Sampled RSS maxima are not kernel peak RSS.
Raw Mach CPU counters and their measured timebase remain alongside converted
nanoseconds; a bounded busy-loop calibration verifies those units.

Native growth measurements distinguish reactor/scheduler acquisition waits,
both-lock hold time, allocation, copy/commit, old-buffer freeing and total time.
Copied bytes reflect actual arrays; initialization counts are separate. Old
buffers still free under the existing locks. Profiling clock reads occur only
in the explicit measured API, and their overhead is part of that observation.
The ordinary reserve API keeps its callable type and behavior.

Allocator grants, retained runtime bookkeeping after drain, OS RSS and backend
heap caches are distinct. Unknown backend retention is explicitly unavailable;
it is never fabricated by subtracting live bytes from RSS. Cross-runtime heap
statistics retain their individual metric scopes. No result establishes a
performance budget or parity unless an explicit later comparison supplies and
verifies that claim.

`validate.py` recomputes observations from raw evidence. Its negative controls
exercise missing repetitions, incompatible inputs, request errors/corruption,
bad clocks, missing process coverage and misleading growth/ownership claims.

The common generator has four regression tests for think-time gaps, actual
response overruns, prompt corruption abort and admission timestamps:

```sh
cd async/tests/load107/generator
CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off go test -v main.go main_test.go
```
