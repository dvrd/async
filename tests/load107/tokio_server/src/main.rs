//! Owned loopback baseline. Blocking routes intentionally block Tokio workers.
use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{self, BufRead, Write};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

struct TrackedAllocator;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
fn grant(size: usize) {
    let live = LIVE.fetch_add(size, Relaxed) + size;
    PEAK.fetch_max(live, Relaxed);
}
unsafe impl GlobalAlloc for TrackedAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = System.alloc(layout);
        if !p.is_null() {
            grant(layout.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = System.alloc_zeroed(layout);
        if !p.is_null() {
            grant(layout.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        System.dealloc(p, layout);
        LIVE.fetch_sub(layout.size(), Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let next = System.realloc(p, layout, size);
        if !next.is_null() {
            if size >= layout.size() {
                grant(size - layout.size());
            } else {
                LIVE.fetch_sub(layout.size() - size, Relaxed);
            }
        }
        next
    }
}
#[global_allocator]
static ALLOCATOR: TrackedAllocator = TrackedAllocator;

struct Host {
    http: bool,
    payload: Vec<u8>,
    header: Vec<u8>,
    active: AtomicUsize,
    accepted: AtomicU64,
    rejected: AtomicU64,
    requests: AtomicU64,
    blocking: AtomicU64,
    errors: AtomicU64,
}
struct Peer(Arc<Host>);
impl Drop for Peer {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}

fn emit(kind: &str, json: &str) {
    println!("{kind} {json}");
    io::stdout().flush().expect("control stdout");
}
const NA: &str = concat!(
    "{\"task_capacity\":\"Tokio runtime opaque\",",
    "\"io_capacity\":\"Tokio runtime opaque\",",
    "\"registered_tasks\":\"Tokio runtime opaque\",",
    "\"retiring_tasks\":\"Tokio runtime opaque\",",
    "\"ready_tasks\":\"Tokio runtime opaque\",",
    "\"running_callbacks\":\"Tokio runtime opaque\",",
    "\"io_reserved\":\"Tokio runtime opaque\",",
    "\"allocator_backend_retained_bytes\":\"System allocator backend caches not exposed\"}"
);

fn state(host: &Host, stopped: bool) -> String {
    // Sample before formatting the control response; Layout grants, not RSS.
    let live = LIVE.load(Relaxed);
    let peak = PEAK.load(Relaxed).max(live);
    format!(concat!(
        "{{\"runtime\":\"tokio\",\"active_connections\":{},\"workers_configured\":2,",
        "\"task_capacity\":null,\"io_capacity\":null,\"registered_tasks\":null,",
        "\"retiring_tasks\":null,\"ready_tasks\":null,\"running_callbacks\":null,",
        "\"io_reserved\":null,\"allocator_live_bytes\":{},\"allocator_peak_live_bytes\":{},",
        "\"allocator_backend_retained_bytes\":null,",
        "\"allocator_metric_scope\":\"GlobalAlloc requested Layout bytes: Rust process grants including harness and Tokio; excludes OS thread stacks, native malloc outside Rust and backend caches; current control formatting excluded\",",
        "\"metrics_not_applicable\":{},\"accepted_connections\":{},\"rejected_connections\":{},",
        "\"completed_requests\":{},\"blocking_requests\":{},\"io_errors\":{},\"clean_shutdown\":{}}}"),
        host.active.load(Relaxed), live, peak, NA, host.accepted.load(Relaxed),
        host.rejected.load(Relaxed), host.requests.load(Relaxed), host.blocking.load(Relaxed),
        host.errors.load(Relaxed), stopped && host.active.load(Relaxed) == 0)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

async fn http_request(reader: &mut BufReader<TcpStream>, line: &mut Vec<u8>) -> io::Result<bool> {
    let mut used = 0;
    let mut first = true;
    let mut blocking = false;
    while used < 4096 {
        line.clear();
        // read_until alone could grow unbounded on a malformed peer. Consume
        // only the remaining bounded head, leaving any pipeline bytes buffered.
        loop {
            if used == 4096 {
                return Err(invalid("HTTP head limit"));
            }
            let buffer = reader.fill_buf().await?;
            if buffer.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let n = buffer
                .iter()
                .position(|b| *b == b'\n')
                .map_or(buffer.len(), |i| i + 1);
            if n > 4096 - used {
                return Err(invalid("HTTP head limit"));
            }
            line.extend_from_slice(&buffer[..n]);
            let done = buffer[n - 1] == b'\n';
            reader.consume(n);
            used += n;
            if done {
                break;
            }
        }
        if !line.ends_with(b"\r\n") {
            return Err(invalid("HTTP line terminator"));
        }
        if first {
            first = false;
            blocking = match line.as_slice() {
                b"GET /cheap HTTP/1.1\r\n" => false,
                b"GET /block HTTP/1.1\r\n" => true,
                _ => return Err(invalid("unsupported request line")),
            };
        } else if line.len() == 2 {
            return Ok(blocking);
        } else {
            let colon = line
                .iter()
                .position(|b| *b == b':')
                .ok_or_else(|| invalid("HTTP field"))?;
            let name = &line[..colon];
            let value = std::str::from_utf8(&line[colon + 1..line.len() - 2])
                .map_err(|_| invalid("HTTP field value"))?
                .trim_matches([' ', '\t']);
            if name.eq_ignore_ascii_case(b"transfer-encoding")
                || (name.eq_ignore_ascii_case(b"content-length") && value != "0")
            {
                return Err(invalid("unsupported request framing"));
            }
        }
    }
    Err(invalid("HTTP head limit"))
}

async fn serve(stream: TcpStream, owner: Peer) {
    let host = &owner.0;
    let mut reader = BufReader::with_capacity(4096, stream);
    let mut frame = [0u8; 8];
    let mut line = if host.http {
        Vec::with_capacity(4096)
    } else {
        Vec::new()
    };
    loop {
        let result = if host.http {
            http_request(&mut reader, &mut line).await
        } else {
            match reader.read_exact(&mut frame).await {
                Ok(_) => match u32::from_be_bytes(frame[4..].try_into().unwrap()) {
                    0 => Ok(false),
                    1 => Ok(true),
                    _ => Err(invalid("invalid route")),
                },
                Err(e) => Err(e),
            }
        };
        let blocking = match result {
            Ok(value) => value,
            Err(e) => {
                if e.kind() != io::ErrorKind::UnexpectedEof {
                    host.errors.fetch_add(1, Relaxed);
                }
                break;
            }
        };
        if blocking {
            // Deliberately blocks this Tokio runtime worker; not spawn_blocking.
            std::thread::sleep(Duration::from_millis(2));
            host.blocking.fetch_add(1, Relaxed);
        }
        let stream = reader.get_mut();
        if host.http && stream.write_all(&host.header).await.is_err() {
            host.errors.fetch_add(1, Relaxed);
            break;
        }
        if stream.write_all(&host.payload).await.is_err() {
            host.errors.fetch_add(1, Relaxed);
            break;
        }
        host.requests.fetch_add(1, Relaxed);
    }
}

async fn accept(listener: TcpListener, host: Arc<Host>) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = result { panic!("peer task failed: {error}"); }
            }
            result = listener.accept() => {
                let (stream, _) = result.expect("accept owned listener");
                stream.set_nodelay(true).expect("TCP_NODELAY");
                if host.active.load(Relaxed) >= 64 {
                    host.rejected.fetch_add(1, Relaxed); continue;
                }
                host.active.fetch_add(1, Relaxed);
                host.accepted.fetch_add(1, Relaxed);
                let owner = Peer(host.clone());
                tasks.spawn(serve(stream, owner));
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    assert!(args.len() % 2 == 0, "expected option/value pairs");
    let mut protocol = "tcp";
    let mut payload = 1024;
    for pair in args.chunks_exact(2) {
        match pair[0].as_str() {
            "--protocol" => protocol = &pair[1],
            "--payload" => payload = pair[1].parse().expect("payload integer"),
            "--workers" => assert_eq!(pair[1], "2"),
            "--capacity" => assert_eq!(pair[1], "32"),
            _ => panic!("unsupported option"),
        }
    }
    assert!(matches!(protocol, "tcp" | "http1") && matches!(payload, 1024 | 65536));
    let host = Arc::new(Host {
        http: protocol == "http1", payload: (0..payload).map(|i| (i%251) as u8).collect(),
        header: format!("HTTP/1.1 200 OK\r\nContent-Length: {payload}\r\nContent-Type: application/octet-stream\r\n\r\n").into_bytes(),
        active: AtomicUsize::new(0), accepted: AtomicU64::new(0), rejected: AtomicU64::new(0),
        requests: AtomicU64::new(0), blocking: AtomicU64::new(0), errors: AtomicU64::new(0),
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_io()
        .build()
        .expect("Tokio runtime");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("owned loopback listener");
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let listener = runtime.block_on(async { TcpListener::from_std(listener).unwrap() });
    let acceptor = runtime.spawn(accept(listener, host.clone()));
    emit("ready", &format!("{{\"runtime\":\"tokio\",\"port\":{port},\"protocol\":\"{protocol}\",\"payload\":{payload},\"workers\":2,\"initial_capacity\":32,\"max_connections\":64,\"blocking_operation\":\"std::thread::sleep2ms blocks current Tokio worker\"}}"));
    for line in io::stdin().lock().lines() {
        match line.expect("control stdin").trim() {
            "p" => emit("state", &state(&host, false)),
            "g64" => emit("growth", "{\"runtime\":\"tokio\",\"applicable\":false,\"error\":null,\"before\":null,\"after\":null,\"metrics\":null,\"reason\":\"Tokio runtime capacity opaque; fixed64 connection safety ceiling unchanged\"}"),
            "s" => break,
            _ => panic!("unsupported control command"),
        }
    }
    acceptor.abort();
    runtime.block_on(async {
        let result = acceptor.await;
        assert!(result.as_ref().is_ok() || result.as_ref().unwrap_err().is_cancelled());
        let cutoff = std::time::Instant::now() + Duration::from_secs(5);
        while host.active.load(Relaxed) != 0 {
            assert!(
                std::time::Instant::now() < cutoff,
                "peer cancellation did not quiesce"
            );
            tokio::task::yield_now().await;
        }
    });
    drop(runtime);
    emit("stopped", &state(&host, true));
}
