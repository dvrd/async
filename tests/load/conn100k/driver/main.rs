use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, Semaphore};
use tokio::time::{sleep, sleep_until, timeout, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Proto {
    H1,
    H2,
    H3,
}

const RAMP: u8 = 0;
const HOLD: u8 = 1;
const TRICKLE: u8 = 2;
const BURST: u8 = 3;
const CLOSE: u8 = 4;

#[derive(Clone, Debug)]
struct Config {
    proto: Proto,
    port: u16,
    conns: usize,
    rate: usize,
    inflight: usize,
    targets: u8,
    sources: u8,
    hold: u64,
    trickle: u64,
    burst_conns: usize,
    burst_reqs: usize,
    burst_depth: usize,
    endpoints: usize,
    threads: usize,
    ramp_timeout: u64,
}

#[derive(Default)]
struct Stats {
    connect_err: AtomicU64,
    handshake_err: AtomicU64,
    timeout_err: AtomicU64,
    established: AtomicU64,
    alive: AtomicU64,
    closed_early: AtomicU64,
    ended: AtomicU64,
    req_ok: AtomicU64,
    req_err: AtomicU64,
    req_status: AtomicU64,
    burst_done: AtomicU64,
    burst_started: AtomicU64,
    trickle_sent: AtomicU64,
    handshake: Mutex<Vec<u32>>,
    trickle: Mutex<Vec<u32>>,
    burst: Mutex<Vec<u32>>,
    errors: Mutex<HashMap<String, u64>>,
}

impl Stats {
    fn error(&self, kind: &str, detail: String) {
        let mut errors = self.errors.lock().unwrap();
        let key = format!("{}:{}", kind, detail.chars().take(80).collect::<String>());
        *errors.entry(key).or_insert(0) += 1;
    }

    fn record(&self, kind: u8, started: Instant, ok: bool) {
        let micros = started.elapsed().as_micros().min(u32::MAX as u128) as u32;
        if ok {
            self.req_ok.fetch_add(1, Relaxed);
        } else {
            self.req_status.fetch_add(1, Relaxed);
        }
        let list = if kind == BURST { &self.burst } else { &self.trickle };
        list.lock().unwrap().push(micros);
    }
}

type Phase = (u8, Instant);

#[derive(Debug)]
struct NoVerify(Vec<SignatureScheme>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.clone()
    }
}

fn tls_config(alpn: &[u8]) -> rustls::ClientConfig {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let schemes = provider.signature_verification_algorithms.supported_schemes();
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(schemes)))
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    config
}

fn parse_args() -> Config {
    let mut c = Config {
        proto: Proto::H1,
        port: 8443,
        conns: 1000,
        rate: 5000,
        inflight: 1024,
        targets: 4,
        sources: 8,
        hold: 60,
        trickle: 30,
        burst_conns: 1000,
        burst_reqs: 100,
        burst_depth: 10,
        endpoints: 256,
        threads: 4,
        ramp_timeout: 300,
    };
    for arg in std::env::args().skip(1) {
        let (key, value) = arg.split_once('=').expect("key=value");
        let number = || value.parse::<u64>().expect("number");
        match key {
            "proto" => {
                c.proto = match value {
                    "h1" => Proto::H1,
                    "h2" => Proto::H2,
                    "h3" => Proto::H3,
                    _ => panic!("proto h1|h2|h3"),
                }
            }
            "port" => c.port = number() as u16,
            "conns" => c.conns = number() as usize,
            "rate" => c.rate = number() as usize,
            "inflight" => c.inflight = number() as usize,
            "targets" => c.targets = number() as u8,
            "sources" => c.sources = number() as u8,
            "hold" => c.hold = number(),
            "trickle" => c.trickle = number(),
            "burst_conns" => c.burst_conns = number() as usize,
            "burst_reqs" => c.burst_reqs = number() as usize,
            "burst_depth" => c.burst_depth = number() as usize,
            "endpoints" => c.endpoints = number() as usize,
            "threads" => c.threads = number() as usize,
            "ramp_timeout" => c.ramp_timeout = number(),
            _ => panic!("unknown option {}", key),
        }
    }
    c
}

fn target(c: &Config, i: usize) -> SocketAddr {
    if c.proto == Proto::H3 {
        return SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), c.port);
    }
    let host = 1 + (i % c.targets as usize) as u8;
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, host)), c.port)
}

fn percentiles(name: &str, list: &Mutex<Vec<u32>>) -> String {
    let mut v = list.lock().unwrap().clone();
    if v.is_empty() {
        return format!("{}_n=0", name);
    }
    v.sort_unstable();
    let at = |q: f64| v[((v.len() as f64 - 1.0) * q).round() as usize] as f64 / 1000.0;
    format!(
        "{n}_n={} {n}_p50_ms={:.2} {n}_p99_ms={:.2} {n}_p999_ms={:.2} {n}_max_ms={:.2}",
        v.len(),
        at(0.5),
        at(0.99),
        at(0.999),
        at(1.0),
        n = name
    )
}

fn now_line(st: &Stats, label: &str, t0: Instant) {
    println!(
        "{} t={:.1} established={} alive={} closed_early={} connect_err={} handshake_err={} timeout_err={} req_ok={} req_err={} req_status={}",
        label,
        t0.elapsed().as_secs_f64(),
        st.established.load(Relaxed),
        st.alive.load(Relaxed),
        st.closed_early.load(Relaxed),
        st.connect_err.load(Relaxed),
        st.handshake_err.load(Relaxed),
        st.timeout_err.load(Relaxed),
        st.req_ok.load(Relaxed),
        st.req_err.load(Relaxed),
        st.req_status.load(Relaxed),
    );
}

struct Pending {
    id: u32,
    kind: u8,
    started: Instant,
}

struct Wire {
    proto: Proto,
    next_id: u32,
    pending: VecDeque<Pending>,
    input: Vec<u8>,
    status_ok: HashMap<u32, bool>,
    unacked: u32,
    burst_left: usize,
    burst_active: bool,
    closing: bool,
}

const H1_REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn h2_frame(out: &mut Vec<u8>, kind: u8, flags: u8, id: u32, payload: &[u8]) {
    let n = payload.len();
    out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8, kind, flags]);
    out.extend_from_slice(&(id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

fn h2_headers(out: &mut Vec<u8>, id: u32) {
    let mut block = vec![0x82, 0x87, 0x84, 0x01, 9];
    block.extend_from_slice(b"localhost");
    h2_frame(out, 1, 0x5, id, &block);
}

impl Wire {
    fn new(proto: Proto) -> Wire {
        Wire {
            proto,
            next_id: 1,
            pending: VecDeque::new(),
            input: Vec::new(),
            status_ok: HashMap::new(),
            unacked: 0,
            burst_left: 0,
            burst_active: false,
            closing: false,
        }
    }

    fn request(&mut self, out: &mut Vec<u8>, kind: u8) {
        let id = self.next_id;
        self.next_id += 2;
        match self.proto {
            Proto::H1 => out.extend_from_slice(H1_REQUEST),
            _ => h2_headers(out, id),
        }
        self.pending.push_back(Pending { id, kind, started: Instant::now() });
    }

    fn complete(&mut self, id: u32, ok: bool, st: &Stats) {
        if let Some(at) = self.pending.iter().position(|p| p.id == id) {
            let p = self.pending.remove(at).unwrap();
            st.record(p.kind, p.started, ok);
        }
    }

    fn take(&mut self, out: &mut Vec<u8>, st: &Stats, depth: usize) -> Result<(), String> {
        match self.proto {
            Proto::H1 => self.take_h1(st)?,
            _ => self.take_h2(out, st)?,
        }
        while self.burst_active && self.burst_left > 0 && self.pending.len() < depth {
            self.burst_left -= 1;
            self.request(out, BURST);
        }
        if self.burst_active && self.burst_left == 0 && self.pending.iter().all(|p| p.kind != BURST) {
            self.burst_active = false;
            st.burst_done.fetch_add(1, Relaxed);
        }
        Ok(())
    }

    fn take_h1(&mut self, st: &Stats) -> Result<(), String> {
        loop {
            let Some(end) = find(&self.input, b"\r\n\r\n") else { return Ok(()) };
            let head = std::str::from_utf8(&self.input[..end]).map_err(|_| "head utf8".to_string())?;
            let status = head.get(9..12).unwrap_or("");
            let mut length = 0usize;
            for line in head.split("\r\n").skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        length = v.trim().parse().map_err(|_| "content-length".to_string())?;
                    }
                }
            }
            if self.input.len() < end + 4 + length {
                return Ok(());
            }
            let ok = status == "200";
            self.input.drain(..end + 4 + length);
            let Some(p) = self.pending.pop_front() else { return Err("unsolicited response".into()) };
            st.record(p.kind, p.started, ok);
        }
    }

    fn take_h2(&mut self, out: &mut Vec<u8>, st: &Stats) -> Result<(), String> {
        let mut at = 0;
        while self.input.len() - at >= 9 {
            let b = &self.input[at..];
            let n = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize;
            if b.len() < 9 + n {
                break;
            }
            let kind = b[3];
            let flags = b[4];
            let id = u32::from_be_bytes([b[5], b[6], b[7], b[8]]) & 0x7fff_ffff;
            let payload = b[9..9 + n].to_vec();
            at += 9 + n;
            match kind {
                0 => {
                    self.unacked += n as u32;
                    if self.unacked > 16384 {
                        h2_frame(out, 8, 0, 0, &self.unacked.to_be_bytes());
                        self.unacked = 0;
                    }
                    if flags & 1 != 0 {
                        let ok = self.status_ok.remove(&id).unwrap_or(false);
                        self.complete(id, ok, st);
                    }
                }
                1 => {
                    let ok = payload.first() == Some(&0x88);
                    if flags & 1 != 0 {
                        self.status_ok.remove(&id);
                        self.complete(id, ok, st);
                    } else {
                        self.status_ok.insert(id, ok);
                    }
                }
                3 => {
                    self.status_ok.remove(&id);
                    st.error("rst_stream", format!("{:?}", payload));
                    self.complete(id, false, st);
                }
                4 => {
                    if flags & 1 == 0 {
                        h2_frame(out, 4, 1, 0, &[]);
                    }
                }
                6 => {
                    if flags & 1 == 0 {
                        h2_frame(out, 6, 1, 0, &payload);
                    }
                }
                7 => {
                    if !self.closing {
                        return Err(format!("goaway {:?}", &payload[4..payload.len().min(8)]));
                    }
                }
                _ => {}
            }
        }
        self.input.drain(..at);
        Ok(())
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

async fn h2_settings<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, wire: &mut Wire) -> Result<(), String> {
    let mut out = Vec::new();
    out.extend_from_slice(H2_PREFACE);
    h2_frame(&mut out, 4, 0, 0, &[]);
    s.write_all(&out).await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    loop {
        let n = s.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("eof before settings".into());
        }
        wire.input.extend_from_slice(&buf[..n]);
        if wire.input.len() >= 9 && wire.input[3] == 4 {
            let mut out = Vec::new();
            wire.take_h2(&mut out, &Stats::default())?;
            s.write_all(&out).await.map_err(|e| e.to_string())?;
            return Ok(());
        }
    }
}

async fn tcp_conn(
    c: Arc<Config>,
    st: Arc<Stats>,
    i: usize,
    connector: tokio_rustls::TlsConnector,
    permits: Arc<Semaphore>,
    mut rx: watch::Receiver<Phase>,
) {
    let permit = permits.acquire().await.unwrap();
    let started = Instant::now();
    let addr = target(&c, i);
    let tcp = match timeout(Duration::from_secs(60), TcpStream::connect(addr)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            st.connect_err.fetch_add(1, Relaxed);
            st.error("connect", e.to_string());
            st.ended.fetch_add(1, Relaxed);
            return;
        }
        Err(_) => {
            st.timeout_err.fetch_add(1, Relaxed);
            st.error("connect", "timeout".into());
            st.ended.fetch_add(1, Relaxed);
            return;
        }
    };
    let _ = tcp.set_nodelay(true);
    let name = ServerName::try_from("localhost").unwrap();
    let mut wire = Wire::new(c.proto);
    let setup = async {
        let mut s = connector.connect(name, tcp).await.map_err(|e| e.to_string())?;
        if c.proto == Proto::H2 {
            h2_settings(&mut s, &mut wire).await?;
        }
        Ok::<_, String>(s)
    };
    let mut s = match timeout(Duration::from_secs(60), setup).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            st.handshake_err.fetch_add(1, Relaxed);
            st.error("handshake", e);
            st.ended.fetch_add(1, Relaxed);
            return;
        }
        Err(_) => {
            st.timeout_err.fetch_add(1, Relaxed);
            st.error("handshake", "timeout".into());
            st.ended.fetch_add(1, Relaxed);
            return;
        }
    };
    drop(permit);
    st.handshake.lock().unwrap().push(started.elapsed().as_micros() as u32);
    st.established.fetch_add(1, Relaxed);
    st.alive.fetch_add(1, Relaxed);

    let far = Instant::now() + Duration::from_secs(1 << 30);
    let mut send_at = far;
    let mut buf = vec![0u8; 4096];
    let mut out = Vec::new();
    let depth = if c.proto == Proto::H1 { 1 } else { c.burst_depth };
    let failure: Option<String> = loop {
        tokio::select! {
            r = s.read(&mut buf) => {
                match r {
                    Ok(0) => break Some("eof".into()),
                    Err(e) => break Some(e.to_string()),
                    Ok(n) => {
                        wire.input.extend_from_slice(&buf[..n]);
                        if let Err(e) = wire.take(&mut out, &st, depth) {
                            break Some(e);
                        }
                    }
                }
            }
            changed = rx.changed() => {
                if changed.is_err() {
                    break None;
                }
                let (phase, base) = *rx.borrow_and_update();
                match phase {
                    TRICKLE => {
                        let offset = c.trickle as f64 * i as f64 / c.conns as f64;
                        send_at = base + Duration::from_secs_f64(offset);
                    }
                    BURST => {
                        if i < c.burst_conns {
                            st.burst_started.fetch_add(1, Relaxed);
                            wire.burst_left = c.burst_reqs;
                            wire.burst_active = true;
                            let _ = wire.take(&mut out, &st, depth);
                        }
                    }
                    CLOSE => {
                        wire.closing = true;
                        if c.proto == Proto::H2 {
                            h2_frame(&mut out, 7, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 0]);
                            let _ = s.write_all(&out).await;
                        }
                        let _ = timeout(Duration::from_secs(10), s.shutdown()).await;
                        break None;
                    }
                    _ => {}
                }
            }
            _ = sleep_until(send_at), if send_at < far => {
                send_at = far;
                st.trickle_sent.fetch_add(1, Relaxed);
                wire.request(&mut out, TRICKLE);
            }
        }
        if !out.is_empty() {
            if let Err(e) = s.write_all(&out).await {
                break Some(e.to_string());
            }
            out.clear();
        }
    };
    st.alive.fetch_sub(1, Relaxed);
    if let Some(reason) = failure {
        if !wire.closing {
            st.closed_early.fetch_add(1, Relaxed);
            st.error("closed", reason);
        }
    }
    if !wire.pending.is_empty() {
        st.req_err.fetch_add(wire.pending.len() as u64, Relaxed);
    }
    if wire.burst_active {
        st.burst_done.fetch_add(1, Relaxed);
    }
    st.ended.fetch_add(1, Relaxed);
}

fn h3_request_frame() -> Vec<u8> {
    let mut block = vec![0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 9];
    block.extend_from_slice(b"localhost");
    let mut out = vec![0x01, block.len() as u8];
    out.extend_from_slice(&block);
    out
}

async fn h3_request(conn: &quinn::Connection, st: &Stats, kind: u8) {
    let started = Instant::now();
    let work = async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        send.write_all(&h3_request_frame()).await.map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        let data = recv.read_to_end(65536).await.map_err(|e| e.to_string())?;
        Ok::<_, String>(data)
    };
    match timeout(Duration::from_secs(30), work).await {
        Ok(Ok(data)) => {
            let ok = data.len() > 4 && data[0] == 0x01 && data.get(4) == Some(&0xd9);
            st.record(kind, started, ok);
        }
        Ok(Err(e)) => {
            st.req_err.fetch_add(1, Relaxed);
            st.error("h3_request", e);
        }
        Err(_) => {
            st.req_err.fetch_add(1, Relaxed);
            st.error("h3_request", "timeout".into());
        }
    }
}

async fn h3_conn(
    c: Arc<Config>,
    st: Arc<Stats>,
    i: usize,
    endpoint: quinn::Endpoint,
    permits: Arc<Semaphore>,
    mut rx: watch::Receiver<Phase>,
) {
    let permit = permits.acquire().await.unwrap();
    let started = Instant::now();
    let addr = target(&c, i);
    let connecting = match endpoint.connect(addr, "localhost") {
        Ok(x) => x,
        Err(e) => {
            st.connect_err.fetch_add(1, Relaxed);
            st.error("connect", e.to_string());
            st.ended.fetch_add(1, Relaxed);
            return;
        }
    };
    let setup = async {
        let conn = connecting.await.map_err(|e| e.to_string())?;
        let mut control = conn.open_uni().await.map_err(|e| e.to_string())?;
        control.write_all(&[0x00, 0x04, 0x00]).await.map_err(|e| e.to_string())?;
        Ok::<_, String>((conn, control))
    };
    let (conn, control) = match timeout(Duration::from_secs(60), setup).await {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => {
            st.handshake_err.fetch_add(1, Relaxed);
            st.error("handshake", e);
            st.ended.fetch_add(1, Relaxed);
            return;
        }
        Err(_) => {
            st.timeout_err.fetch_add(1, Relaxed);
            st.error("handshake", "timeout".into());
            st.ended.fetch_add(1, Relaxed);
            return;
        }
    };
    drop(permit);
    st.handshake.lock().unwrap().push(started.elapsed().as_micros() as u32);
    st.established.fetch_add(1, Relaxed);
    st.alive.fetch_add(1, Relaxed);

    let far = Instant::now() + Duration::from_secs(1 << 30);
    let mut send_at = far;
    let mut closing = false;
    let failure: Option<String> = loop {
        tokio::select! {
            reason = conn.closed() => break Some(reason.to_string()),
            changed = rx.changed() => {
                if changed.is_err() {
                    break None;
                }
                let (phase, base) = *rx.borrow_and_update();
                match phase {
                    TRICKLE => {
                        let offset = c.trickle as f64 * i as f64 / c.conns as f64;
                        send_at = base + Duration::from_secs_f64(offset);
                    }
                    BURST => {
                        if i < c.burst_conns {
                            st.burst_started.fetch_add(1, Relaxed);
                            let left = Arc::new(AtomicI64::new(c.burst_reqs as i64));
                            let mut workers = Vec::new();
                            for _ in 0..c.burst_depth.max(1) {
                                let conn = conn.clone();
                                let st = st.clone();
                                let left = left.clone();
                                workers.push(tokio::spawn(async move {
                                    while left.fetch_sub(1, Relaxed) > 0 {
                                        h3_request(&conn, &st, BURST).await;
                                    }
                                }));
                            }
                            for w in workers {
                                let _ = w.await;
                            }
                            st.burst_done.fetch_add(1, Relaxed);
                        }
                    }
                    CLOSE => {
                        closing = true;
                        conn.close(0x100u32.into(), b"");
                        break None;
                    }
                    _ => {}
                }
            }
            _ = sleep_until(send_at), if send_at < far => {
                send_at = far;
                st.trickle_sent.fetch_add(1, Relaxed);
                h3_request(&conn, &st, TRICKLE).await;
            }
        }
    };
    drop(control);
    st.alive.fetch_sub(1, Relaxed);
    if let Some(reason) = failure {
        if !closing {
            st.closed_early.fetch_add(1, Relaxed);
            st.error("closed", reason);
        }
    }
    st.ended.fetch_add(1, Relaxed);
}

fn h3_endpoints(c: &Config) -> Vec<quinn::Endpoint> {
    let tls = tls_config(b"h3");
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(quinn::IdleTimeout::try_from(Duration::from_secs(1800)).unwrap()));
    transport.keep_alive_interval(None);
    transport.max_concurrent_uni_streams(16u32.into());
    transport.stream_receive_window(65536u32.into());
    transport.receive_window(262144u32.into());
    transport.send_window(262144);
    let mut client = quinn::ClientConfig::new(Arc::new(crypto));
    client.transport_config(Arc::new(transport));
    let mut endpoint_config = quinn::EndpointConfig::default();
    endpoint_config.max_udp_payload_size(1452).unwrap();
    (0..c.endpoints)
        .map(|k| {
            let host = 1 + (k % c.sources as usize) as u8;
            let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, host)), 0);
            let socket = std::net::UdpSocket::bind(bind).unwrap();
            let runtime = quinn::default_runtime().unwrap();
            let mut e = quinn::Endpoint::new(endpoint_config.clone(), None, socket, runtime).unwrap();
            e.set_default_client_config(client.clone());
            e
        })
        .collect()
}

async fn wait_for(what: impl Fn() -> bool, limit: Duration) -> bool {
    let end = Instant::now() + limit;
    while !what() {
        if Instant::now() >= end {
            return false;
        }
        sleep(Duration::from_millis(100)).await;
    }
    true
}

async fn run(c: Arc<Config>) {
    let st = Arc::new(Stats::default());
    let t0 = Instant::now();
    let (tx, rx) = watch::channel::<Phase>((RAMP, t0));
    let permits = Arc::new(Semaphore::new(c.inflight));
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config(match c.proto {
        Proto::H1 => b"http/1.1",
        _ => b"h2",
    })));
    let endpoints = if c.proto == Proto::H3 { h3_endpoints(&c) } else { Vec::new() };
    println!("config {:?}", c);

    let spawner = {
        let c = c.clone();
        let st = st.clone();
        let rx = rx.clone();
        let endpoints = endpoints.clone();
        tokio::spawn(async move {
            let step = Duration::from_millis(5);
            let per_step = (c.rate as f64 * step.as_secs_f64()).max(1.0);
            let mut credit = 0.0;
            let mut i = 0;
            let mut next = Instant::now();
            while i < c.conns {
                credit += per_step;
                while credit >= 1.0 && i < c.conns {
                    credit -= 1.0;
                    if c.proto == Proto::H3 {
                        let e = endpoints[i % endpoints.len()].clone();
                        tokio::spawn(h3_conn(c.clone(), st.clone(), i, e, permits.clone(), rx.clone()));
                    } else {
                        tokio::spawn(tcp_conn(c.clone(), st.clone(), i, connector.clone(), permits.clone(), rx.clone()));
                    }
                    i += 1;
                }
                next += step;
                sleep_until(next).await;
            }
        })
    };

    let mut last = Instant::now();
    let ramp_end = t0 + Duration::from_secs(c.ramp_timeout);
    loop {
        let done = st.established.load(Relaxed)
            + st.connect_err.load(Relaxed)
            + st.handshake_err.load(Relaxed)
            + st.timeout_err.load(Relaxed);
        if done >= c.conns as u64 || Instant::now() >= ramp_end {
            break;
        }
        if last.elapsed() >= Duration::from_secs(2) {
            now_line(&st, "ramping", t0);
            last = Instant::now();
        }
        sleep(Duration::from_millis(50)).await;
    }
    let _ = spawner.await;
    let ramp_secs = t0.elapsed().as_secs_f64();
    now_line(&st, "ramped", t0);
    println!("ramp_seconds={:.2} rate_achieved={:.0} {}", ramp_secs, st.established.load(Relaxed) as f64 / ramp_secs, percentiles("handshake", &st.handshake));

    let _ = tx.send((HOLD, Instant::now()));
    let hold_start = Instant::now();
    while hold_start.elapsed() < Duration::from_secs(c.hold) {
        sleep(Duration::from_secs(10).min(Duration::from_secs(c.hold).saturating_sub(hold_start.elapsed()))).await;
        now_line(&st, "holding", t0);
    }
    now_line(&st, "held", t0);

    let trickle_start = Instant::now() + Duration::from_millis(200);
    let _ = tx.send((TRICKLE, trickle_start));
    let alive = st.alive.load(Relaxed);
    let _ = wait_for(
        || st.req_ok.load(Relaxed) + st.req_err.load(Relaxed) + st.req_status.load(Relaxed) >= alive,
        Duration::from_secs(c.trickle + 60),
    )
    .await;
    let trickle_secs = trickle_start.elapsed().as_secs_f64();
    let trickle_n = st.trickle.lock().unwrap().len();
    now_line(&st, "trickled", t0);
    println!(
        "trickle_seconds={:.2} trickle_sent={} trickle_rps={:.0} {}",
        trickle_secs,
        st.trickle_sent.load(Relaxed),
        trickle_n as f64 / trickle_secs,
        percentiles("trickle", &st.trickle)
    );

    let burst_start = Instant::now();
    let _ = tx.send((BURST, burst_start));
    sleep(Duration::from_millis(500)).await;
    let finished = wait_for(
        || st.burst_done.load(Relaxed) >= st.burst_started.load(Relaxed),
        Duration::from_secs(120),
    )
    .await;
    let burst_secs = burst_start.elapsed().as_secs_f64();
    let burst_n = st.burst.lock().unwrap().len();
    now_line(&st, "bursted", t0);
    println!(
        "burst_finished={} burst_seconds={:.2} burst_rps={:.0} {}",
        finished,
        burst_secs,
        burst_n as f64 / burst_secs,
        percentiles("burst", &st.burst)
    );

    now_line(&st, "before_close", t0);
    let close_start = Instant::now();
    let _ = tx.send((CLOSE, close_start));
    let total = c.conns as u64;
    let _ = wait_for(|| st.ended.load(Relaxed) >= total, Duration::from_secs(60)).await;
    for e in &endpoints {
        let _ = timeout(Duration::from_secs(10), e.wait_idle()).await;
    }
    println!("close_seconds={:.2}", close_start.elapsed().as_secs_f64());
    now_line(&st, "closed", t0);
    let errors = st.errors.lock().unwrap();
    let mut list: Vec<_> = errors.iter().collect();
    list.sort_by(|a, b| b.1.cmp(a.1));
    for (k, v) in list.iter().take(20) {
        println!("error {} x{}", k, v);
    }
}

fn main() {
    let c = Arc::new(parse_args());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(c.threads)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(run(c));
}
