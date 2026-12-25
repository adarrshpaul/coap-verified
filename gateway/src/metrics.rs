//! Counters, and a small HTTP server for load balancers and Prometheus.

use std::fmt::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const BUCKETS: [u64; 8] = [10, 50, 100, 250, 1000, 2500, 10_000, 30_000];

pub struct Metrics {
    start: Instant,
    /// Last time that the main loop ran, in milliseconds after the start.
    heartbeat: AtomicU64,
    pub ready: AtomicBool,
    pub datagrams: AtomicU64,
    pub rate_limited: AtomicU64,
    pub moved: AtomicU64,
    /// Datagrams that went to the gateway that has the session.
    pub forwarded: AtomicU64,
    /// Sessions that came from a gateway that stopped.
    pub adopted: AtomicU64,
    pub cluster_peers: AtomicU64,
    pub overloaded: AtomicU64,
    pub handshake_failures: AtomicU64,
    pub in_flight: AtomicU64,
    pub exchanges: AtomicU64,
    pub sessions: AtomicU64,
    /// Responses by code class: 2.xx, 4.xx, 5.xx.
    responses: [AtomicU64; 3],
    latency: [AtomicU64; BUCKETS.len()],
    latency_sum: AtomicU64,
    latency_count: AtomicU64,
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
            heartbeat: AtomicU64::new(0),
            ready: AtomicBool::new(false),
            datagrams: AtomicU64::new(0),
            rate_limited: AtomicU64::new(0),
            moved: AtomicU64::new(0),
            forwarded: AtomicU64::new(0),
            adopted: AtomicU64::new(0),
            cluster_peers: AtomicU64::new(0),
            overloaded: AtomicU64::new(0),
            handshake_failures: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            exchanges: AtomicU64::new(0),
            sessions: AtomicU64::new(0),
            responses: Default::default(),
            latency: Default::default(),
            latency_sum: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
        }
    }

    pub fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    pub fn beat(&self) {
        self.heartbeat.store(self.now(), Relaxed);
    }

    /// The main loop runs at least each second.
    fn alive(&self) -> bool {
        self.now().saturating_sub(self.heartbeat.load(Relaxed)) < 5000
    }

    pub fn response(&self, class: u8, latency: Duration) {
        let index = usize::from(class.clamp(3, 5) - 3);
        self.responses[index].fetch_add(1, Relaxed);
        let ms = latency.as_millis() as u64;
        for (limit, count) in BUCKETS.iter().zip(&self.latency) {
            if ms <= *limit {
                count.fetch_add(1, Relaxed);
            }
        }
        self.latency_sum.fetch_add(ms, Relaxed);
        self.latency_count.fetch_add(1, Relaxed);
    }

    fn render(&self) -> String {
        let mut s = String::new();
        let mut metric = |kind: &str, name: &str, help: &str, value: &AtomicU64| {
            let _ = writeln!(s, "# HELP coap_{name} {help}");
            let _ = writeln!(s, "# TYPE coap_{name} {kind}");
            let _ = writeln!(s, "coap_{name} {}", value.load(Relaxed));
        };
        metric(
            "counter",
            "datagrams_total",
            "Datagrams received.",
            &self.datagrams,
        );
        metric(
            "counter",
            "rate_limited_total",
            "Datagrams dropped by COAP_RATE.",
            &self.rate_limited,
        );
        metric(
            "counter",
            "overloaded_total",
            "Requests refused with 5.03.",
            &self.overloaded,
        );
        metric(
            "counter",
            "handshake_failures_total",
            "Failed DTLS handshakes.",
            &self.handshake_failures,
        );
        metric(
            "counter",
            "address_changes_total",
            "DTLS sessions that continued from a new address.",
            &self.moved,
        );
        metric(
            "counter",
            "forwarded_total",
            "Datagrams sent to the gateway that has the session.",
            &self.forwarded,
        );
        metric(
            "counter",
            "adopted_total",
            "Sessions that came from a gateway that stopped.",
            &self.adopted,
        );
        metric(
            "gauge",
            "cluster_peers",
            "Other gateways that answer.",
            &self.cluster_peers,
        );
        metric(
            "gauge",
            "in_flight",
            "Requests that wait for a function.",
            &self.in_flight,
        );
        metric(
            "gauge",
            "exchanges",
            "Remembered requests.",
            &self.exchanges,
        );
        metric("gauge", "sessions", "Open DTLS sessions.", &self.sessions);
        let _ = writeln!(
            s,
            "# HELP coap_responses_total Function responses by code class."
        );
        let _ = writeln!(s, "# TYPE coap_responses_total counter");
        for (class, count) in ["2xx", "4xx", "5xx"].iter().zip(&self.responses) {
            let _ = writeln!(
                s,
                "coap_responses_total{{class=\"{class}\"}} {}",
                count.load(Relaxed)
            );
        }
        let name = "coap_function_seconds";
        let _ = writeln!(s, "# HELP {name} Time to get a response from a function.");
        let _ = writeln!(s, "# TYPE {name} histogram");
        for (limit, count) in BUCKETS.iter().zip(&self.latency) {
            let le = *limit as f64 / 1000.0;
            let _ = writeln!(s, "{name}_bucket{{le=\"{le}\"}} {}", count.load(Relaxed));
        }
        let count = self.latency_count.load(Relaxed);
        let _ = writeln!(s, "{name}_bucket{{le=\"+Inf\"}} {count}");
        let _ = writeln!(
            s,
            "{name}_sum {}",
            self.latency_sum.load(Relaxed) as f64 / 1000.0
        );
        let _ = writeln!(s, "{name}_count {count}");
        s
    }
}

pub async fn serve(address: SocketAddr, metrics: Arc<Metrics>) -> std::io::Result<()> {
    let listener = TcpListener::bind(address).await?;
    let slots = Arc::new(Semaphore::new(32));
    tokio::spawn(async move {
        loop {
            let Ok(slot) = slots.clone().acquire_owned().await else {
                return;
            };
            let Ok((stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let metrics = metrics.clone();
            tokio::spawn(async move {
                let _ =
                    tokio::time::timeout(Duration::from_secs(5), answer(stream, &metrics)).await;
                drop(slot);
            });
        }
    });
    Ok(())
}

async fn answer(mut stream: TcpStream, metrics: &Metrics) -> std::io::Result<()> {
    let mut request = Vec::new();
    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
        let mut part = [0; 1024];
        let len = stream.read(&mut part).await?;
        if len == 0 || request.len() > 8192 {
            return Ok(());
        }
        request.extend_from_slice(&part[..len]);
    }
    let line = request.split(|b| *b == b'\r').next().unwrap_or_default();
    let state = |ok| {
        if ok {
            (200, "ok\n".into())
        } else {
            (503, "not ok\n".into())
        }
    };
    let (status, body): (u16, String) = match line {
        b"GET /healthz HTTP/1.1" | b"GET /healthz HTTP/1.0" => state(metrics.alive()),
        b"GET /readyz HTTP/1.1" | b"GET /readyz HTTP/1.0" => {
            state(metrics.alive() && metrics.ready.load(Relaxed))
        }
        b"GET /metrics HTTP/1.1" | b"GET /metrics HTTP/1.0" => (200, metrics.render()),
        _ => (404, "use /healthz, /readyz or /metrics\n".into()),
    };
    let head = format!(
        "HTTP/1.1 {status} .\r\ncontent-type: text/plain; version=0.0.4\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await
}
