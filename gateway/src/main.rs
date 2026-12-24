//! Receives CoAP over UDP and sends each complete request to an HTTPS function.
//!
//! Serverless platforms do not accept UDP. This process does the parts that need UDP and
//! memory: deduplication, acknowledgements, retransmission and block-wise transfer. The
//! function gets one CoAP message in an HTTP POST body and returns one CoAP message.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::process::exit;
use std::time::{Duration, Instant};

use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId};
use coap_verified::server::{Request, Response};
use coap_verified::{Code, Message};
use reqwest::{redirect, Client, Url};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const USAGE: &str = "\
coap-gateway: forward CoAP over UDP to an HTTPS function

Settings (environment variables):
  COAP_TARGET        URL of the function (required)
  COAP_LISTEN        UDP address, default 0.0.0.0:5683
  COAP_TOKEN         secret, sent as 'Authorization: Bearer ...'
  COAP_TIMEOUT       seconds to wait for the function, default 30
  COAP_MAX_IN_FLIGHT requests at the same time, default 1000
  COAP_MAX_BODY      largest request or response body in bytes, default 1048576";

fn setting<T: std::str::FromStr>(name: &str, default: Option<T>) -> T {
    match (std::env::var(name).ok().map(|v| v.parse()), default) {
        (Some(Ok(value)), _) | (None, Some(value)) => value,
        (Some(Err(_)), _) => fail(&format!("{name} has an invalid value")),
        (None, None) => fail(&format!("{name} is not set")),
    }
}

fn fail(message: &str) -> ! {
    eprintln!("{message}\n\n{USAGE}");
    exit(2)
}

struct Target {
    client: Client,
    url: Url,
    token: Option<String>,
    max_body: usize,
}

impl Target {
    /// Maps each failure to the CoAP gateway codes of RFC 7252 section 5.9.3.
    async fn call(&self, request: &Request) -> Response {
        match self.exchange(request).await {
            Ok(response) => response,
            Err(Failure::Timeout) => Response::error(Code::GATEWAY_TIMEOUT, "function timeout"),
            Err(Failure::Bad(reason)) => {
                eprintln!("function error: {reason}");
                Response::error(Code::BAD_GATEWAY, "function error")
            }
        }
    }

    async fn exchange(&self, request: &Request) -> Result<Response, Failure> {
        let body = request.to_message().to_vec().map_err(Failure::bad)?;
        let mut post = self
            .client
            .post(self.url.clone())
            .header("content-type", "application/octet-stream")
            .body(body);
        if let Some(token) = &self.token {
            post = post.bearer_auth(token);
        }
        let mut reply = post.send().await?;
        if reply.status() != 200 {
            return Err(Failure::Bad(format!("HTTP status {}", reply.status())));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = reply.chunk().await? {
            // The message header and options add little to the body.
            if bytes.len() + chunk.len() > self.max_body + 4096 {
                return Err(Failure::Bad("response is too large".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Message::parse(&bytes).map_err(Failure::bad)?.into())
    }
}

enum Failure {
    Timeout,
    Bad(String),
}

impl Failure {
    fn bad(error: impl std::fmt::Display) -> Self {
        Self::Bad(error.to_string())
    }
}

impl From<reqwest::Error> for Failure {
    fn from(e: reqwest::Error) -> Self {
        if e.is_timeout() {
            Self::Timeout
        } else {
            // The URL can contain a secret. Keep it out of the log.
            Self::bad(e.without_url())
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().len() > 1 {
        println!("{USAGE}");
        return Ok(());
    }
    let url: Url = setting("COAP_TARGET", None);
    let listen: SocketAddr = setting("COAP_LISTEN", Some(([0, 0, 0, 0], 5683).into()));
    let timeout = setting("COAP_TIMEOUT", Some(30));
    let max_in_flight: usize = setting("COAP_MAX_IN_FLIGHT", Some(1000));
    let max_body = setting("COAP_MAX_BODY", Some(1024 * 1024));
    let token = std::env::var("COAP_TOKEN").ok().filter(|t| !t.is_empty());
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if token.is_some() && url.scheme() != "https" && !local {
        fail("COAP_TOKEN needs an https URL");
    }
    if token.is_none() {
        eprintln!("warning: COAP_TOKEN is not set, so anyone can call the function directly");
    }
    let target: &'static Target = Box::leak(Box::new(Target {
        client: Client::builder()
            .timeout(Duration::from_secs(timeout))
            .redirect(redirect::Policy::none())
            .build()?,
        url,
        token,
        max_body,
    }));

    let socket = UdpSocket::bind(listen).await?;
    println!("coap-gateway listens on {}", socket.local_addr()?);

    let config = Config {
        max_body,
        ..Config::default()
    };
    let seed = RandomState::new().build_hasher().finish();
    let mut endpoint: Endpoint<SocketAddr> = Endpoint::new(config, seed);
    let (done, mut results) = mpsc::unbounded_channel::<(ExchangeId, Response)>();
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut in_flight = 0;
    let mut buf = vec![0; 65536];
    loop {
        let wait = endpoint
            .next_deadline()
            .map_or(60_000, |at| at.saturating_sub(now()).max(1));
        let mut out = Vec::new();
        tokio::select! {
            received = socket.recv_from(&mut buf) => {
                // Some systems report an ICMP error of an earlier send here.
                let Ok((len, peer)) = received else { continue };
                match endpoint.receive(peer, &buf[..len], now()) {
                    Event::None => {}
                    Event::Send(bytes) => out.push((peer, bytes)),
                    Event::Request(id, _) if in_flight >= max_in_flight => {
                        let busy = Response::new(Code::SERVICE_UNAVAILABLE);
                        out.extend(endpoint.complete(id, &busy, now()));
                    }
                    Event::Request(id, request) => {
                        in_flight += 1;
                        let done = done.clone();
                        tokio::spawn(async move {
                            let response = target.call(&request).await;
                            let _ = done.send((id, response));
                        });
                    }
                }
            }
            Some((id, response)) = results.recv() => {
                in_flight -= 1;
                out.extend(endpoint.complete(id, &response, now()));
            }
            () = tokio::time::sleep(Duration::from_millis(wait)) => {}
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
        out.extend(endpoint.poll(now()));
        for (peer, bytes) in out {
            if let Err(e) = socket.send_to(&bytes, peer).await {
                eprintln!("send failed: {e}");
            }
        }
    }
}
