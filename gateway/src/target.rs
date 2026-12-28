//! Calls the function that is responsible for a request.

use std::time::Duration;

use coap_verified::server::{Request, Response};
use coap_verified::{Code, Message, OptionNumber};
use reqwest::{redirect, Client};

use crate::config::Route;

/// Max-Age says when to try again (RFC 7252 section 5.9.3.4). The time is different for each
/// request, so devices that wake up together do not come back together.
pub fn busy() -> Response {
    let mut random = [0];
    let _ = openssl::rand::rand_bytes(&mut random);
    let seconds = 5 + u32::from(random[0] % 26);
    Response::new(Code::SERVICE_UNAVAILABLE).option_uint(OptionNumber::MAX_AGE, seconds)
}

pub struct Targets {
    client: Client,
    /// Longest path first.
    routes: Vec<Route>,
    max_body: usize,
}

enum Failure {
    Timeout,
    /// The platform has no free instance, so the function did not run. Not for 503: Cloud Run also sends
    /// that if an instance stops in the middle of a request.
    Busy,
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
        } else if e.is_connect() {
            // It got nothing, so it did not run. The address or the certificate can also be wrong.
            eprintln!(
                "error: no connection to the function: {:?}",
                e.without_url()
            );
            Self::Busy
        } else {
            // The URL can contain a secret. Keep it out of the log.
            Self::bad(e.without_url())
        }
    }
}

impl Targets {
    pub fn new(routes: Vec<Route>, timeout: Duration, max_body: usize) -> reqwest::Result<Self> {
        let client = Client::builder()
            .timeout(timeout)
            .redirect(redirect::Policy::none())
            // A server can end an idle connection just when a request is on its way, and then nobody
            // knows if the request ran. gunicorn does that after 2 s, Node and uvicorn after 5 s.
            .pool_idle_timeout(Duration::from_secs(1))
            .build()?;
        Ok(Self {
            client,
            routes,
            max_body,
        })
    }

    /// Maps each failure to the CoAP gateway codes of RFC 7252 section 5.9.3.
    pub async fn call(&self, request: &Request, identity: Option<&str>) -> Response {
        let path = request.path();
        let Some(route) = self.routes.iter().find(|r| path.starts_with(&r.path)) else {
            return Response::error(Code::NOT_FOUND, "no route");
        };
        match self.exchange(route, request, identity).await {
            Ok(response) => response,
            Err(Failure::Timeout) => Response::error(Code::GATEWAY_TIMEOUT, "function timeout"),
            Err(Failure::Busy) => busy(),
            Err(Failure::Bad(reason)) => {
                eprintln!("error: route /{}: {reason}", route.path.join("/"));
                Response::error(Code::BAD_GATEWAY, "function error")
            }
        }
    }

    async fn exchange(
        &self,
        route: &Route,
        request: &Request,
        identity: Option<&str>,
    ) -> Result<Response, Failure> {
        let body = request.to_message().to_vec().map_err(Failure::bad)?;
        let mut post = self
            .client
            .post(route.url.clone())
            .header("content-type", "application/octet-stream")
            .body(body);
        if let Some(token) = &route.token {
            post = post.bearer_auth(token);
        }
        if let Some(name) = identity {
            post = post.header("coap-identity", name);
        }
        let mut reply = post.send().await?;
        if reply.status() == 429 {
            return Err(Failure::Busy);
        }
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

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Instant;

    use super::*;

    /// A function that sends `head` and one byte of the answer 2.05 every `pause`, `count` bytes in total.
    fn drip(head: &'static str, pause: Duration, count: usize) -> Targets {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = stream.write_all(head.as_bytes());
            // An acknowledgement 2.05 with the payload "ok", then zeros.
            let answer = [0x60, 0x45, 0, 1, 0xff, b'o', b'k'];
            for byte in answer.into_iter().chain(std::iter::repeat(0)).take(count) {
                std::thread::sleep(pause);
                if stream.write_all(&[byte]).is_err() {
                    return;
                }
            }
        });
        let route = Route {
            path: Vec::new(),
            url: url.parse().unwrap(),
            token: None,
        };
        Targets::new(vec![route], Duration::from_millis(500), 65_536).unwrap()
    }

    async fn ask(targets: &Targets) -> (Response, Duration) {
        let get = Message::new(coap_verified::Type::Confirmable, Code::GET, 1);
        let accepted = coap_verified::server::accept(&get.to_vec().unwrap(), &Default::default());
        let coap_verified::server::Incoming::Request(request) = accepted else {
            panic!("a correct request");
        };
        let start = Instant::now();
        let response = targets.call(&request, None).await;
        (response, start.elapsed())
    }

    #[tokio::test]
    async fn a_function_that_answers_byte_by_byte_cannot_hold_a_request() {
        const WHOLE: &str = "HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\n";
        let ms = Duration::from_millis;

        let (response, _) = ask(&drip(WHOLE, ms(10), 7)).await;
        assert_eq!(
            (response.code, &response.payload[..]),
            (Code::CONTENT, &b"ok"[..])
        );

        // Each byte comes in time, but the answer does not. In the body, then in the headers.
        let long = "HTTP/1.1 200 OK\r\ncontent-length: 9999\r\n\r\n";
        for head in [long, "HTTP/1.1 200 OK\r\nx: "] {
            let (response, time) = ask(&drip(head, ms(50), 100)).await;
            assert_eq!(response.code, Code::GATEWAY_TIMEOUT);
            assert!(time < ms(2000), "{time:?}");
        }

        // Nobody listens. The device can send its data again.
        let mut nobody = drip(WHOLE, ms(1), 7);
        nobody.routes[0].url = "http://127.0.0.1:1/".parse().unwrap();
        assert_eq!(ask(&nobody).await.0.code, Code::SERVICE_UNAVAILABLE);

        // The function stops in the middle.
        let (response, _) = ask(&drip(WHOLE, ms(1), 4)).await;
        assert_eq!(response.code, Code::BAD_GATEWAY);
    }

    /// Such a server cannot tell if the request came too late, so the gateway must not send it.
    #[tokio::test]
    async fn an_old_connection_gets_no_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                std::thread::spawn(move || {
                    let _ = stream.read(&mut [0; 4096]);
                    let head = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\n";
                    let _ = stream.write_all(&[&head[..], &[0x60, 0x44, 0, 1]].concat());
                    // Ends the connection when the next request comes.
                    let _ = stream.read(&mut [0; 1]);
                });
            }
        });
        let route = Route {
            path: Vec::new(),
            url: url.parse().unwrap(),
            token: None,
        };
        let targets = Targets::new(vec![route], Duration::from_secs(5), 65_536).unwrap();
        for _ in 0..2 {
            assert_eq!(ask(&targets).await.0.code, Code::CHANGED);
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
    }

    #[test]
    fn a_busy_platform_tells_devices_to_come_back_at_different_times() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..200 {
            let answer = busy();
            assert_eq!(answer.code, Code::SERVICE_UNAVAILABLE);
            let (_, value) = answer
                .options
                .iter()
                .find(|(n, _)| *n == OptionNumber::MAX_AGE)
                .unwrap();
            let seconds = value.iter().fold(0, |n, b| n << 8 | u32::from(*b));
            assert!((5..=30).contains(&seconds));
            seen.insert(seconds);
        }
        assert!(seen.len() > 10);
    }
}
