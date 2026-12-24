//! Calls the function that is responsible for a request.

use std::time::Duration;

use coap_verified::server::{Request, Response};
use coap_verified::{Code, Message};
use reqwest::{redirect, Client};

use crate::config::Route;

pub struct Targets {
    client: Client,
    /// Longest path first.
    routes: Vec<Route>,
    max_body: usize,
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

impl Targets {
    pub fn new(routes: Vec<Route>, timeout: Duration, max_body: usize) -> reqwest::Result<Self> {
        let client = Client::builder()
            .timeout(timeout)
            .redirect(redirect::Policy::none())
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
