//! The rules that stop endless loops between proxies (Hop-Limit, RFC 8768).
//!
//! This crate has no proxy. If you write one, call [`count_hop`] before you forward a request
//! and [`return_hop`] before you return a response.

use alloc::vec::Vec;

use crate::message::Code;
use crate::option::OptionNumber as N;
use crate::owned::OwnedOption;
use crate::server::Response;

/// Section 3 requires this value if nobody configures another one.
pub const DEFAULT_HOP_LIMIT: u8 = 16;

/// Counts one hop in the options of a request.
///
/// A request without the option gets `initial`. If the count is over, do not forward the request:
/// send the returned 5.08 to the client. `name` identifies this proxy and must not contain a
/// space.
pub fn count_hop(options: &mut Vec<OwnedOption>, initial: u8, name: &str) -> Result<(), Response> {
    let Some((_, value)) = options.iter_mut().find(|(n, _)| *n == N::HOP_LIMIT) else {
        options.push((N::HOP_LIMIT, [initial.max(1)].to_vec()));
        return Ok(());
    };
    let left = match value[..] {
        [n] if n > 0 => n - 1,
        _ => return Err(Response::error(Code::BAD_REQUEST, "invalid Hop-Limit")),
    };
    if left == 0 {
        return Err(Response::error(Code::HOP_LIMIT_REACHED, name));
    }
    *value = [left].to_vec();
    Ok(())
}

/// Adds `name` to a 5.08 response that passes this proxy (section 4).
///
/// `None`: the name is already there, so the response is in a loop. Do not forward it.
/// `max_payload` is the space for the diagnostic text.
pub fn return_hop(mut response: Response, name: &str, max_payload: usize) -> Option<Response> {
    if response.code != Code::HOP_LIMIT_REACHED {
        return Some(response);
    }
    let mut names = response.payload.split(|b| *b == b' ');
    if names.any(|n| n == name.as_bytes()) {
        return None;
    }
    if name.len() + 1 + response.payload.len() <= max_payload {
        let text = [name.as_bytes(), b" ", &response.payload].concat();
        response.payload = text;
    }
    Some(response)
}
