//! The translation between HTTP and CoAP (RFC 8075), for your own proxy. Needs no heap.
//!
//! This module translates status codes, methods and media types. It has no HTTP server, and it does
//! not translate addresses (section 5).
//!
//! ```
//! use coap_verified::{http, Code};
//!
//! assert_eq!(http::status(Code::CONTENT, true), Some(200));
//! assert_eq!(http::content_format("Application/JSON; charset=UTF-8", ""), Some(50));
//! ```

use crate::content_format::entries;
use crate::message::Code;

/// The HTTP status for a CoAP response (section 7, table 2).
///
/// `None`: the code is only for the exchange between the proxy and the CoAP server (2.31 and 4.08),
/// or it is not a response.
///
/// Where the table gives a choice, this function takes the answer for a proxy without more
/// knowledge:
/// - 2.03 is 304. Use 200 if you validated your own cache.
/// - 4.01 is 403, because CoAP has nothing for the header that HTTP needs in a 401.
/// - 4.02 is 500. Use 400 if a header of the client became the refused option.
/// - 4.05 is 400. Use 405 if you know the permitted methods.
pub fn status(code: Code, has_payload: bool) -> Option<u16> {
    Some(match code {
        Code::CREATED => 201,
        Code::DELETED | Code::CHANGED if !has_payload => 204,
        Code::VALID => 304,
        Code::CONTINUE | Code::REQUEST_ENTITY_INCOMPLETE => return None,
        Code::UNAUTHORIZED | Code::FORBIDDEN => 403,
        Code::BAD_OPTION => 500,
        Code::NOT_FOUND => 404,
        Code::NOT_ACCEPTABLE => 406,
        // RFC 8132 takes both from HTTP.
        Code::CONFLICT => 409,
        Code::UNPROCESSABLE_ENTITY => 422,
        Code::PRECONDITION_FAILED => 412,
        Code::REQUEST_ENTITY_TOO_LARGE => 413,
        Code::UNSUPPORTED_CONTENT_FORMAT => 415,
        // RFC 8516.
        Code::TOO_MANY_REQUESTS => 429,
        Code::NOT_IMPLEMENTED => 501,
        Code::BAD_GATEWAY | Code::PROXYING_NOT_SUPPORTED => 502,
        Code::SERVICE_UNAVAILABLE => 503,
        Code::GATEWAY_TIMEOUT => 504,
        // RFC 8768 section 5.
        Code::HOP_LIMIT_REACHED => 508,
        // A code that we do not know is like the first one of its class (RFC 7252 section 5.9).
        _ => match code.class {
            2 => 200,
            4 => 400,
            5 => 500,
            _ => return None,
        },
    })
}

/// The CoAP method for an HTTP method. HTTP methods are case-sensitive.
///
/// HEAD becomes GET: do not send the body to the client (RFC 7252 section 10.2.2). For `None`,
/// answer with 501.
pub fn method(http: &str) -> Option<Code> {
    Some(match http {
        "GET" | "HEAD" => Code::GET,
        "POST" => Code::POST,
        "PUT" => Code::PUT,
        "DELETE" => Code::DELETE,
        "PATCH" => Code::PATCH,
        _ => return None,
    })
}

/// The Content-Format for the headers Content-Type and Content-Encoding (section 6). An empty
/// `encoding` means that the header is not there.
///
/// `charset=utf-8` makes no difference. For `None`, answer with 415. For the other direction, use
/// [`media_type`](crate::content_format::media_type); if it does not know the number, the type is
/// `application/coap-payload;cf=` and the number (section 6.2).
pub fn content_format(content_type: &str, encoding: &str) -> Option<u16> {
    let encoding = match encoding.trim_ascii() {
        e if e.eq_ignore_ascii_case("identity") => "",
        e => e,
    };
    entries()
        .find(|(_, media, coding)| {
            coding.eq_ignore_ascii_case(encoding) && same_type(media, content_type)
        })
        .map(|(number, ..)| number)
}

fn same_type(a: &str, b: &str) -> bool {
    let essence = |t: &str, u: &str| {
        let first = |x: &str| x.find(';').unwrap_or(x.len());
        let (t, u) = (t.get(..first(t)), u.get(..first(u)));
        matches!((t, u), (Some(t), Some(u)) if t.trim_ascii().eq_ignore_ascii_case(u.trim_ascii()))
    };
    let contains = |all: &str, (name, value): (&str, &str)| {
        parameters(all).any(|(n, v)| n.eq_ignore_ascii_case(name) && v == value)
    };
    essence(a, b) && parameters(a).all(|p| contains(b, p)) && parameters(b).all(|p| contains(a, p))
}

/// The parameters of a media type, without `charset=utf-8` and without quotes.
fn parameters(media: &str) -> impl Iterator<Item = (&str, &str)> {
    media
        .split(';')
        .skip(1)
        .filter(|p| !p.trim_ascii().is_empty())
        .map(|p| {
            let (name, value) = p.split_once('=').unwrap_or((p, ""));
            (name.trim_ascii(), value.trim_ascii().trim_matches('"'))
        })
        .filter(|(n, v)| !(n.eq_ignore_ascii_case("charset") && v.eq_ignore_ascii_case("utf-8")))
}
