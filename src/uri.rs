//! `coap://` addresses and the options that carry them (RFC 7252 section 6).
//!
//! ```
//! use coap_verified::uri::Uri;
//!
//! let uri = Uri::parse("coap://Example.net:5684/caf%C3%A9/?unit=c").unwrap();
//! assert_eq!((uri.host.as_str(), uri.port), ("example.net", Some(5684)));
//! assert_eq!((uri.path[0].as_str(), uri.path[1].as_str()), ("café", ""));
//! assert_eq!(uri.to_string(), "coap://example.net:5684/caf%C3%A9/?unit=c");
//! ```

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::option::{encode_uint, OptionNumber as N};
use crate::owned::OwnedOption;

/// An absolute address without percent signs: all parts are decoded.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Uri {
    /// In lower case, for example `coap`, `coaps` or `coap+tcp`.
    pub scheme: String,
    /// In lower case. An IPv6 address has no brackets here.
    pub host: String,
    /// `None`: the default port of the scheme.
    pub port: Option<u16>,
    /// `/` is an empty list, and `/a/` is `a` and an empty segment.
    pub path: Vec<String>,
    pub query: Vec<String>,
}

/// The text is not an absolute address with a host, or CoAP options cannot carry it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UriError;

impl fmt::Display for UriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a valid CoAP address")
    }
}

impl core::error::Error for UriError {}

impl Uri {
    /// Section 6.4. Refuses a fragment, user names, bytes that are not UTF-8, segments above 255
    /// bytes, and `..` that is hidden behind percent signs.
    pub fn parse(text: &str) -> Result<Self, UriError> {
        let (scheme, rest) = text.split_once("://").ok_or(UriError)?;
        let scheme_ok = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
        let text_ok = rest.bytes().all(|b| b.is_ascii_graphic());
        if !scheme_ok || !text_ok || rest.contains('#') {
            return Err(UriError);
        }
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, rest) = rest.split_at(end);
        let (path, query) = match rest.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (rest, None),
        };
        let (host, port) = split_authority(authority)?;

        let mut raw = without_dots(path);
        if raw == [""] {
            raw.clear();
        }
        let path = raw
            .into_iter()
            .map(component)
            .collect::<Result<Vec<_>, _>>()?;
        if path.iter().any(|s| s == "." || s == "..") {
            return Err(UriError);
        }
        let query = query.into_iter().flat_map(|q| q.split('&'));
        Ok(Self {
            scheme: scheme.to_ascii_lowercase(),
            host,
            port,
            path,
            query: query.map(component).collect::<Result<_, _>>()?,
        })
    }

    /// The options for a request to this address. Uri-Host is there only for a name, and Uri-Port
    /// never, because the request already goes to this port.
    pub fn options(&self) -> Vec<OwnedOption> {
        let mut options = Vec::new();
        if self.host.parse::<IpAddr>().is_err() {
            options.push((N::URI_HOST, self.host.clone().into_bytes()));
        }
        let path = self
            .path
            .iter()
            .map(|s| (N::URI_PATH, s.clone().into_bytes()));
        options.extend(path);
        let query = self
            .query
            .iter()
            .map(|s| (N::URI_QUERY, s.clone().into_bytes()));
        options.extend(query);
        options
    }

    /// The options that ask a proxy to send the request to this address (section 5.10.2).
    pub fn proxy_options(&self) -> Vec<OwnedOption> {
        let mut options = self.options();
        let scheme = self.scheme.clone().into_bytes();
        options.push((N::PROXY_SCHEME, scheme));
        if !options.iter().any(|(n, _)| *n == N::URI_HOST) {
            options.push((N::URI_HOST, self.host.clone().into_bytes()));
        }
        if let Some(port) = self.port {
            let value = encode_uint(port.into(), &mut [0; 4]).to_vec();
            options.push((N::URI_PORT, value));
        }
        options
    }

    /// The port, or the default one of the scheme. `None` for an unknown scheme.
    pub fn port_or_default(&self) -> Option<u16> {
        self.port.or(match self.scheme.as_str() {
            "coap" | "coap+tcp" => Some(5683),
            "coaps" | "coaps+tcp" => Some(5684),
            "coap+ws" => Some(80),
            "coaps+ws" => Some(443),
            _ => None,
        })
    }
}

/// Section 6.5.
impl fmt::Display for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://", self.scheme)?;
        if self.host.contains(':') {
            write!(f, "[{}]", self.host)?;
        } else {
            escape(f, &self.host, b"")?;
        }
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        if self.path.is_empty() {
            f.write_str("/")?;
        }
        for segment in &self.path {
            f.write_str("/")?;
            escape(f, segment, b":@&")?;
        }
        for (i, argument) in self.query.iter().enumerate() {
            f.write_str(if i == 0 { "?" } else { "&" })?;
            escape(f, argument, b":@/?")?;
        }
        Ok(())
    }
}

fn escape(f: &mut fmt::Formatter<'_>, text: &str, more: &[u8]) -> fmt::Result {
    for b in text.bytes() {
        let plain = b.is_ascii_alphanumeric() || b"-._~!$'()*+,;=".contains(&b);
        if plain || more.contains(&b) {
            write!(f, "{}", char::from(b))?;
        } else {
            write!(f, "%{b:02X}")?;
        }
    }
    Ok(())
}

/// The segments of an absolute path. `.` and `..` are instructions (RFC 3986 section 5.2.4).
pub(crate) fn without_dots(path: &str) -> Vec<&str> {
    let mut all: Vec<&str> = Vec::new();
    let mut segments = path.strip_prefix('/').unwrap_or(path).split('/').peekable();
    while let Some(segment) = segments.next() {
        let last = segments.peek().is_none();
        match segment {
            "." => {}
            ".." => {
                all.pop();
            }
            _ => {
                all.push(segment);
                continue;
            }
        }
        if last {
            all.push("");
        }
    }
    all
}

fn component(raw: &str) -> Result<String, UriError> {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut rest = raw.bytes();
    while let Some(b) = rest.next() {
        if b != b'%' {
            bytes.push(b);
            continue;
        }
        let mut digit = || char::from(rest.next()?).to_digit(16);
        let (high, low) = digit().zip(digit()).ok_or(UriError)?;
        bytes.push((high << 4 | low) as u8);
    }
    let text = String::from_utf8(bytes).map_err(|_| UriError)?;
    if text.len() > 255 {
        return Err(UriError);
    }
    Ok(text)
}

fn split_authority(authority: &str) -> Result<(String, Option<u16>), UriError> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, port) = rest.split_once(']').ok_or(UriError)?;
        let host: Ipv6Addr = host.parse().map_err(|_| UriError)?;
        let port = match port {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or(UriError)?),
        };
        (alloc::format!("{host}"), port)
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        let plain = |b: u8| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=%".contains(&b);
        let host = component(host)?.to_lowercase();
        if host.is_empty()
            || !authority_ok(&host)
            || !authority
                .split(':')
                .next()
                .is_some_and(|h| h.bytes().all(plain))
        {
            return Err(UriError);
        }
        (host, port)
    };
    let port = match port {
        None | Some("") => None,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => Some(p.parse().map_err(|_| UriError)?),
        Some(_) => return Err(UriError),
    };
    Ok((host, port))
}

/// A decoded name must not look like a different address.
fn authority_ok(host: &str) -> bool {
    !host.contains(|c: char| c.is_control() || " /\\?#@:[]%".contains(c))
}

/// Checks a host from a Uri-Host option. An IPv6 address can have brackets.
pub(crate) fn host_from_option(value: &str) -> Option<String> {
    let host = value.to_lowercase();
    let inside = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    if let Ok(ip) = inside.unwrap_or(&host).parse::<Ipv6Addr>() {
        return Some(alloc::format!("{ip}"));
    }
    (!host.is_empty() && authority_ok(&host)).then_some(host)
}

/// One client can use each address of its IPv6 network (/64), so a limit for each
/// client must count such a network as one address. IPv4 stays, also if it is written as IPv6.
pub fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(a) => Ipv6Addr::from_bits(a.to_bits() & !u128::from(u64::MAX)).into(),
        v4 => v4,
    }
}

/// `true` for an address that is not on the public internet: this computer, private and local
/// networks, multicast, and reserved ranges, also if an IPv6 address contains an IPv4 address.
///
/// A program that sends requests for strangers must check the address after the name lookup, and
/// must use exactly this address. A check of the name is not sufficient.
pub fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || matches!(
                    (a, b, c),
                    (0, ..) | (100, 64..=127, _) | (192, 0, 0) | (198, 18 | 19, _)
                )
                || a >= 224
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            let inside = |high: u16, low: u16| {
                let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
                is_internal(Ipv4Addr::new(a, b, c, d).into())
            };
            match s {
                // ::/96 and ::ffff:0:0/96, with :: and ::1.
                [0, 0, 0, 0, 0, 0 | 0xffff, high, low] => inside(high, low),
                // Translation to IPv4 (NAT64), then 6to4.
                [0x64, 0xff9b, 0, 0, 0, 0, high, low] => inside(high, low),
                [0x2002, high, low, ..] => inside(high, low),
                [0x2001, 0xdb8, ..] | [0x2001, 0, ..] | [0x64, 0xff9b, 1, ..] => true,
                // Only 2000::/3 is public.
                _ => s[0] >> 13 != 1,
            }
        }
    }
}
