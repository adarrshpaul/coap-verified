//! Settings from environment variables.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::exit;
use std::str::FromStr;
use std::time::Duration;

use reqwest::Url;
use serde::Deserialize;

pub const USAGE: &str = "\
coap-gateway: forward CoAP over UDP to HTTPS functions

Where requests go (one of these is required):
  COAP_TARGET          URL of one function for all paths
  COAP_ROUTES          JSON list, the longest path wins:
                       [{\"path\":\"/telemetry\",\"url\":\"https://...\",\"token\":\"...\"}]
  COAP_TOKEN           secret for COAP_TARGET, sent as 'Authorization: Bearer ...'

Where devices connect (one of these is required):
  COAPS_LISTEN         UDP address with encryption (DTLS 1.2), for example 0.0.0.0:5684
  COAP_LISTEN          UDP address without encryption, for example 127.0.0.1:5683
  COAP_VERIFY_ADDRESSES  false: large blocks also to clients that did not prove their address
                       (COAP_LISTEN only; a false address can then direct data at a victim)

Who can connect with encryption (one or both):
  COAP_DEVICES         JSON object, device name to key: {\"sensor-1\":\"<32 or more hex digits>\"}
  COAP_DEVICES_FILE    file with the same JSON. Changes apply in 2 seconds, no restart
  COAP_TLS_CERT, COAP_TLS_KEY, COAP_TLS_CLIENT_CA
                       PEM files: server certificate, its key, CA of the device certificates
  COAP_REVOKED_FILE    JSON list of device names to refuse, also with a valid certificate.
                       Open sessions end. Changes apply in 2 seconds

Several gateways behind one load balancer (all three, or none):
  COAP_CLUSTER_PEERS   host:port of all gateways, with commas. A DNS name can have many
                       addresses, and this gateway can be in the list. Frames from other
                       addresses are ignored
  COAP_CLUSTER_LISTEN  UDP address for the other gateways, for example 0.0.0.0:5685.
                       Do not open this port to the internet
  COAP_CLUSTER_KEY     the same secret for all, 64 or more hex digits

Limits:
  COAP_TIMEOUT         seconds to wait for a function, default 30
  COAP_MAX_IN_FLIGHT   requests at the same time, default 1000. One device or IP address gets a quarter
  COAP_MAX_BODY        largest request or response body in bytes, default 1048576
  COAP_MAX_SESSIONS    encrypted sessions, default 10000. Each one needs about 95 KB of memory.
                       After an update, 10 times as many from other gateways, with 4 KB each
  COAP_IDLE_TIMEOUT    seconds before an idle encrypted session ends, default 3600
  COAP_RATE            datagrams per second for each device with DTLS, and for each IP address
                       without a session, default 1000, 0 for no limit.
                       An IPv6 network (/64) counts as one address

Operation:
  COAP_ADMIN_LISTEN    TCP address for /healthz, /readyz and /metrics, default 127.0.0.1:9090
  COAP_DRAIN           seconds to finish requests after SIGTERM, default 20";

pub fn fail(message: &str) -> ! {
    eprintln!("error: {message}\n\nRun 'coap-gateway --help' for all settings.");
    exit(2)
}

fn text(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn setting<T: FromStr>(name: &str) -> Option<T> {
    text(name).map(|v| {
        v.parse()
            .unwrap_or_else(|_| fail(&format!("{name} has an invalid value")))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRoute {
    path: String,
    url: String,
    token: Option<String>,
}

pub struct Route {
    pub path: Vec<String>,
    pub url: Url,
    pub token: Option<String>,
}

/// Device name to pre-shared key.
pub type Devices = HashMap<String, Vec<u8>>;

pub enum DeviceSource {
    Fixed(Devices),
    File(PathBuf),
}

pub struct Certificates {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub client_ca: PathBuf,
}

pub struct ClusterSettings {
    pub peers: Vec<String>,
    pub listen: SocketAddr,
    pub key: Vec<u8>,
}

pub struct Settings {
    pub routes: Vec<Route>,
    pub plain: Option<SocketAddr>,
    pub secure: Option<SocketAddr>,
    pub devices: Option<DeviceSource>,
    pub certificates: Option<Certificates>,
    pub revoked: Option<PathBuf>,
    pub cluster: Option<ClusterSettings>,
    pub timeout: Duration,
    pub verify_addresses: bool,
    pub max_in_flight: usize,
    pub max_body: usize,
    pub max_sessions: usize,
    pub idle_timeout: Duration,
    pub rate: u32,
    pub admin: SocketAddr,
    pub drain: Duration,
}

/// The text of the error can contain a key or a token from the input, so give only its position.
fn json_error(e: &serde_json::Error) -> String {
    let problem = match e.classify() {
        serde_json::error::Category::Data => "a field is missing, unknown or has a wrong type",
        _ => "not valid JSON",
    };
    format!("{problem} (line {}, column {})", e.line(), e.column())
}

pub fn parse_devices(json: &str) -> Result<Devices, String> {
    let raw: HashMap<String, String> =
        serde_json::from_str(json).map_err(|e| format!("devices: {}", json_error(&e)))?;
    raw.into_iter()
        .map(|(name, hex)| {
            if !is_identity(&name) {
                return Err(format!(
                    "device name {name:?} must be 1 to 128 of a-z A-Z 0-9 . _ : @ -"
                ));
            }
            let key = decode_hex(&hex).ok_or(format!("key of {name} is not hexadecimal"))?;
            if !(16..=64).contains(&key.len()) {
                return Err(format!("key of {name} must have 16 to 64 bytes"));
            }
            Ok((name, key))
        })
        .collect()
}

pub fn parse_revoked(json: &str) -> Result<HashSet<String>, String> {
    serde_json::from_str(json).map_err(|e| format!("revoked names: {}", json_error(&e)))
}

/// Names go into an HTTP header, so only plain characters are permitted.
pub fn is_identity(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:@-".contains(&b))
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u8>> = text
        .chars()
        .map(|c| c.to_digit(16).map(|d| d as u8))
        .collect();
    let digits = digits.filter(|d| d.len() % 2 == 0)?;
    Some(digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect())
}

fn route(raw: RawRoute) -> Route {
    let url: Url = raw
        .url
        .parse()
        .unwrap_or_else(|_| fail(&format!("route {} has an invalid URL", raw.path)));
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.scheme() != "https" && !local {
        fail(&format!("route {} needs an https URL", raw.path));
    }
    let token = raw.token.filter(|t| !t.is_empty());
    if token.is_none() {
        eprintln!(
            "warning: route {} has no token, so anyone can call the function directly",
            raw.path
        );
    }
    Route {
        path: raw
            .path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        url,
        token,
    }
}

impl Settings {
    pub fn from_env() -> Self {
        let raw: Vec<RawRoute> = match (text("COAP_TARGET"), text("COAP_ROUTES")) {
            (Some(url), None) => vec![RawRoute {
                path: "/".into(),
                url,
                token: text("COAP_TOKEN"),
            }],
            (None, Some(json)) => serde_json::from_str(&json)
                .unwrap_or_else(|e| fail(&format!("COAP_ROUTES: {}", json_error(&e)))),
            _ => fail("set COAP_TARGET or COAP_ROUTES (not both)"),
        };
        let mut routes: Vec<Route> = raw.into_iter().map(route).collect();
        if routes.is_empty() {
            fail("COAP_ROUTES is empty");
        }
        routes.sort_by_key(|r| std::cmp::Reverse(r.path.len()));

        let verify_addresses = match text("COAP_VERIFY_ADDRESSES").as_deref() {
            None | Some("true") => true,
            Some("false") => false,
            Some(_) => fail("COAP_VERIFY_ADDRESSES must be true or false"),
        };
        let (plain, secure) = (setting("COAP_LISTEN"), setting("COAPS_LISTEN"));
        if plain.is_none() && secure.is_none() {
            fail("set COAPS_LISTEN (encrypted) or COAP_LISTEN");
        }
        if plain.is_some_and(|a: SocketAddr| !a.ip().is_loopback()) {
            eprintln!("warning: COAP_LISTEN has no encryption and no device identity");
        }
        let devices = match (text("COAP_DEVICES"), text("COAP_DEVICES_FILE")) {
            (Some(json), None) => Some(DeviceSource::Fixed(
                parse_devices(&json).unwrap_or_else(|e| fail(&e)),
            )),
            (None, Some(path)) => Some(DeviceSource::File(path.into())),
            (None, None) => None,
            _ => fail("set COAP_DEVICES or COAP_DEVICES_FILE, not both"),
        };
        let files = ["COAP_TLS_CERT", "COAP_TLS_KEY", "COAP_TLS_CLIENT_CA"].map(text);
        let certificates = match files {
            [Some(cert), Some(key), Some(client_ca)] => Some(Certificates {
                cert: cert.into(),
                key: key.into(),
                client_ca: client_ca.into(),
            }),
            [None, None, None] => None,
            _ => fail("set all of COAP_TLS_CERT, COAP_TLS_KEY and COAP_TLS_CLIENT_CA"),
        };
        if secure.is_some() && devices.is_none() && certificates.is_none() {
            fail("COAPS_LISTEN needs COAP_DEVICES, COAP_DEVICES_FILE or COAP_TLS_*");
        }
        let revoked: Option<PathBuf> = text("COAP_REVOKED_FILE").map(PathBuf::from);
        if revoked.is_some() && secure.is_none() {
            fail("COAP_REVOKED_FILE needs COAPS_LISTEN");
        }
        let names = ["COAP_CLUSTER_PEERS", "COAP_CLUSTER_KEY"].map(text);
        let cluster = match (names, setting("COAP_CLUSTER_LISTEN")) {
            ([Some(peers), Some(key)], Some(listen)) => Some(ClusterSettings {
                peers: peers.split(',').map(|p| p.trim().to_string()).collect(),
                listen,
                key: decode_hex(&key)
                    .filter(|k| k.len() >= 32)
                    .unwrap_or_else(|| fail("COAP_CLUSTER_KEY needs 64 or more hex digits")),
            }),
            ([None, None], None) => None,
            _ => fail("set all of COAP_CLUSTER_PEERS, COAP_CLUSTER_LISTEN and COAP_CLUSTER_KEY"),
        };
        if cluster.is_some() && secure.is_none() {
            fail("COAP_CLUSTER_* needs COAPS_LISTEN: only encrypted sessions can move");
        }
        let seconds = |name, default| Duration::from_secs(setting(name).unwrap_or(default));
        Self {
            routes,
            plain,
            secure,
            devices,
            certificates,
            revoked,
            cluster,
            timeout: seconds("COAP_TIMEOUT", 30),
            verify_addresses,
            max_in_flight: setting("COAP_MAX_IN_FLIGHT").unwrap_or(1000),
            max_body: setting("COAP_MAX_BODY").unwrap_or(1024 * 1024),
            max_sessions: setting("COAP_MAX_SESSIONS").unwrap_or(10_000),
            idle_timeout: seconds("COAP_IDLE_TIMEOUT", 3600),
            rate: setting("COAP_RATE").unwrap_or(1000),
            admin: setting("COAP_ADMIN_LISTEN").unwrap_or(([127, 0, 0, 1], 9090).into()),
            drain: seconds("COAP_DRAIN", 20),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_do_not_show_secrets() {
        for bad in [
            r#""5ec4e7""#,
            r#"{"a":5647}"#,
            r#"["5ec4e7"]"#,
            r#"{"a":["5ec4e7"]}"#,
        ] {
            let e = parse_devices(bad).unwrap_err();
            assert!(!e.contains("5ec4e7") && !e.contains("5647"), "{e}");
        }
    }

    #[test]
    fn devices() {
        let key = "00112233445566778899aabbccddeeff";
        let ok = parse_devices(&format!(r#"{{"a-1":"{key}"}}"#)).unwrap();
        assert_eq!(ok["a-1"].len(), 16);
        for bad in [
            r#"{"a":"0011"}"#.to_string(),
            format!(r#"{{"a":"{key}0"}}"#),
            format!(r#"{{"a":"{}"}}"#, key.replace('0', "x")),
            format!(r#"{{"a\r\nb":"{key}"}}"#),
            format!(r#"{{"":"{key}"}}"#),
            "[]".to_string(),
        ] {
            assert!(parse_devices(&bad).is_err(), "{bad}");
        }
    }
}
