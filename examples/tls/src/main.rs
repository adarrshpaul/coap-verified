//! CoAP over TLS (`coaps+tcp`, RFC 8323 section 8.2) with rustls. The CoAP part is `examples/tcp.rs`.
//!
//! `cargo run -p coap-tls-example -- serve 127.0.0.1:5684 server.pem server.key [clients-ca.pem]`
//! `cargo run -p coap-tls-example -- ca.pem localhost:5684 get temperature`
//! `cargo run -p coap-tls-example -- ca.pem localhost:5684 put note client.pem client.key < file`
//!
//! With `clients-ca.pem`, only clients with a certificate from that authority can connect.

use std::error::Error;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::crypto::{ring, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use rustls::{ConnectionCommon, SideData, StreamOwned};

#[path = "../../tcp.rs"]
#[allow(dead_code)]
mod tcp;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// The name of the protocol in the TLS handshake (section 11.7).
const ALPN: &[u8] = b"coap";
const HANDSHAKE: Duration = Duration::from_secs(10);

/// `ring` needs only a C compiler. With `aws_lc_rs` you also get post-quantum keys.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    ring::default_provider().into()
}

fn roots(file: &str) -> Result<Arc<RootCertStore>> {
    let mut store = RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(file)? {
        store.add(certificate?)?;
    }
    Ok(store.into())
}

fn chain(file: &str) -> Result<Vec<CertificateDer<'static>>> {
    Ok(CertificateDer::pem_file_iter(file)?.collect::<std::result::Result<_, _>>()?)
}

/// Finishes the handshake. `need_name`: refuse a peer that does not select `coap`. Section 8.2
/// demands the name on each port except 5684.
fn handshake<S: SideData>(
    tls: &mut ConnectionCommon<S>,
    socket: &mut TcpStream,
    need_name: bool,
) -> Result<()> {
    let end = Instant::now() + HANDSHAKE;
    while tls.is_handshaking() {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("the handshake takes too long".into());
        }
        socket.set_read_timeout(Some(left))?;
        tls.complete_io(socket)?;
    }
    if need_name && tls.alpn_protocol() != Some(ALPN) {
        return Err("the peer does not select the protocol `coap`".into());
    }
    Ok(())
}

fn serve(address: &str, files: &[&str]) -> Result<()> {
    let builder =
        ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions()?;
    let builder = match files.get(2) {
        Some(ca) => {
            let verifier = WebPkiClientVerifier::builder_with_provider(roots(ca)?, provider());
            builder.with_client_cert_verifier(verifier.build()?)
        }
        None => builder.with_no_client_auth(),
    };
    let key = PrivateKeyDer::from_pem_file(files[1])?;
    let mut config = builder.with_single_cert(chain(files[0])?, key)?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    let config = Arc::new(config);
    let listener = TcpListener::bind(address)?;
    let local = listener.local_addr()?;
    println!("listening on {local}");
    let note = tcp::Note::default();
    for socket in listener.incoming() {
        let (mut socket, note, config) = (socket?, note.clone(), config.clone());
        std::thread::spawn(move || {
            let run = || -> Result<()> {
                let mut tls = ServerConnection::new(config)?;
                handshake(&mut tls, &mut socket, local.port() != 5684)?;
                tcp::set_timeouts(&socket)?;
                Ok(tcp::serve(StreamOwned::new(tls, socket), &note)?)
            };
            if let Err(e) = run() {
                eprintln!("{e}");
            }
        });
    }
    Ok(())
}

fn ask(ca: &str, address: &str, method: &str, path: &str, own: &[&str]) -> Result<()> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots(ca)?);
    let mut config = match own {
        [certificate, key] => builder
            .with_client_auth_cert(chain(certificate)?, PrivateKeyDer::from_pem_file(key)?)?,
        _ => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![ALPN.to_vec()];
    let (host, port) = address.rsplit_once(':').ok_or("the address has no port")?;
    let name = ServerName::try_from(host.trim_matches(['[', ']']).to_string())?;
    let mut tls = ClientConnection::new(config.into(), name)?;
    let mut socket = TcpStream::connect(address)?;
    handshake(&mut tls, &mut socket, port != "5684")?;
    socket.set_nodelay(true)?;
    socket.set_read_timeout((method != "observe").then_some(HANDSHAKE))?;
    tcp::ask(StreamOwned::new(tls, socket), method, path)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match &args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve", address, files @ ..] if matches!(files.len(), 2 | 3) => serve(address, files),
        [ca, address, method, path, own @ ..] if matches!(own.len(), 0 | 2) => {
            ask(ca, address, method, path, own)
        }
        _ => Err("see the start of examples/tls/src/main.rs".into()),
    }
}
