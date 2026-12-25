//! CoAP over TCP with the standard library only. One program for the server and the client.
//!
//! `cargo run --example tcp -- serve 127.0.0.1:5683`
//! `cargo run --example tcp -- 127.0.0.1:5683 get temperature`
//! `cargo run --example tcp -- 127.0.0.1:5683 put note < file`
//! `cargo run --example tcp -- 127.0.0.1:5683 observe note`
//!
//! TCP is plain text. For a network that you do not control, use `examples/tls`: the same code on a
//! TLS stream.

use std::error::Error;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use coap_verified::connection::{Connection, ConnectionEvent, Limits};
use coap_verified::server::{Policy, Request, Response};
use coap_verified::{Code, Message, OptionNumber as N, Type};

/// How often a connection looks if the note changed.
const TICK: Duration = Duration::from_millis(50);
/// A peer that is silent for this time gets a ping, and is gone after two of them.
const SILENCE: Duration = Duration::from_secs(60);

pub type Note = Arc<Mutex<Vec<u8>>>;

fn handle(request: &Request, note: &Note) -> Response {
    let path = request.path();
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    let mut note = note.lock().unwrap();
    match (request.method, path.as_slice()) {
        (Code::GET, ["temperature"]) => Response::content(0, b"22.3 C"),
        (Code::GET, ["note"]) => Response::content(0, &note).option(N::OBSERVE, b""),
        (Code::PUT, ["note"]) => {
            note.clone_from(&request.payload);
            Response::new(Code::CHANGED)
        }
        (Code::POST, ["echo"]) => Response::new(Code::CHANGED).payload(&request.payload),
        _ => Response::error(Code::NOT_FOUND, "no such resource"),
    }
}

/// Reads one time. `false`: the peer closed the connection.
fn read(stream: &mut impl Read, connection: &mut Connection) -> std::io::Result<bool> {
    let mut buffer = [0; 4096];
    match stream.read(&mut buffer) {
        Ok(0) => return Ok(false),
        Ok(n) => connection.receive(&buffer[..n]),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
        Err(e) => return Err(e),
    }
    Ok(true)
}

/// For the socket of a server, before [`serve`].
pub fn set_timeouts(socket: &TcpStream) -> std::io::Result<()> {
    socket.set_nodelay(true)?;
    socket.set_read_timeout(Some(TICK))?;
    // A peer that does not read cannot hold this thread.
    socket.set_write_timeout(Some(SILENCE))
}

/// `stream` can be a TCP socket or a TLS stream.
pub fn serve(mut stream: impl Read + Write, note: &Note) -> std::io::Result<()> {
    let limits = Limits {
        max_observers: 8,
        ..Limits::default()
    };
    let mut connection = Connection::new(Policy::default(), limits);
    let mut sent = note.lock().unwrap().clone();
    let (mut heard, mut asked) = (Instant::now(), false);
    loop {
        while let Some(event) = connection.event() {
            heard = Instant::now();
            asked = false;
            if let ConnectionEvent::Request(ticket, request) = event {
                connection.respond(ticket, &handle(&request, note));
            }
        }
        let current = note.lock().unwrap().clone();
        if current != sent {
            let all: Vec<_> = connection.observers().map(|(id, _)| id).collect();
            for id in all {
                connection.notify(id, &Response::content(0, &current));
            }
            sent = current;
        }
        if heard.elapsed() > SILENCE {
            if asked {
                return Ok(());
            }
            asked = true;
            heard = Instant::now();
            connection.ping(b"");
        }
        if !connection.output().is_empty() {
            stream.write_all(&connection.take_output())?;
            stream.flush()?;
            // A full output stopped the reading, so look for more messages first.
            continue;
        }
        if connection.is_finished() || !read(&mut stream, &mut connection)? {
            return Ok(());
        }
    }
}

pub fn ask(mut stream: impl Read + Write, method: &str, path: &str) -> Result<(), Box<dyn Error>> {
    let code = match method {
        "get" | "observe" => Code::GET,
        "put" => Code::PUT,
        "post" => Code::POST,
        other => return Err(format!("unknown method {other}").into()),
    };
    let mut request = Message::new(Type::Confirmable, code, 0);
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        request = request.option(N::URI_PATH, segment.as_bytes());
    }
    if method == "observe" {
        request = request.option(N::OBSERVE, b"");
    }
    if code != Code::GET {
        std::io::stdin().read_to_end(&mut request.payload)?;
    }
    let mut connection = Connection::new(Policy::default(), Limits::default());
    // The settings of the server can allow larger messages than the base value.
    stream.write_all(&connection.take_output())?;
    stream.flush()?;
    read(&mut stream, &mut connection)?;
    let mut early = connection.event();
    connection.request(request)?;
    loop {
        while let Some(event) = early.take().or_else(|| connection.event()) {
            match event {
                ConnectionEvent::Response(_, r) => {
                    eprintln!("{} {}", r.code, r.code.name().unwrap_or_default());
                    let mut out = std::io::stdout();
                    out.write_all(&r.payload)?;
                    out.flush()?;
                    if !r.options.iter().any(|(n, _)| *n == N::OBSERVE) {
                        return Ok(());
                    }
                    println!();
                }
                // This program has no resources.
                ConnectionEvent::Request(ticket, _) => {
                    let r = Response::error(Code::NOT_IMPLEMENTED, "client only");
                    connection.respond(ticket, &r);
                }
                ConnectionEvent::Pong(_) => {}
                other => return Err(format!("{other:?}").into()),
            }
        }
        stream.write_all(&connection.take_output())?;
        stream.flush()?;
        if !read(&mut stream, &mut connection)? {
            return Err("the server closed the connection".into());
        }
    }
}

/// For the socket of a client, before [`ask`].
pub fn connect(address: &str, method: &str) -> std::io::Result<TcpStream> {
    let socket = TcpStream::connect(address)?;
    socket.set_nodelay(true)?;
    if method != "observe" {
        socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    }
    Ok(socket)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match &args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve", address] => {
            let listener = TcpListener::bind(address)?;
            println!("listening on {}", listener.local_addr()?);
            let note = Note::default();
            for stream in listener.incoming() {
                let (stream, note) = (stream?, note.clone());
                std::thread::spawn(move || {
                    if let Err(e) = set_timeouts(&stream).and_then(|()| serve(stream, &note)) {
                        eprintln!("{e}");
                    }
                });
            }
            Ok(())
        }
        [address, method, path] => ask(connect(address, method)?, method, path),
        _ => Err("use: tcp serve ADDRESS, or tcp ADDRESS get|put|post|observe PATH".into()),
    }
}
