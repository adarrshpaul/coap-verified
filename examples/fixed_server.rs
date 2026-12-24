//! The heap-free server on a UDP socket. A microcontroller uses the same `FixedServer`, with
//! its own network driver and random number generator.
//!
//! `cargo run --example fixed_server -- 127.0.0.1:5683`

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::UdpSocket;
use std::time::Instant;

use coap_verified::fixed::{FixedServer, Reply, Request};
use coap_verified::Code;

fn handle(request: &Request, reply: &mut Reply) {
    if request.path_is(&["temperature"]) && request.method() == Code::GET {
        reply.content(0, b"22.3 C");
    } else if request.path_is(&["large"]) && request.method() == Code::GET {
        reply.content(42, &[0xff; 5000]);
    } else if request.path_is(&["slow"]) && request.method() == Code::GET {
        std::thread::sleep(std::time::Duration::from_millis(100));
        reply.content(0, b"done");
    } else if request.path_is(&["echo"]) && request.method() == Code::POST {
        reply.code = Code::CHANGED;
        reply.write(request.payload());
    } else {
        reply.code = Code::NOT_FOUND;
        reply.write(b"no such resource");
    }
}

fn main() -> std::io::Result<()> {
    let address = std::env::args().nth(1).unwrap_or("127.0.0.1:5683".into());
    let socket = UdpSocket::bind(address)?;
    println!("listening on {}", socket.local_addr()?);
    let start = Instant::now();
    let random = || u128::from(RandomState::new().build_hasher().finish());
    let mut server = FixedServer::<_, 256, 1152, 4, 8192, 4>::new(random() << 64 | random());
    println!("memory: {} bytes", std::mem::size_of_val(&server));
    let (mut buf, mut out) = ([0; 2048], [0; 1152]);
    loop {
        let (len, peer) = socket.recv_from(&mut buf)?;
        let now = start.elapsed().as_millis() as u64;
        let len = server.receive(peer, &buf[..len], now, handle, &mut out);
        if len > 0 {
            socket.send_to(&out[..len], peer)?;
        }
    }
}
