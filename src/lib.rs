//! Strict, sans-I/O CoAP (RFC 7252) for devices, servers and serverless functions.
//!
//! The crate never opens a socket or reads a clock. You pass bytes in and get bytes out.
//!
//! | Layer | Needs | Use it for |
//! |---|---|---|
//! | [`CoapPacket`], [`CoapEncoder`], [`stream`], [`BlockValue`] | `core` only | microcontrollers, custom stacks |
//! | [`fixed`] | `core` only | a complete UDP server without a heap, for microcontrollers |
//! | [`route`] | `core` only | load balancers: find the server that has the state of a device |
//! | [`link`] | `core` only | lists of resources: read, write and filter them (RFC 6690) |
//! | [`http`] | `core` only | proxies between HTTP and CoAP: status codes, methods, media types (RFC 8075) |
//! | [`Message`], [`server`] | `alloc` | stateless handlers (HTTP functions, WebSockets) |
//! | [`endpoint`] | `alloc` | UDP servers: deduplication, retransmission, block-wise bodies, Observe |
//! | [`client`] | `alloc` | clients: retransmission, block-wise bodies, Observe |
//! | [`connection`] | `alloc` | CoAP over TCP and TLS, client and server (RFC 8323) |
//! | [`qblock`] | `alloc` | fast block-wise transfers for networks that lose packets (RFC 9177) |
//! | [`proxy`] | `alloc` | loop protection for proxies (RFC 8768) |
//! | `oscore` | feature `oscore` | end-to-end encryption (RFC 8613) |
//! | `edhoc` | feature `edhoc` | key exchange for OSCORE (RFC 9528, RFC 9668) |
//! | `group` | feature `group` | multicast requests with Group OSCORE (RFC 10020, RFC 10021) |
//!
//! DTLS is not included in this crate; the gateway has it. See the README before you expose a server.
#![no_std]
#![forbid(unsafe_code)]
// A message from the network must never stop the program.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::allow_attributes,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod block;
pub mod codec;
pub mod content_format;
pub mod error;
pub mod fixed;
mod hash;
pub mod http;
pub mod link;
pub mod message;
pub mod option;
pub mod route;
pub mod stream;

#[cfg(feature = "oscore")]
pub mod ace;
#[cfg(feature = "alloc")]
mod cache;
#[cfg(feature = "alloc")]
pub mod cbor;
#[cfg(feature = "alloc")]
pub mod client;
#[cfg(feature = "alloc")]
pub mod connection;
#[cfg(feature = "alloc")]
pub mod dns;
#[cfg(feature = "dtls")]
pub mod dtls;
#[cfg(feature = "edhoc")]
pub mod edhoc;
#[cfg(feature = "alloc")]
pub mod endpoint;
#[cfg(feature = "group")]
pub mod group;
#[cfg(feature = "alloc")]
#[doc(hidden)]
pub mod hello;
#[cfg(feature = "alloc")]
mod json;
#[cfg(feature = "alloc")]
pub mod multipart;
#[cfg(feature = "oscore")]
pub mod oscore;
#[cfg(feature = "alloc")]
pub mod owned;
#[cfg(feature = "alloc")]
pub mod problem;
#[cfg(feature = "alloc")]
pub mod proxy;
#[cfg(feature = "alloc")]
pub mod qblock;
#[cfg(feature = "alloc")]
pub mod rd;
#[cfg(feature = "oscore")]
pub mod renew;
#[cfg(feature = "alloc")]
pub mod senml;
#[cfg(feature = "alloc")]
pub mod server;
#[cfg(feature = "oscore")]
pub mod stateless;
#[cfg(feature = "alloc")]
pub mod uri;

#[cfg(kani)]
mod proofs;

pub use block::BlockValue;
pub use codec::{CoapEncoder, CoapPacket};
pub use error::{CoapError, ParseResult};
pub use message::{Code, MessageId, Type};
pub use option::{decode_uint, encode_uint, CoapOption, OptionNumber, OptionsIter};
pub use stream::StreamPacket;

#[cfg(feature = "alloc")]
pub use owned::Message;

/// Compiles the Rust example in the README.
#[cfg(all(doctest, feature = "alloc"))]
#[doc = include_str!("../README.md")]
pub struct ReadmeExamples;
