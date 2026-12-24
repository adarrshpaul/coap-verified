//! Strict, sans-I/O CoAP (RFC 7252) for devices, servers and serverless functions.
//!
//! The crate never opens a socket or reads a clock. You pass bytes in and get bytes out.
//!
//! | Layer | Needs | Use it for |
//! |---|---|---|
//! | [`CoapPacket`], [`CoapEncoder`], [`stream`], [`BlockValue`] | `core` only | microcontrollers, custom stacks |
//! | [`Message`], [`server`] | `alloc` | stateless handlers (HTTP functions, WebSockets) |
//! | [`endpoint`] | `alloc` | UDP servers: deduplication, retransmission, block-wise bodies, Observe |
//! | [`client`] | `alloc` | clients: retransmission, block-wise bodies, Observe |
//! | `oscore` | feature `oscore` | end-to-end encryption (RFC 8613) |
//!
//! DTLS is not included in this crate; the gateway has it. See the README before you expose a server.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod block;
pub mod codec;
pub mod content_format;
pub mod error;
pub mod message;
pub mod option;
pub mod stream;

#[cfg(feature = "alloc")]
pub mod client;
#[cfg(feature = "alloc")]
pub mod endpoint;
#[cfg(feature = "oscore")]
pub mod oscore;
#[cfg(feature = "alloc")]
pub mod owned;
#[cfg(feature = "alloc")]
pub mod server;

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
