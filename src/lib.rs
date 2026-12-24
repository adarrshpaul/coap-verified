//! Strict, sans-I/O CoAP (RFC 7252) for devices, servers and serverless functions.
//!
//! The crate never opens a socket or reads a clock. You pass bytes in and get bytes out.
//!
//! | Layer | Needs | Use it for |
//! |---|---|---|
//! | [`CoapPacket`], [`CoapEncoder`], [`stream`], [`BlockValue`] | `core` only | microcontrollers, custom stacks |
//! | [`Message`], [`server`] | `alloc` | stateless handlers (HTTP functions, WebSockets) |
//! | [`endpoint`] | `alloc` | UDP servers: deduplication, retransmission, block-wise bodies |
//!
//! Security (DTLS, OSCORE) is not included. See the README before you expose a server.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod block;
pub mod codec;
pub mod error;
pub mod message;
pub mod option;
pub mod stream;

#[cfg(feature = "alloc")]
pub mod endpoint;
#[cfg(feature = "alloc")]
pub mod owned;
#[cfg(feature = "alloc")]
pub mod server;

pub use block::BlockValue;
pub use codec::{CoapEncoder, CoapPacket};
pub use error::{CoapError, ParseResult};
pub use message::{Code, MessageId, Type};
pub use option::{decode_uint, encode_uint, CoapOption, OptionNumber, OptionsIter};

#[cfg(feature = "alloc")]
pub use owned::Message;

/// Compiles the Rust example in the README.
#[cfg(all(doctest, feature = "alloc"))]
#[doc = include_str!("../README.md")]
pub struct ReadmeExamples;
