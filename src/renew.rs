//! New OSCORE keys after each restart, for devices without permanent memory (RFC 8613 Appendix
//! B.2).
//!
//! [`Context`] must save a counter, or two messages could get the same nonce. A device that cannot
//! save uses this module: the two sides have one secret forever, and random numbers from both
//! make new keys at each start. It costs one more round trip after a restart of either side.
//!
//! ```
//! use coap_verified::renew::{Answer, Client, Keys, Server};
//! use coap_verified::server::{accept, Incoming, Policy, Request, Response};
//! use coap_verified::{Code, Message, OptionNumber as N, Type};
//!
//! let policy = Policy { recognize: vec![N::OSCORE], ..Policy::default() };
//! let received = |m: &Message| -> Request {
//!     let Incoming::Request(r) = accept(&m.to_vec().unwrap(), &policy) else { panic!() };
//!     r
//! };
//! // Use real random numbers. Each one must be new.
//! let mut client = Client::new(Keys::new(&[7; 16], b"", b"c", b"s"), [1; 8]).unwrap();
//! let mut server = Server::new(Keys::new(&[7; 16], b"", b"s", b"c"), [2; 32]).unwrap();
//!
//! let get = Message::new(Type::Confirmable, Code::GET, 1);
//! let (sent, mut binding) = client.protect_request(&get).unwrap();
//! // The server does not know if this request is new, so it does not run it.
//! let challenge = server.open(&received(&sent), &policy, [3; 8]).unwrap_err();
//! let r = client.unprotect_response(&mut binding, &challenge.into(), [4; 8]).unwrap();
//! assert_eq!(r, Answer::SendAgain);
//!
//! let (sent, mut binding) = client.protect_request(&get).unwrap();
//! let (inner, mut bound) = server.open(&received(&sent), &policy, [5; 8]).unwrap();
//! assert_eq!(inner.method, Code::GET);
//! let r = server.seal(&mut bound, &Response::content(0, b"22")).unwrap();
//! let Answer::Response(r) = client.unprotect_response(&mut binding, &r.into(), [6; 8]).unwrap()
//!     else { panic!() };
//! assert_eq!(r.payload, b"22");
//! ```
//!
//! This has no forward secrecy: who learns the secret can read old messages.
//! [`edhoc`](crate::edhoc) has it. The other side must also use Appendix B.2.

use alloc::boxed::Box;
use alloc::vec::Vec;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::cbor::Value;
use crate::hash::same_secret;
use crate::message::Code;
use crate::option::OptionNumber as N;
use crate::oscore::{refusal, Algorithm, Binding as Inner, Context, Header, OscoreError};
use crate::owned::{Message, OwnedOption};
use crate::server::{Policy, Request, Response};

/// Random part and proof of the server's number R2.
const RANDOM: usize = 8;
/// More than this is not from an honest device.
const MAX_ID: usize = 64;

/// What both sides have from the start. Each has the IDs in opposite order.
pub struct Keys {
    algorithm: Algorithm,
    secret: Zeroizing<Vec<u8>>,
    salt: Vec<u8>,
    sender_id: Vec<u8>,
    recipient_id: Vec<u8>,
}

impl Keys {
    /// `secret` must be random, 16 bytes or more, and different for each device.
    pub fn new(secret: &[u8], salt: &[u8], sender_id: &[u8], recipient_id: &[u8]) -> Self {
        Self {
            algorithm: Algorithm::default(),
            secret: Zeroizing::new(secret.to_vec()),
            salt: salt.to_vec(),
            sender_id: sender_id.to_vec(),
            recipient_id: recipient_id.to_vec(),
        }
    }

    /// A different encryption algorithm. The other side must use the same one.
    pub fn algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    fn context(&self, id: &[u8]) -> Result<Context, OscoreError> {
        let (sender, recipient) = (&self.sender_id, &self.recipient_id);
        Context::with_algorithm(
            self.algorithm,
            &self.secret,
            &self.salt,
            sender,
            recipient,
            Some(id),
        )
    }
}

impl core::fmt::Debug for Keys {
    /// Does not show the secret.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keys")
            .field("sender_id", &self.sender_id)
            .finish_non_exhaustive()
    }
}

/// Connects a response to its request, and to the keys of that time.
#[derive(Debug)]
pub struct Binding {
    inner: Inner,
    generation: u64,
}

/// The result of [`Client::unprotect_response`].
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Response(Message),
    /// The server did not run the request. There are new keys now: protect the same request again
    /// and send it. Stop if this comes more than a few times for one request.
    SendAgain,
}

/// The side that sends requests.
#[derive(Debug)]
pub struct Client {
    keys: Keys,
    id: Vec<u8>,
    context: Context,
    /// For answers to requests that went out before the newest keys.
    previous: Option<Box<(Vec<u8>, Context)>>,
    generation: u64,
}

impl Client {
    /// `random` must be new for each start.
    pub fn new(keys: Keys, random: [u8; 8]) -> Result<Self, OscoreError> {
        Ok(Self {
            context: keys.context(&random)?,
            id: random.to_vec(),
            keys,
            previous: None,
            generation: 0,
        })
    }

    pub fn protect_request(
        &mut self,
        request: &Message,
    ) -> Result<(Message, Binding), OscoreError> {
        let (mut message, inner) = self.context.protect_request(request)?;
        set_kid_context(&mut message.options, Some(&wrap(&self.id)));
        let generation = self.generation;
        Ok((message, Binding { inner, generation }))
    }

    /// `random` must be a new number each time. A response to a request from before the last two
    /// keys fails with [`OscoreError::UnknownContext`]. Start observations again after new keys.
    pub fn unprotect_response(
        &mut self,
        binding: &mut Binding,
        response: &Message,
        random: [u8; 8],
    ) -> Result<Answer, OscoreError> {
        let newest = binding.generation == self.generation;
        let (id, context) = match self.previous.as_deref_mut() {
            _ if newest => (&self.id, &mut self.context),
            Some((id, context)) if binding.generation + 1 == self.generation => (&*id, context),
            _ => return Err(OscoreError::UnknownContext),
        };
        let given = kid_context(&response.options).filter(|c| c != id);
        let r2 = given.as_deref().and_then(unwrap);
        let Some(r2) = r2.filter(|r2| r2 != id) else {
            let inner = &mut binding.inner;
            return Ok(Answer::Response(
                context.unprotect_response(inner, response)?,
            ));
        };
        if !(RANDOM..=MAX_ID - RANDOM).contains(&r2.len()) {
            return Err(OscoreError::InvalidId);
        }
        // Only the server can encrypt with the keys of R2 and our own number.
        let mut second = self.keys.context(&[&r2[..], id].concat())?;
        let option = response.options.iter().find(|(n, _)| *n == N::OSCORE);
        let header = option.and_then(|(_, value)| Header::parse(value));
        if header.is_some_and(|h| h.piv.is_empty()) {
            // "The AEAD nonce from the request" (section 8.3), so with the IV of that time.
            second.use_nonces_of(context);
        }
        let inner = second.unprotect_response(&mut binding.inner, response)?;
        if inner.code != Code::UNAUTHORIZED {
            return Err(OscoreError::InvalidContent);
        }
        // Several requests can go out before the first answer. The first one made the new keys.
        if newest {
            let id = [&r2[..], &random].concat();
            let context = self.keys.context(&id)?;
            let context = core::mem::replace(&mut self.context, context);
            self.previous = Some(Box::new((core::mem::replace(&mut self.id, id), context)));
            self.generation += 1;
        }
        Ok(Answer::SendAgain)
    }
}

/// The side that answers requests of one device.
///
/// It keeps nothing for a request that is not from the device, or that is a repetition.
#[derive(Debug)]
pub struct Server {
    keys: Keys,
    /// Proves that a number R2 is ours. It changes when a device used one.
    proof: Zeroizing<[u8; 32]>,
    current: Option<(Vec<u8>, Context)>,
    generation: u64,
}

impl Server {
    /// `random` must be new for each start.
    pub fn new(keys: Keys, random: [u8; 32]) -> Result<Self, OscoreError> {
        // Find wrong IDs now and not at the first request.
        keys.context(&[])?;
        Ok(Self {
            keys,
            proof: Zeroizing::new(random),
            current: None,
            generation: 0,
        })
    }

    /// True if the request names this device. Use it to select one of many.
    pub fn matches(&self, oscore_option: &[u8]) -> bool {
        Header::parse(oscore_option).is_some_and(|h| h.kid == Some(&self.keys.recipient_id[..]))
    }

    /// Decrypts a request. On an error, send the response in `Err` as it is.
    ///
    /// `random` must be a new number each time.
    pub fn open(
        &mut self,
        request: &Request,
        policy: &Policy,
        random: [u8; 8],
    ) -> Result<(Request, Binding), Response> {
        let option = request.option(N::OSCORE).unwrap_or_default();
        let unknown = || refusal(OscoreError::UnknownContext);
        if !self.matches(option) {
            return Err(unknown());
        }
        let given = kid_context(&request.options);
        let id = given.as_deref().and_then(unwrap);
        let mut plain = request.clone();
        set_kid_context(&mut plain.options, None);

        if let Some((current, context)) = &mut self.current {
            // The device can also leave it out, or send it without the CBOR head.
            let same = |c: &Option<Vec<u8>>| c.as_ref() == Some(current);
            if given.is_none() || same(&given) || same(&id) {
                return bound_to(context.open(&plain, policy), self.generation);
            }
        }
        let id = id
            .filter(|id| (1..=MAX_ID).contains(&id.len()))
            .ok_or_else(unknown)?;
        let mut context = self.keys.context(&id).map_err(refusal)?;
        let fresh = context.state();
        let result = context.open(&plain, policy);
        if context.state() == fresh {
            // Not from the device.
            return Err(result.err().unwrap_or_else(unknown));
        }
        let ours = id.split_first_chunk::<RANDOM>().is_some_and(|(s2, rest)| {
            rest.len() > RANDOM && same_secret(&rest[..RANDOM], &self.prove(s2))
        });
        if ours {
            // Nobody can use this R2 again, so a recorded request has no effect later.
            let next = mac(&self.proof, b"next");
            self.proof = Zeroizing::new(next);
            self.current = Some((id, context));
            self.generation += 1;
            return bound_to(result, self.generation);
        }
        // The request can be a repetition: do not run it.
        let r2 = [random, self.prove(&random)].concat();
        let mut second = self
            .keys
            .context(&[&r2[..], &id].concat())
            .map_err(refusal)?;
        // The response has its own number, so its nonce does not depend on the IV of the request.
        let mut bound = Inner::of_request(option).ok_or_else(unknown)?;
        let mut response = second.seal(&mut bound, &Response::new(Code::UNAUTHORIZED));
        set_kid_context(&mut response.options, Some(&wrap(&r2)));
        Err(response)
    }

    /// Encrypts a response or a notification. `None`: the device has new keys since this request.
    /// It cannot read the response any more, so do not send one and forget the binding.
    pub fn seal(&mut self, binding: &mut Binding, response: &Response) -> Option<Response> {
        let (_, context) = self.current.as_mut()?;
        (binding.generation == self.generation).then(|| context.seal(&mut binding.inner, response))
    }

    fn prove(&self, s2: &[u8; RANDOM]) -> [u8; RANDOM] {
        let mut proof = [0; RANDOM];
        proof.copy_from_slice(&mac(&self.proof, s2)[..RANDOM]);
        proof
    }
}

fn bound_to(
    result: Result<(Request, Inner), Response>,
    generation: u64,
) -> Result<(Request, Binding), Response> {
    result.map(|(request, inner)| (request, Binding { inner, generation }))
}

/// HMAC-SHA-256: the first step of HKDF is exactly this.
fn mac(key: &[u8; 32], text: &[u8]) -> [u8; 32] {
    Hkdf::<Sha256>::extract(Some(key), text).0.into()
}

fn wrap(id: &[u8]) -> Vec<u8> {
    Value::from(id).to_vec()
}

fn unwrap(context: &[u8]) -> Option<Vec<u8>> {
    match Value::parse(context) {
        Ok(Value::Bytes(id)) => Some(id),
        _ => None,
    }
}

fn kid_context(options: &[OwnedOption]) -> Option<Vec<u8>> {
    let (_, value) = options.iter().find(|(n, _)| *n == N::OSCORE)?;
    Some(Header::parse(value)?.kid_context?.to_vec())
}

/// The field is not part of what OSCORE authenticates (section 5.4). A wrong value only selects
/// wrong keys.
fn set_kid_context(options: &mut [OwnedOption], context: Option<&[u8]>) {
    for (_, value) in options.iter_mut().filter(|(n, _)| *n == N::OSCORE) {
        let new = Header::parse(value).map(|h| {
            Header {
                kid_context: context,
                ..h
            }
            .encode()
        });
        if let Some(new) = new {
            *value = new;
        }
    }
}
