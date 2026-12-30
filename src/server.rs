//! Stateless server rules: bytes in, one request or one reply out.
//!
//! This is the layer for serverless functions. It keeps nothing between calls. The rules of
//! RFC 7252 that need no memory are applied here, so a handler sees only valid requests:
//!
//! - malformed Confirmable messages and CoAP pings get a Reset;
//! - unknown, repeated or badly sized critical options get 4.02 (Bad Option);
//! - unknown methods get 4.05 and proxy requests get 5.05;
//! - `Accept` is compared with the Content-Format of the response;
//! - large responses are cut into Block2 blocks.
//!
//! Deduplication, retransmission and Block1 uploads need memory: see [`crate::endpoint`].

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::block::BlockValue;
use crate::codec::CoapPacket;
use crate::error::{CoapError, ParseResult};
use crate::hash::etag_of;
use crate::message::{Code, MessageId, Type};
use crate::option::{decode_uint, encode_uint, OptionNumber as N};
use crate::owned::{collect, sorted, Message, OwnedOption};
use crate::stream::{encode_ws, max_encoded_len, StreamPacket};

/// Server settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Extra critical options that your handler processes, for example
    /// `If-Match` (1) or `If-None-Match` (5). Others get 4.02 (Bad Option).
    pub recognize: Vec<u16>,
    /// Block size exponent for responses that do not fit in one block (0 to 6).
    /// `None` cuts a response only if the client asks for blocks. Use `None` when the
    /// message travels in an HTTP body.
    pub block_szx: Option<u8>,
    /// This is a proxy: it also accepts requests with Proxy-Uri or Proxy-Scheme, and unknown
    /// options that are safe to forward. [`Proxy`](crate::proxy::Proxy) sets it.
    pub forward: bool,
}

impl Default for Policy {
    /// 1024-byte blocks and no extra options.
    fn default() -> Self {
        Self {
            recognize: Vec::new(),
            block_szx: Some(6),
            forward: false,
        }
    }
}

/// What to do with received bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    /// Call the handler, then send [`ReplyContext::reply`].
    Request(Request),
    /// Send these bytes. The handler is not necessary.
    Reply(Vec<u8>),
    /// Send nothing.
    Ignore,
    /// Close the connection (WebSocket only).
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Datagram { msg_type: Type, mid: u16 },
    Stream,
}

/// The parts of a request that are necessary to write its response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyContext {
    transport: Transport,
    token: Vec<u8>,
    accept: Option<u32>,
    /// Response classes that the client does not want (RFC 7967).
    pub(crate) no_response: u8,
    /// 0 to register, 1 to cancel (RFC 7641).
    pub(crate) observe: Option<u32>,
    pub(crate) block1: Option<BlockValue>,
    pub(crate) block2: Option<BlockValue>,
    /// The request went to many servers.
    pub(crate) multicast: bool,
    /// Nobody can ask for the next block of an encrypted response, so it is one message, and the
    /// outer server makes the blocks.
    #[cfg(feature = "oscore")]
    pub(crate) whole: bool,
}

/// A valid request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: Code,
    /// All options except elective options that must be ignored.
    pub options: Vec<OwnedOption>,
    pub payload: Vec<u8>,
    pub context: ReplyContext,
}

/// A response from your handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub code: Code,
    pub options: Vec<OwnedOption>,
    pub payload: Vec<u8>,
}

impl Response {
    pub fn new(code: Code) -> Self {
        Self {
            code,
            options: Vec::new(),
            payload: Vec::new(),
        }
    }

    /// 2.05 (Content) with a Content-Format.
    pub fn content(format: u16, payload: &[u8]) -> Self {
        Self::new(Code::CONTENT)
            .option_uint(N::CONTENT_FORMAT, u32::from(format))
            .payload(payload)
    }

    /// An error with a diagnostic message (RFC 7252 section 5.5.2).
    pub fn error(code: Code, diagnostic: &str) -> Self {
        Self::new(code).payload(diagnostic.as_bytes())
    }

    pub fn option(mut self, number: u16, value: &[u8]) -> Self {
        self.options.push((number, value.to_vec()));
        self
    }

    pub fn option_uint(self, number: u16, value: u32) -> Self {
        self.option(number, encode_uint(value, &mut [0; 4]))
    }

    pub fn payload(mut self, payload: &[u8]) -> Self {
        self.payload = payload.to_vec();
        self
    }

    /// True if the blocks of this response have this ETag.
    #[cfg(feature = "oscore")]
    pub(crate) fn has_tag(&self, tag: &[u8]) -> bool {
        first(&self.options, N::ETAG)
            .map_or_else(|| etag_of(&self.payload)[..] == *tag, |t| t == tag)
    }

    /// The number in an option, for example the Content-Format or Max-Age.
    pub fn uint(&self, number: u16) -> Option<u32> {
        first(&self.options, number).and_then(decode_uint)
    }
}

/// With message ID 0 and no token, for example for `oscore::Context::unprotect_response`.
impl From<Response> for Message {
    fn from(response: Response) -> Self {
        Self {
            options: response.options,
            payload: response.payload,
            ..Self::new(Type::Confirmable, response.code, 0)
        }
    }
}

impl From<Message> for Response {
    fn from(m: Message) -> Self {
        Self {
            code: m.code,
            options: m.options,
            payload: m.payload,
        }
    }
}

fn first(options: &[OwnedOption], number: u16) -> Option<&[u8]> {
    options
        .iter()
        .find(|(n, _)| *n == number)
        .map(|(_, v)| v.as_slice())
}

impl Request {
    pub fn option(&self, number: u16) -> Option<&[u8]> {
        first(&self.options, number)
    }

    pub fn option_uint(&self, number: u16) -> Option<u32> {
        self.option(number).and_then(decode_uint)
    }

    fn strings(&self, number: u16) -> Vec<String> {
        // `accept` has checked that these options are UTF-8.
        self.options
            .iter()
            .filter(|(n, _)| *n == number)
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
            .collect()
    }

    /// The Block1 option: this request is one block of an upload.
    pub fn block1(&self) -> Option<BlockValue> {
        self.context.block1
    }

    /// What all blocks of one upload have in common: the method and the options, with the Request-Tag.
    ///
    /// If your program joins blocks itself (see `Context::accept_blocks`), compare this before you add a
    /// block. Else two uploads can become one that the sender never sent. The endpoint does this for you.
    pub fn upload_key(&self) -> (Code, Vec<OwnedOption>) {
        let (_, method, options) = crate::endpoint::transfer_key(&(), self.method, &self.options);
        (method, options)
    }

    /// Decoded Uri-Path segments. A segment can contain `/`.
    pub fn path(&self) -> Vec<String> {
        self.strings(N::URI_PATH)
    }

    /// Decoded Uri-Query arguments, for example `unit=c`.
    pub fn query(&self) -> Vec<String> {
        self.strings(N::URI_QUERY)
    }

    /// The request as one datagram-format message, with no Block or No-Response options.
    /// The gateway uses this form for HTTP bodies.
    pub fn to_message(&self) -> Message {
        let (msg_type, mid) = match self.context.transport {
            Transport::Datagram { msg_type, mid } => (msg_type, mid),
            Transport::Stream => (Type::Confirmable, 0),
        };
        Message {
            msg_type,
            code: self.method,
            message_id: MessageId(mid),
            token: self.context.token.clone(),
            options: self
                .options
                .iter()
                .filter(|(n, _)| {
                    let hop = [N::BLOCK1, N::BLOCK2, N::SIZE1, N::NO_RESPONSE];
                    !hop.contains(n)
                })
                .cloned()
                .collect(),
            payload: self.payload.clone(),
        }
    }
}

impl ReplyContext {
    pub(crate) fn new(transport: Transport, token: &[u8]) -> Self {
        Self {
            transport,
            token: token.to_vec(),
            accept: None,
            no_response: 0,
            observe: None,
            block1: None,
            block2: None,
            multicast: false,
            #[cfg(feature = "oscore")]
            whole: false,
        }
    }

    /// For the request inside an encrypted one: same transport and token.
    #[cfg(feature = "oscore")]
    pub(crate) fn inner(&self) -> Self {
        Self {
            multicast: self.multicast,
            ..Self::new(self.transport, &self.token)
        }
    }

    #[cfg(feature = "oscore")]
    pub(crate) fn make_whole(&mut self) {
        self.whole = true;
        self.block2 = None;
    }

    /// The request went to many servers, so errors get no answer.
    pub fn is_multicast(&self) -> bool {
        self.multicast
    }

    /// RFC 10020 section 3.1.2: no error answers to a multicast request. The question for a
    /// proof of the address is an exception (section 6.3.1).
    pub(crate) fn is_suppressed(&self, r: &Response) -> bool {
        self.multicast && self.final_code(r).class != 2 && first(&r.options, N::ECHO).is_none()
    }

    pub fn is_confirmable(&self) -> bool {
        matches!(
            self.transport,
            Transport::Datagram {
                msg_type: Type::Confirmable,
                ..
            }
        )
    }

    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// Writes the response.
    ///
    /// `message_id` is used only for a response to a Non-confirmable request. A Confirmable
    /// request gets a piggybacked acknowledgement with its own message ID.
    ///
    /// Send nothing if the result is empty: the client asked for that (No-Response, RFC 7967).
    pub fn reply(&self, response: &Response, policy: &Policy, message_id: u16) -> Vec<u8> {
        let (msg_type, mid) = match self.transport {
            Transport::Datagram {
                msg_type: Type::Confirmable,
                mid,
            } => (Type::Acknowledgement, mid),
            _ => (Type::NonConfirmable, message_id),
        };
        self.reply_as(response, policy, msg_type, mid)
    }

    pub(crate) fn reply_as(
        &self,
        response: &Response,
        policy: &Policy,
        msg_type: Type,
        mid: u16,
    ) -> Vec<u8> {
        if self.is_suppressed(response) {
            return Vec::new();
        }
        if self.is_unwanted(self.final_code(response)) {
            return match (self.transport, msg_type) {
                (Transport::Datagram { .. }, Type::Acknowledgement) => empty(msg_type, mid),
                _ => Vec::new(),
            };
        }
        let shaped = self.shape(response, policy);
        self.write(&shaped, msg_type, mid).unwrap_or_else(|_| {
            // The handler gave an option that cannot be encoded.
            let error = Response::new(Code::INTERNAL_SERVER_ERROR);
            self.write(&error, msg_type, mid).unwrap_or_default()
        })
    }

    fn write(&self, r: &Response, msg_type: Type, mid: u16) -> ParseResult<Vec<u8>> {
        if self.transport == Transport::Stream {
            return ws_message(r.code, &self.token, &r.options, &r.payload);
        }
        let mut m = Message::new(msg_type, r.code, mid).token(&self.token);
        m.options.clone_from(&r.options);
        m.payload.clone_from(&r.payload);
        m.to_vec()
    }

    /// The code after the checks of the handler's answer. No-Response applies to this one: a
    /// client that wants only errors must see a 4.06.
    pub(crate) fn final_code(&self, r: &Response) -> Code {
        if !r.code.is_response() || Code::new(r.code.class, r.code.detail).is_none() {
            return Code::INTERNAL_SERVER_ERROR;
        }
        match (self.accept, r.code, r.uint(N::CONTENT_FORMAT)) {
            (Some(a), Code::CONTENT, Some(format)) if a != format => Code::NOT_ACCEPTABLE,
            _ => r.code,
        }
    }

    /// 2.31 is a part of a block-wise upload, not a final response.
    pub(crate) fn is_unwanted(&self, code: Code) -> bool {
        code != Code::CONTINUE
            && code.is_response()
            && self.no_response & 1 << (code.class - 1) != 0
    }

    /// Applies the Accept, Block1 and Block2 rules.
    pub(crate) fn shape(&self, response: &Response, policy: &Policy) -> Response {
        let mut r = response.clone();
        // Block options describe this hop. A handler cannot set them.
        r.options
            .retain(|(n, _)| !matches!(*n, N::BLOCK1 | N::BLOCK2));
        if self.final_code(&r) != r.code {
            r = Response::new(self.final_code(&r));
        }
        // 2.31 is about one block of the request. It has no body.
        if r.code != Code::CONTINUE {
            r = self.cut(r, policy);
        }
        if let Some(block1) = self.block1 {
            r = r.option(N::BLOCK1, block1.encode(&mut [0; 4]));
        }
        r
    }

    /// True if the first block does not hold the full response.
    pub(crate) fn is_cut(&self, response: &Response, policy: &Policy) -> bool {
        let limit = policy.block_szx.map(|s| s.min(6));
        let wanted = self.block2.map(BlockValue::szx);
        let szx = wanted.into_iter().chain(limit).min();
        response.code.class == 2 && szx.is_some_and(|s| response.payload.len() > 16 << s)
    }

    fn cut(&self, r: Response, policy: &Policy) -> Response {
        let limit = policy.block_szx.map(|s| s.min(6));
        let wanted = self.block2;
        let szx = match (wanted.map(BlockValue::szx), limit) {
            (Some(w), Some(l)) => w.min(l),
            (Some(s), None) | (None, Some(s)) => s,
            (None, None) => return r,
        };
        // Offsets use the client's block size, also if the server answers with a smaller one.
        let offset = wanted.map_or(0, BlockValue::offset);
        let size = 16usize << szx;
        if offset == 0 && r.payload.len() <= size {
            // It fits. Say so only if the client asked for blocks.
            return match (wanted, BlockValue::new(0, false, szx)) {
                (Some(_), Ok(block)) if r.code.class == 2 => {
                    r.option(N::BLOCK2, block.encode(&mut [0; 4]))
                }
                _ => r,
            };
        }
        if r.code.class != 2 && offset > 0 {
            return r;
        }
        if offset >= r.payload.len() {
            return Response::error(Code::BAD_REQUEST, "block out of range");
        }
        let end = r.payload.len().min(offset + size);
        let more = end < r.payload.len();
        let Ok(block) = BlockValue::new((offset / size) as u32, more, szx) else {
            return Response::error(Code::INTERNAL_SERVER_ERROR, "response too large");
        };
        let mut out = Response::new(r.code).payload(&r.payload[offset..end]);
        out.options = r.options;
        if first(&out.options, N::ETAG).is_none() {
            // Lets the client see that the body changed between two blocks.
            out = out.option(N::ETAG, &etag_of(&r.payload));
        }
        if offset == 0 {
            out = out.option_uint(N::SIZE2, r.payload.len() as u32);
        }
        out.option(N::BLOCK2, block.encode(&mut [0; 4]))
    }
}

/// Writes a response as a WebSocket message (RFC 8323) without its request, for a notification
/// that a different server sends later.
pub fn ws_response(token: &[u8], response: &Response) -> ParseResult<Vec<u8>> {
    ws_message(response.code, token, &response.options, &response.payload)
}

fn ws_message(
    code: Code,
    token: &[u8],
    options: &[OwnedOption],
    payload: &[u8],
) -> ParseResult<Vec<u8>> {
    let options = sorted(options);
    let mut out = vec![0; max_encoded_len(token, &options, payload)];
    let len = encode_ws(code, token, &options, payload, &mut out)?;
    out.truncate(len);
    Ok(out)
}

pub(crate) fn empty(msg_type: Type, mid: u16) -> Vec<u8> {
    let [hi, lo] = mid.to_be_bytes();
    vec![1 << 6 | (msg_type as u8) << 4, 0, hi, lo]
}

/// The settings message that each side sends first on a WebSocket (RFC 8323 section 5.3).
pub fn ws_hello() -> Vec<u8> {
    vec![0, Code::CSM.to_u8()]
}

/// Applies the stateless rules to one datagram.
pub fn accept(bytes: &[u8], policy: &Policy) -> Incoming {
    match classify(bytes, policy) {
        Incoming::Request(request) => match without_state(request) {
            Ok(request) => Incoming::Request(request),
            Err((context, response)) => refuse(&context, &response, policy),
        },
        other => other,
    }
}

/// Applies the stateless rules to one binary WebSocket message.
///
/// Send [`ws_hello`] first. An invalid message closes the connection (RFC 8323 section 5.6).
pub fn accept_ws(frame: &[u8], policy: &Policy) -> Incoming {
    let Ok(p) = StreamPacket::parse_ws(frame) else {
        let abort = ws_message(Code::ABORT, &[], &[], b"invalid message");
        return abort.map_or(Incoming::Close, Incoming::Reply);
    };
    match p.code {
        Code::PING => {
            return ws_message(Code::PONG, p.token, &[], &[])
                .map_or(Incoming::Close, Incoming::Reply)
        }
        Code::RELEASE | Code::ABORT => return Incoming::Close,
        Code::CSM => {
            // Signaling options have their own numbers. No critical one is known here.
            let unknown = p.options().flatten().any(|o| N::is_critical(o.number));
            return if unknown {
                ws_message(Code::ABORT, &[], &[], b"unknown CSM option")
                    .map_or(Incoming::Close, Incoming::Reply)
            } else {
                Incoming::Ignore
            };
        }
        c if !c.is_request() => return Incoming::Ignore,
        _ => {}
    }
    let context = ReplyContext::new(Transport::Stream, p.token);
    let options = collect(p.options());
    match check_request(p.code, options, p.payload, context, policy).and_then(without_state) {
        Ok(request) => Incoming::Request(request),
        Err((context, response)) => refuse(&context, &response, policy),
    }
}

/// A valid request, or the error response for it.
pub(crate) type Checked = Result<Request, (ReplyContext, Response)>;

/// Refuses block-wise requests that need memory of an earlier block.
pub(crate) fn without_state(request: Request) -> Checked {
    let context = &request.context;
    let upload = context.block1.is_some_and(|b| b.more() || b.num() > 0);
    // A repeated POST could change state again.
    let resume = context.block2.is_some_and(|b| b.num() > 0)
        && !request.method.can_run_again(&request.payload);
    if !upload && !resume {
        return Ok(request);
    }
    let mut context = request.context;
    context.block1 = None;
    context.block2 = None;
    let r = Response::error(Code::BAD_OPTION, "block-wise needs a stateful endpoint");
    Err((context, r))
}

/// An error reply. A Non-confirmable request gets none, because the message ID of the
/// reply is the caller's to choose and RFC 7252 lets the server stay silent.
fn refuse(context: &ReplyContext, response: &Response, policy: &Policy) -> Incoming {
    match context.transport {
        Transport::Datagram {
            msg_type: Type::NonConfirmable,
            ..
        } => Incoming::Ignore,
        _ => match context.reply(response, policy, 0) {
            bytes if bytes.is_empty() => Incoming::Ignore,
            bytes => Incoming::Reply(bytes),
        },
    }
}

/// All stateless checks except those for block-wise state.
pub(crate) fn classify(bytes: &[u8], policy: &Policy) -> Incoming {
    let p = match CoapPacket::parse(bytes) {
        Ok(p) => p,
        // Unknown versions are ignored silently (section 3). Other bad CONs get a Reset.
        Err(CoapError::InvalidVersion(_)) => return Incoming::Ignore,
        Err(_) => {
            return match bytes {
                [first, _, hi, lo, ..] if first >> 4 & 3 == Type::Confirmable as u8 => {
                    Incoming::Reply(empty(Type::Reset, u16::from_be_bytes([*hi, *lo])))
                }
                _ => Incoming::Ignore,
            }
        }
    };
    let mid = p.message_id.0;
    match (p.msg_type, p.code.is_request()) {
        (msg_type @ (Type::Confirmable | Type::NonConfirmable), true) => {
            let context = ReplyContext::new(Transport::Datagram { msg_type, mid }, p.token);
            match check_request(p.code, collect(p.options()), p.payload, context, policy) {
                Ok(request) => Incoming::Request(request),
                Err((context, response)) => refuse(&context, &response, policy),
            }
        }
        // A ping, a reserved code, or a response that nobody waits for.
        (Type::Confirmable, false) => Incoming::Reply(empty(Type::Reset, mid)),
        _ => Incoming::Ignore,
    }
}

pub(crate) fn is_known_critical(number: u16, policy: &Policy) -> bool {
    matches!(
        number,
        N::URI_HOST | N::URI_PORT | N::URI_PATH | N::URI_QUERY | N::ACCEPT | N::BLOCK1 | N::BLOCK2
    ) || policy.recognize.contains(&number)
}

pub(crate) fn check_request(
    method: Code,
    options: Vec<OwnedOption>,
    payload: &[u8],
    mut context: ReplyContext,
    policy: &Policy,
) -> Checked {
    context.no_response = first(&options, N::NO_RESPONSE)
        .filter(|v| v.len() < 2)
        .and_then(|v| v.first().copied())
        .unwrap_or(0);
    let refused = context.clone();
    let fail = |code, text: &str| Err((refused, Response::error(code, text)));

    let proxy = |n: u16| matches!(n, N::PROXY_URI | N::PROXY_SCHEME);
    if !policy.forward && options.iter().any(|(n, _)| proxy(*n)) {
        return fail(Code::PROXYING_NOT_SUPPORTED, "no proxy here");
    }
    // RFC 8768 section 3. All other elective options with a bad length are ignored.
    if first(&options, N::HOP_LIMIT).is_some_and(|v| v.len() != 1 || v[0] == 0) {
        return fail(Code::BAD_REQUEST, "invalid Hop-Limit");
    }
    let mut kept: Vec<OwnedOption> = Vec::with_capacity(options.len());
    for (number, value) in options {
        // Sections 5.4.3 and 5.4.5: a bad length or an extra occurrence makes an
        // option the same as an unknown option.
        let size_ok =
            N::length_range(number).is_none_or(|(min, max)| (min..=max).contains(&value.len()));
        let extra = !N::is_repeatable(number)
            && N::length_range(number).is_some()
            && kept.last().is_some_and(|(n, _)| *n == number);
        let known = !N::is_critical(number) || is_known_critical(number, policy);
        let passes = !N::is_unsafe(number) || proxy(number);
        let known = known || policy.forward && passes;
        // RFC 7252 section 5.7.1: a proxy must not drop an unsafe option that it does not know.
        if policy.forward && N::is_unsafe(number) && N::length_range(number).is_none() {
            return fail(Code::BAD_OPTION, "unsafe option not accepted");
        }
        if known && size_ok && !extra {
            kept.push((number, value));
        } else if N::is_critical(number) {
            return fail(Code::BAD_OPTION, "critical option not accepted");
        }
    }
    let text_ok = kept
        .iter()
        .filter(|(n, _)| matches!(*n, N::URI_HOST | N::URI_PATH | N::URI_QUERY))
        .all(|(_, v)| core::str::from_utf8(v).is_ok());
    if !text_ok {
        return fail(Code::BAD_REQUEST, "URI option is not UTF-8");
    }
    // RFC 7252 section 5.10.1. A handler that uses the path for a file must never see them.
    let dots = |(n, v): &OwnedOption| *n == N::URI_PATH && matches!(&v[..], b"." | b"..");
    if kept.iter().any(dots) {
        return fail(Code::BAD_REQUEST, "path has a dot segment");
    }
    if method.detail > Code::IPATCH.detail {
        return fail(Code::METHOD_NOT_ALLOWED, "unknown method");
    }
    let block = |number| first(&kept, number).map(BlockValue::decode).transpose();
    let (Ok(block1), Ok(block2)) = (block(N::BLOCK1), block(N::BLOCK2)) else {
        return fail(Code::BAD_REQUEST, "invalid block option");
    };
    context.accept = first(&kept, N::ACCEPT).and_then(decode_uint);
    context.observe = first(&kept, N::OBSERVE).and_then(decode_uint);
    context.block1 = block1;
    context.block2 = block2;
    Ok(Request {
        method,
        options: kept,
        payload: if method.has_payload() {
            payload.to_vec()
        } else {
            Vec::new()
        },
        context,
    })
}
