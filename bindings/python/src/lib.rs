//! Small native interface. The Python package gives it a friendly shape.

mod values;

use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId, ObserverId};
use coap_verified::oscore::{self, Context, State};
use coap_verified::route::{routing_key, RouteKey};
use coap_verified::server::{self, Incoming, Policy, Request, Response};
use coap_verified::{Code, Message, MessageId, OptionNumber, Type};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

type Options = Vec<(u16, Vec<u8>)>;
type PyOptions<'py> = Vec<(u16, Bound<'py, PyBytes>)>;
/// Method, path, query, options, payload.
type PyRequest<'py> = (
    u8,
    Vec<String>,
    Vec<String>,
    PyOptions<'py>,
    Bound<'py, PyBytes>,
);
/// (kind, bytes, request, id, token)
type Received<'py> = (
    &'static str,
    Option<Bound<'py, PyBytes>>,
    Option<PyRequest<'py>>,
    u64,
    Option<Bound<'py, PyBytes>>,
);
type Decision<'py> = (
    &'static str,
    Option<Bound<'py, PyBytes>>,
    Option<PyRequest<'py>>,
);
type Decoded<'py> = (
    u8,
    u8,
    u16,
    Bound<'py, PyBytes>,
    PyOptions<'py>,
    Bound<'py, PyBytes>,
);
type Peer = (String, u16);

fn options_to_py<'py>(py: Python<'py>, options: &Options) -> PyOptions<'py> {
    options
        .iter()
        .map(|(n, v)| (*n, PyBytes::new(py, v)))
        .collect()
}

fn request_to_py<'py>(py: Python<'py>, r: &Request) -> PyRequest<'py> {
    (
        r.method.detail,
        r.path(),
        r.query(),
        options_to_py(py, &r.options),
        PyBytes::new(py, &r.payload),
    )
}

fn policy(http: bool, recognize: Vec<u16>) -> Policy {
    Policy {
        recognize,
        block_szx: (!http).then_some(6),
        ..Policy::default()
    }
}

/// Stateless rules. Returns (kind, bytes, request).
#[pyfunction]
fn accept<'py>(py: Python<'py>, data: &[u8], http: bool, recognize: Vec<u16>) -> Decision<'py> {
    match server::accept(data, &policy(http, recognize)) {
        Incoming::Request(r) => ("request", None, Some(request_to_py(py, &r))),
        Incoming::Reply(b) => ("reply", Some(PyBytes::new(py, &b)), None),
        Incoming::Ignore | Incoming::Close => ("ignore", None, None),
    }
}

/// Writes the response to `request`, which must be the bytes that `accept` got.
#[pyfunction]
#[expect(clippy::too_many_arguments, reason = "each one is a separate input")]
fn respond<'py>(
    py: Python<'py>,
    request: &[u8],
    http: bool,
    recognize: Vec<u16>,
    code: u8,
    options: Options,
    payload: Vec<u8>,
    message_id: u16,
) -> PyResult<Bound<'py, PyBytes>> {
    let policy = policy(http, recognize);
    let response = Response {
        code: Code::from_u8(code),
        options,
        payload,
    };
    match server::accept(request, &policy) {
        Incoming::Request(r) => Ok(PyBytes::new(
            py,
            &r.context.reply(&response, &policy, message_id),
        )),
        _ => Err(PyValueError::new_err("not a request")),
    }
}

fn error(e: coap_verified::CoapError) -> PyErr {
    PyValueError::new_err(e.to_string())
}

#[pyfunction]
fn encode<'py>(
    py: Python<'py>,
    msg_type: u8,
    code: u8,
    message_id: u16,
    token: Vec<u8>,
    options: Options,
    payload: Vec<u8>,
) -> PyResult<Bound<'py, PyBytes>> {
    let message = Message {
        msg_type: Type::from_u8(msg_type)
            .ok_or_else(|| PyValueError::new_err("type must be 0 to 3"))?,
        code: Code::from_u8(code),
        message_id: MessageId(message_id),
        token,
        options,
        payload,
    };
    Ok(PyBytes::new(py, &message.to_vec().map_err(error)?))
}

/// Returns (type, code, message_id, token, options, payload).
#[pyfunction]
fn decode<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Decoded<'py>> {
    let m = Message::parse(data).map_err(error)?;
    Ok((
        m.msg_type as u8,
        m.code.to_u8(),
        m.message_id.0,
        PyBytes::new(py, &m.token),
        options_to_py(py, &m.options),
        PyBytes::new(py, &m.payload),
    ))
}

/// Stateful UDP rules. A peer is (host, port), or with DTLS (number of the session + space + name of
/// the device, 0). All peers of one host or one device are one client if the memory is full.
#[pyclass]
struct UdpEndpoint(Endpoint<Peer>);

#[pymethods]
impl UdpEndpoint {
    #[new]
    fn new(secret: u128, recognize: Vec<u16>, max_body: usize, verify_addresses: bool) -> Self {
        let config = Config {
            policy: policy(false, recognize),
            max_body,
            max_observers: 10_000,
            verify_addresses,
            ..Config::default()
        };
        let mut endpoint = Endpoint::new(config, secret);
        endpoint.set_owner(|peer: &Peer| match peer.0.split_once(' ') {
            Some((_, name)) if !name.is_empty() => (coap_verified_shared::owner(name), 0),
            Some(_) => peer.clone(),
            None => (coap_verified_shared::owner(&peer.0), 0),
        });
        Self(endpoint)
    }

    /// The peer proved its address with a DTLS handshake.
    fn trust(&mut self, peer: Peer, now: u64) {
        self.0.trust(peer, now);
    }

    /// The peer has a new address.
    fn distrust(&mut self, peer: Peer) {
        self.0.distrust(&peer);
    }

    /// The peer is gone: ends its observations.
    fn end_peer(&mut self, peer: Peer) {
        self.0.end_peer(&peer);
    }

    /// Returns (kind, bytes, request, id, token).
    fn receive<'py>(
        &mut self,
        py: Python<'py>,
        peer: Peer,
        data: &[u8],
        now: u64,
    ) -> Received<'py> {
        match self.0.receive(peer, data, now) {
            Event::None => ("ignore", None, None, 0, None),
            Event::Send(b) => ("reply", Some(PyBytes::new(py, &b)), None, 0, None),
            Event::Request(id, r) => {
                let token = PyBytes::new(py, r.context.token());
                let request = request_to_py(py, &r);
                ("request", None, Some(request), id.0, Some(token))
            }
        }
    }

    /// Returns (peer, bytes), or None if the request expired.
    fn complete<'py>(
        &mut self,
        py: Python<'py>,
        id: u64,
        code: u8,
        options: Options,
        payload: Vec<u8>,
        now: u64,
    ) -> Option<(Peer, Bound<'py, PyBytes>)> {
        let response = Response {
            code: Code::from_u8(code),
            options,
            payload,
        };
        let (peer, b) = self.0.complete(ExchangeId(id), &response, now)?;
        Some((peer, PyBytes::new(py, &b)))
    }

    /// Returns the (id, request, peer, token) of each open observation.
    fn observers<'py>(
        &self,
        py: Python<'py>,
    ) -> Vec<(u64, PyRequest<'py>, Peer, Bound<'py, PyBytes>)> {
        let open = self.0.observers();
        open.map(|(id, peer, r)| {
            let token = PyBytes::new(py, r.context.token());
            (id.0, request_to_py(py, r), peer.clone(), token)
        })
        .collect()
    }

    /// Returns (peer, bytes), or None if there is nothing to send now.
    fn notify<'py>(
        &mut self,
        py: Python<'py>,
        id: u64,
        code: u8,
        options: Options,
        payload: Vec<u8>,
        now: u64,
    ) -> Option<(Peer, Bound<'py, PyBytes>)> {
        let response = Response {
            code: Code::from_u8(code),
            options,
            payload,
        };
        let (peer, b) = self.0.notify(ObserverId(id), &response, now)?;
        Some((peer, PyBytes::new(py, &b)))
    }

    fn next_deadline(&self) -> Option<u64> {
        self.0.next_deadline()
    }

    fn poll<'py>(&mut self, py: Python<'py>, now: u64) -> Vec<(Peer, Bound<'py, PyBytes>)> {
        let sent = self.0.poll(now);
        sent.into_iter()
            .map(|(peer, b)| (peer, PyBytes::new(py, &b)))
            .collect()
    }
}

type PyResponse<'py> = (u8, PyOptions<'py>, Bound<'py, PyBytes>);
/// Block number, more blocks follow, block size.
type Block = (u32, bool, usize);
/// New state, request, block, number of the request, binding, refusal.
type Opened<'py> = (
    Option<Bound<'py, PyBytes>>,
    Option<PyRequest<'py>>,
    Option<Block>,
    Option<Bound<'py, PyBytes>>,
    Option<OscoreBinding>,
    Option<PyResponse<'py>>,
);

fn response_to_py<'py>(py: Python<'py>, r: &Response) -> PyResponse<'py> {
    (
        r.code.to_u8(),
        options_to_py(py, &r.options),
        PyBytes::new(py, &r.payload),
    )
}

fn oscore_error(e: oscore::OscoreError) -> PyErr {
    PyValueError::new_err(e.to_string())
}

/// The key ID and the ID context of an encrypted request.
#[pyfunction]
fn sender_of<'py>(
    py: Python<'py>,
    options: Options,
) -> Option<(Bound<'py, PyBytes>, Option<Bound<'py, PyBytes>>)> {
    let mut m = Message::new(Type::Confirmable, Code::POST, 0);
    m.options = options;
    m.options.retain(|(n, _)| *n == OptionNumber::OSCORE);
    let bytes = m.to_vec().ok()?;
    match routing_key(&bytes, 0)? {
        RouteKey::Oscore { kid, kid_context } => Some((
            PyBytes::new(py, kid),
            kid_context.map(|c| PyBytes::new(py, c)),
        )),
        _ => None,
    }
}

/// Connects a response to its request.
#[pyclass]
struct OscoreBinding(oscore::Binding);

#[pymethods]
impl OscoreBinding {
    /// The response is one encrypted message, also if it is large.
    fn one_message(&mut self) {
        self.0.one_message();
    }
}

/// OSCORE keys of one device, for servers that share the state in a store.
#[pyclass]
struct OscoreKeys(Context);

fn state_from(bytes: &[u8]) -> PyResult<State> {
    bytes
        .try_into()
        .ok()
        .and_then(State::from_bytes)
        .ok_or_else(|| PyValueError::new_err("the stored state is damaged"))
}

/// Our own message with these parts, checked like a received one.
fn request_from(
    method: u8,
    options: Options,
    payload: Vec<u8>,
    recognize: Vec<u16>,
) -> PyResult<Request> {
    let mut m = Message::new(Type::Confirmable, Code::from_u8(method), 0);
    m.options = options;
    m.payload = payload;
    match server::accept(&m.to_vec().map_err(error)?, &policy(true, recognize)) {
        Incoming::Request(r) => Ok(r),
        _ => Err(PyValueError::new_err("not a request")),
    }
}

#[pymethods]
impl OscoreKeys {
    #[new]
    #[pyo3(signature = (secret, salt, server_id, device_id, id_context, algorithm=None))]
    fn new(
        secret: &[u8],
        salt: &[u8],
        server_id: &[u8],
        device_id: &[u8],
        id_context: Option<Vec<u8>>,
        algorithm: Option<&str>,
    ) -> PyResult<Self> {
        if secret.len() < 16 {
            return Err(PyValueError::new_err(
                "the master secret needs 16 random bytes",
            ));
        }
        let algorithm = coap_verified_shared::algorithm(algorithm)
            .map_err(|e| PyValueError::new_err(e.text))?;
        let context = id_context.as_deref();
        Context::with_algorithm(algorithm, secret, salt, server_id, device_id, context)
            .map(Self)
            .map_err(oscore_error)
    }

    fn open<'py>(
        &mut self,
        py: Python<'py>,
        state: Option<Vec<u8>>,
        method: u8,
        mut options: Options,
        payload: Vec<u8>,
        recognize: Vec<u16>,
    ) -> PyResult<Opened<'py>> {
        // The server outside joined the blocks.
        options.retain(|(n, _)| !matches!(*n, OptionNumber::BLOCK1 | OptionNumber::BLOCK2));
        let state = state.map_or(Ok(State::default()), |b| state_from(&b))?;
        let outer = request_from(method, options, payload, vec![OptionNumber::OSCORE])?;
        self.0.accept_blocks();
        let claim = self
            .0
            .open_shared(state, &outer, &policy(false, recognize), 1);
        let save = claim.save.map(|s| PyBytes::new(py, &s.to_bytes()));
        Ok(match claim.result {
            Ok((inner, binding)) => (
                save,
                Some(request_to_py(py, &inner)),
                inner.block1().map(|b| (b.num(), b.more(), b.size())),
                Some(PyBytes::new(py, binding.piv())),
                Some(OscoreBinding(binding)),
                None,
            ),
            Err(r) => (save, None, None, None, None, Some(response_to_py(py, &r))),
        })
    }

    /// Claims the number of one notification. Returns (new state, request, binding).
    #[expect(clippy::too_many_arguments, reason = "each one is a separate input")]
    fn notification<'py>(
        &mut self,
        py: Python<'py>,
        state: &[u8],
        piv: &[u8],
        method: u8,
        options: Options,
        payload: Vec<u8>,
        recognize: Vec<u16>,
    ) -> PyResult<Option<(Bound<'py, PyBytes>, PyRequest<'py>, OscoreBinding)>> {
        let request = request_from(method, options, payload, recognize)?;
        let claim = self.0.claim_notification(state_from(state)?, piv, &request);
        Ok(claim.map(|(state, binding)| {
            (
                PyBytes::new(py, &state.to_bytes()),
                request_to_py(py, &request),
                OscoreBinding(binding),
            )
        }))
    }

    fn seal<'py>(
        &mut self,
        py: Python<'py>,
        binding: &mut OscoreBinding,
        code: u8,
        options: Options,
        payload: Vec<u8>,
    ) -> PyResponse<'py> {
        let r = Response {
            code: Code::from_u8(code),
            options,
            payload,
        };
        response_to_py(py, &self.0.seal(&mut binding.0, &r))
    }

    /// Client side, for tests and simulations.
    fn request<'py>(
        &mut self,
        py: Python<'py>,
        message: &[u8],
    ) -> PyResult<(Bound<'py, PyBytes>, OscoreBinding)> {
        let m = Message::parse(message).map_err(error)?;
        let (m, binding) = self.0.protect_request(&m).map_err(oscore_error)?;
        let bytes = m.to_vec().map_err(error)?;
        Ok((PyBytes::new(py, &bytes), OscoreBinding(binding)))
    }

    /// Client side: decrypts a response to `request`.
    fn response<'py>(
        &mut self,
        py: Python<'py>,
        binding: &mut OscoreBinding,
        message: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let m = Message::parse(message).map_err(error)?;
        let m = self
            .0
            .unprotect_response(&mut binding.0, &m)
            .map_err(oscore_error)?;
        Ok(PyBytes::new(py, &m.to_vec().map_err(error)?))
    }
}

/// Encrypts what `SecureApp` keeps in the store.
#[pyclass]
struct StoreCipher(oscore::StoreCipher);

#[pymethods]
impl StoreCipher {
    #[new]
    fn new(secret: &[u8], salt: &[u8], device_id: &[u8]) -> Self {
        Self(oscore::StoreCipher::new(secret, salt, device_id))
    }

    fn seal<'py>(
        &self,
        py: Python<'py>,
        nonce: &[u8],
        place: &str,
        data: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let nonce = nonce
            .try_into()
            .map_err(|_| PyValueError::new_err("the nonce needs 13 bytes"))?;
        let sealed = self
            .0
            .seal(nonce, place.as_bytes(), data)
            .ok_or_else(|| PyValueError::new_err("too much data"))?;
        Ok(PyBytes::new(py, &sealed))
    }

    fn open<'py>(
        &self,
        py: Python<'py>,
        place: &str,
        sealed: &[u8],
    ) -> Option<Bound<'py, PyBytes>> {
        let data = self.0.open(place.as_bytes(), sealed)?;
        Some(PyBytes::new(py, &data))
    }
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(accept, m)?)?;
    m.add_function(wrap_pyfunction!(respond, m)?)?;
    m.add_function(wrap_pyfunction!(encode, m)?)?;
    m.add_function(wrap_pyfunction!(decode, m)?)?;
    m.add_function(wrap_pyfunction!(sender_of, m)?)?;
    m.add_function(wrap_pyfunction!(values::call, m)?)?;
    m.add_class::<values::Handle>()?;
    m.add_class::<values::Tag>()?;
    m.add_class::<OscoreKeys>()?;
    m.add_class::<OscoreBinding>()?;
    m.add_class::<StoreCipher>()?;
    m.add_class::<UdpEndpoint>()
}
