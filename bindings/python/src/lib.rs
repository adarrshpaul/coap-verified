//! Small native interface. The Python package gives it a friendly shape.

use coap_verified::endpoint::{Config, Endpoint, Event, ExchangeId, ObserverId};
use coap_verified::server::{self, Incoming, Policy, Request, Response};
use coap_verified::{Code, Message, MessageId, Type};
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

/// Stateful UDP rules. A peer is (host, port).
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
        Self(Endpoint::new(config, secret))
    }

    /// Returns (kind, bytes, request, id).
    fn receive<'py>(
        &mut self,
        py: Python<'py>,
        peer: Peer,
        data: &[u8],
        now: u64,
    ) -> (
        &'static str,
        Option<Bound<'py, PyBytes>>,
        Option<PyRequest<'py>>,
        u64,
    ) {
        match self.0.receive(peer, data, now) {
            Event::None => ("ignore", None, None, 0),
            Event::Send(b) => ("reply", Some(PyBytes::new(py, &b)), None, 0),
            Event::Request(id, r) => ("request", None, Some(request_to_py(py, &r)), id.0),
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

    /// Returns the (id, request) of each open observation.
    fn observers<'py>(&self, py: Python<'py>) -> Vec<(u64, PyRequest<'py>)> {
        let open = self.0.observers();
        open.map(|(id, _, r)| (id.0, request_to_py(py, r)))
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

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(accept, m)?)?;
    m.add_function(wrap_pyfunction!(respond, m)?)?;
    m.add_function(wrap_pyfunction!(encode, m)?)?;
    m.add_function(wrap_pyfunction!(decode, m)?)?;
    m.add_class::<UdpEndpoint>()
}
