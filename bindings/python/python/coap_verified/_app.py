from __future__ import annotations

import asyncio
import base64
import hmac
import inspect
import ipaddress
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import (
    TYPE_CHECKING,
    Any,
    Awaitable,
    Callable,
    Dict,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
    Union,
)
from urllib.parse import quote

from . import _core
from ._socket import close_socket, more_space
from ._values import ContentError

if TYPE_CHECKING:
    from ._dtls import Certificate, DtlsServer, Session

log = logging.getLogger("coap_verified")

Option = Tuple[int, bytes]
RawResponse = Tuple[int, List[Option], bytes]
METHODS = {1: "GET", 2: "POST", 3: "PUT", 4: "DELETE", 5: "FETCH", 6: "PATCH", 7: "IPATCH"}
OBSERVE = 6
CONTENT_FORMAT = 12
MAX_HTTP_BODY = 2 * 1024 * 1024


class ContentFormat(IntEnum):
    """Common numbers from the IANA CoAP Content-Formats registry."""

    TEXT = 0
    LINK_FORMAT = 40
    XML = 41
    OCTET_STREAM = 42
    JSON = 50
    CBOR = 60
    SENML_JSON = 110
    SENML_CBOR = 112


class Sender(NamedTuple):
    """Where a request came from. An IPv6 host can have a scope: ``fe80::1%4``."""

    host: str
    port: int
    token: bytes
    session: str = ""
    """With DTLS: a name for the session, which stays the same if the device gets a new address."""

    @property
    def key(self) -> Tuple[str, bytes]:
        """Names one observation."""
        return self.session or f"{self.port} {self.host}", self.token


@dataclass(frozen=True)
class Observed:
    """An open observation."""

    raw: _core.RawRequest
    sender: Sender
    identity: Optional[str] = None
    id: int = 0


class Host(Protocol):
    """What a server can do for an app that sends notifications by itself."""

    def observers(self) -> List[Observed]: ...
    def send(self, to: Observed, response: RawResponse) -> None: ...


def _uint(value: int) -> bytes:
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def _code(text: str) -> int:
    match = re.fullmatch(r"([245])\.([0-2]\d|3[01])", text)
    if not match:
        raise ValueError(f"not a CoAP response code: {text!r}")
    return int(match[1]) << 5 | int(match[2])


def _not_json(name: str) -> None:
    """Python reads NaN and Infinity, but JSON does not have them."""
    raise ValueError(name)


@dataclass(frozen=True)
class Request:
    method: str
    segments: Tuple[str, ...]
    query: Dict[str, str]
    options: Tuple[Option, ...]
    payload: bytes
    params: Dict[str, str] = field(default_factory=dict)
    identity: Optional[str] = None
    """The device name that ``serve_dtls`` or coap-gateway verified. From a gateway it is set only if
    the app has a token, because without a token any caller could send a false name."""
    id: Optional[str] = None
    """With ``SecureApp``: the same for each repetition of this request, on all servers."""

    @property
    def path(self) -> str:
        return "/" + "/".join(self.segments)

    @property
    def content_format(self) -> Optional[int]:
        value = self.option(CONTENT_FORMAT)
        return None if value is None else int.from_bytes(value, "big")

    def option(self, number: int) -> Optional[bytes]:
        return next((v for n, v in self.options if n == number), None)

    def text(self) -> str:
        """If the payload is not UTF-8, the client gets 4.00 (Bad Request)."""
        try:
            return self.payload.decode()
        except UnicodeDecodeError:
            raise ContentError("the payload is not UTF-8", "4.00") from None

    def json(self) -> Any:
        """If the payload is not JSON, the client gets 4.00 (Bad Request)."""
        try:
            return json.loads(self.payload, parse_constant=_not_json)
        except (ValueError, RecursionError):
            raise ContentError("the payload is not JSON", "4.00") from None


@dataclass(frozen=True)
class Response:
    payload: bytes = b""
    code: str = "2.05"
    content_format: Optional[int] = None
    options: Sequence[Option] = ()

    def option(self, number: int) -> Optional[bytes]:
        return next((v for n, v in self.options if n == number), None)

    def text(self) -> str:
        return self.payload.decode()

    def json(self) -> Any:
        return json.loads(self.payload)

    @classmethod
    def _of(cls, raw: RawResponse) -> Response:
        code, options, payload = raw
        found = next((int.from_bytes(v, "big") for n, v in options if n == CONTENT_FORMAT), None)
        rest = [(n, v) for n, v in options if n != CONTENT_FORMAT]
        return cls(payload, f"{code >> 5}.{code & 31:02}", found, rest)

    def _raw(self) -> RawResponse:
        options = [(int(n), bytes(v)) for n, v in self.options]
        if any(not 0 <= n <= 65535 for n, _ in options):
            raise ValueError("an option number must be 0 to 65535")
        if self.content_format is not None:
            options.append((CONTENT_FORMAT, _uint(self.content_format)))
        return _code(self.code), options, bytes(self.payload)


Result = Union[Response, str, bytes, dict, list, None]
Handler = Callable[[Request], Union[Result, Awaitable[Result]]]


@dataclass(frozen=True)
class _Route:
    method: str
    pattern: Tuple[str, ...]
    handler: Handler
    attributes: Dict[str, Union[str, bool]]

    def match(self, segments: Tuple[str, ...]) -> Optional[Dict[str, str]]:
        if len(segments) != len(self.pattern):
            return None
        params = {}
        for want, got in zip(self.pattern, segments):
            if want.startswith("{") and want.endswith("}"):
                params[want[1:-1]] = got
            elif want != got:
                return None
        return params


def _to_response(result: Result, method: str) -> Response:
    if isinstance(result, Response):
        return result
    code = {"GET": "2.05", "FETCH": "2.05", "DELETE": "2.02"}.get(method, "2.04")
    if result is None:
        return Response(code=code)
    if isinstance(result, str):
        return Response(result.encode(), code, ContentFormat.TEXT)
    if isinstance(result, (bytes, bytearray, memoryview)):
        return Response(bytes(result), code, ContentFormat.OCTET_STREAM)
    if isinstance(result, (dict, list)):
        body = json.dumps(result, separators=(",", ":")).encode()
        return Response(body, code, ContentFormat.JSON)
    raise TypeError(f"a handler returned {type(result).__name__}")


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


_NO_TOKEN: Any = object()


class App:
    """Routes CoAP requests to functions.

    token: if set, HTTP callers must send ``Authorization: Bearer <token>``. An empty token and None
        are errors, so that a missing secret cannot open the function to everyone. Leave it out if
        you want no token.
    authorize: called with each request before its handler, also for /.well-known/core. Return
        True to permit it. Any other result gives 4.03 (Forbidden), and an exception gives 5.00.
        ``request.identity`` is the device name that ``serve_dtls`` or coap-gateway verified.
    discovery: False hides the list of resources at /.well-known/core.
    recognize: extra critical option numbers that your handlers process, for example 1
        (If-Match) and 5 (If-None-Match). Requests with other critical options get 4.02.
    """

    _encrypted = False

    def __init__(
        self,
        *,
        token: str = _NO_TOKEN,
        recognize: Sequence[int] = (),
        authorize: Optional[Callable[[Request], Union[bool, Awaitable[bool]]]] = None,
        discovery: bool = True,
    ) -> None:
        if not token:
            raise ValueError("token is empty")
        self._token = None if token is _NO_TOKEN else token
        self._recognize = list(recognize)
        self._authorize = authorize
        self._discovery = discovery
        self._routes: List[_Route] = []
        self._hosts: Set[Host] = set()

    # Routes

    def route(self, method: str, path: str, **attributes: Union[str, bool]) -> Callable[[Handler], Handler]:
        """Adds a handler. ``attributes`` such as ``rt="temperature"`` go to /.well-known/core.

        With ``obs=True``, clients of ``serve_udp`` can observe the resource: call
        ``server.notify(path)`` when it changes.
        """
        if method not in METHODS.values():
            raise ValueError(f"unknown method {method!r}")
        pattern = tuple(path.strip("/").split("/")) if path.strip("/") else ()

        def add(handler: Handler) -> Handler:
            self._routes.append(_Route(method, pattern, handler, attributes))
            return handler

        return add

    def get(self, path: str, **attributes: Union[str, bool]) -> Callable[[Handler], Handler]:
        return self.route("GET", path, **attributes)

    def post(self, path: str, **attributes: Union[str, bool]) -> Callable[[Handler], Handler]:
        return self.route("POST", path, **attributes)

    def put(self, path: str, **attributes: Union[str, bool]) -> Callable[[Handler], Handler]:
        return self.route("PUT", path, **attributes)

    def delete(self, path: str, **attributes: Union[str, bool]) -> Callable[[Handler], Handler]:
        return self.route("DELETE", path, **attributes)

    def _links(self) -> Response:
        links: Dict[str, Dict[str, Union[str, bool]]] = {}
        for r in self._routes:
            if any(s.startswith("{") for s in r.pattern):
                continue
            path = "/" + "/".join(quote(s, safe="") for s in r.pattern)
            all_ = links.setdefault(path, {})
            for k, v in r.attributes.items():
                if v is not True and (not isinstance(v, str) or '"' in v or "\\" in v):
                    continue
                # Each one only one time, and these are lists (RFC 6690 section 3).
                old = all_.setdefault(k, v)
                if k in ("rt", "if", "ct") and isinstance(old, str) and isinstance(v, str):
                    all_[k] = " ".join(dict.fromkeys([*old.split(" "), *v.split(" ")]))
        body = ",".join(
            f"<{path}>" + "".join(f";{k}" if v is True else f';{k}="{v}"' for k, v in all_.items())
            for path, all_ in links.items()
        )
        return Response(body.encode(), content_format=ContentFormat.LINK_FORMAT)

    async def _dispatch(
        self,
        raw: _core.RawRequest,
        identity: Optional[str] = None,
        can_observe: bool = False,
        id: Optional[str] = None,
        sender: Optional[Sender] = None,
    ) -> RawResponse:
        detail, path, query, options, payload = raw
        method = METHODS[detail]
        segments = tuple(path)
        pairs = (q.partition("=") for q in query)
        fields = {key: value for key, _, value in pairs}
        if self._authorize:
            request = Request(method, segments, fields, tuple(options), payload, {}, identity, id)
            try:
                allowed = self._authorize(request)
                if inspect.isawaitable(allowed):
                    allowed = await allowed
            except Exception:
                log.exception("authorize for %s %s failed", method, request.path)
                return Response(code="5.00")._raw()
            if allowed is not True:
                return Response(code="4.03")._raw()
        found = False
        for route in self._routes:
            params = route.match(segments)
            if params is None:
                continue
            found = True
            if route.method != method:
                continue
            request = Request(method, segments, fields, tuple(options), payload, params, identity, id)
            try:
                if inspect.iscoroutinefunction(route.handler):
                    result = await route.handler(request)
                else:
                    # A slow normal function must not stop the event loop.
                    result = await asyncio.to_thread(route.handler, request)
                    if inspect.isawaitable(result):
                        result = await result
                code, out, body = _to_response(result, method)._raw()
                if can_observe and route.attributes.get("obs") is True and code >> 5 == 2:
                    # The core writes the number, and drops the option if nobody asked for it.
                    out.append((OBSERVE, b""))
                return code, out, body
            except ContentError as e:
                return Response(str(e).encode(), e.code)._raw()
            except Exception:
                log.exception("handler for %s %s failed", method, request.path)
                return Response(code="5.00")._raw()
        if self._discovery and segments == (".well-known", "core") and not found:
            return (self._links() if method == "GET" else Response(code="4.05"))._raw()
        return Response(code="4.05" if found else "4.04")._raw()

    def _attach(self, host: Host) -> Callable[[], None]:
        """A server starts to use this app. Returns the function that ends it."""
        self._hosts.add(host)
        return lambda: self._hosts.discard(host)

    async def _changed(self, to: Observed, path: List[str]) -> Optional[RawResponse]:
        """The new state for an observer, if it observes ``path``."""
        if to.raw[1] != path:
            return None
        return await self._dispatch(to.raw, to.identity, True, None, to.sender)

    # Transports

    async def handle(
        self, message: bytes, *, http: bool = False, identity: Optional[str] = None
    ) -> Optional[bytes]:
        """Answers one CoAP message. Returns None if CoAP requires silence.

        This keeps no state: use ``serve_udp`` or coap-gateway for real UDP clients.
        """
        kind, reply, raw = _core.accept(message, http, self._recognize)
        if raw is None:
            return reply if kind == "reply" else None
        code, options, payload = await self._dispatch(raw, identity)
        mid = secrets.randbelow(65536)
        reply = _core.respond(message, http, self._recognize, code, options, payload, mid)
        # Empty: the client asked for no response (RFC 7967).
        return reply or None

    async def handle_http(
        self,
        method: str,
        authorization: Optional[str],
        body: bytes,
        identity: Optional[str] = None,
    ) -> Tuple[int, bytes]:
        """Answers an HTTP request that carries one CoAP message. Returns (status, body)."""
        if self._token is not None:
            expected = f"Bearer {self._token}".encode()
            if not hmac.compare_digest((authorization or "").encode(), expected):
                return 401, b""
        if method != "POST":
            return 405, b""
        trusted = identity if self._token is not None and identity else None
        reply = await self.handle(body, http=True, identity=trusted)
        return (204, b"") if reply is None else (200, reply)

    def lambda_handler(self, event: Dict[str, Any], context: Any = None) -> Dict[str, Any]:
        """AWS Lambda, for function URLs and API Gateway (payload formats 1.0 and 2.0)."""
        headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
        http = event.get("requestContext", {}).get("http", {})
        method = http.get("method") or event.get("httpMethod", "")
        body = event.get("body") or ""
        raw = base64.b64decode(body) if event.get("isBase64Encoded") else body.encode()
        status, reply = asyncio.run(
            self.handle_http(
                method, headers.get("authorization"), raw, headers.get("coap-identity")
            )
        )
        return {
            "statusCode": status,
            "headers": {"content-type": "application/octet-stream"},
            "body": base64.b64encode(reply).decode(),
            "isBase64Encoded": True,
        }

    def cloud_function(self, request: Any) -> Tuple[bytes, int, Dict[str, str]]:
        """Google Cloud Run functions (functions-framework gives a Flask request)."""
        status, reply = asyncio.run(
            self.handle_http(
                request.method,
                request.headers.get("Authorization"),
                request.get_data(),
                request.headers.get("Coap-Identity"),
            )
        )
        return reply, status, {"content-type": "application/octet-stream"}

    async def azure_function(self, request: Any) -> Any:
        """Azure Functions, Python v2 model."""
        import azure.functions as func

        status, reply = await self.handle_http(
            request.method,
            request.headers.get("Authorization"),
            request.get_body(),
            request.headers.get("Coap-Identity"),
        )
        return func.HttpResponse(reply, status_code=status, mimetype="application/octet-stream")

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        """The app is an ASGI app: ``uvicorn main:app`` on Cloud Run or Container Apps."""
        if scope["type"] == "lifespan":
            while True:
                kind = (await receive())["type"]
                await send({"type": f"{kind}.complete"})
                if kind == "lifespan.shutdown":
                    return
        if scope["type"] != "http":
            raise RuntimeError(f"unsupported ASGI scope {scope['type']!r}")
        body, more = b"", True
        while more:
            event = await receive()
            if event["type"] == "http.disconnect":
                return
            body += event.get("body", b"")
            more = event.get("more_body", False)
            if len(body) > MAX_HTTP_BODY:
                await self._asgi_reply(send, 413, b"")
                return
        headers = dict(scope["headers"])
        authorization = headers.get(b"authorization", b"").decode("latin-1")
        identity = headers.get(b"coap-identity", b"").decode("latin-1")
        status, reply = await self.handle_http(scope["method"], authorization, body, identity)
        await self._asgi_reply(send, status, reply)

    @staticmethod
    async def _asgi_reply(send: Any, status: int, body: bytes) -> None:
        headers = [(b"content-type", b"application/octet-stream")]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def serve_udp(
        self,
        host: str = "127.0.0.1",
        port: int = 5683,
        *,
        max_body: int = 1024 * 1024,
        insecure: bool = False,
        verify_addresses: bool = True,
    ) -> "UdpServer":
        """Starts a UDP server on the running event loop. Call ``close()`` to stop it.

        An address that other computers can reach needs encryption: an app such as ``SecureApp``,
        ``TokenApp`` or ``RenewApp``, or ``serve_dtls`` or coap-gateway for DTLS. Without it, use ``insecure=True``.

        A new client gets small blocks and cannot observe until it proves its address with an
        Echo option (RFC 9175). ``verify_addresses=False`` permits clients that do not have this
        option, such as aiocoap, but then a false sender address can direct data at a victim.
        """
        if not insecure and not self._encrypted and not _is_loopback(host):
            raise ValueError(f"{host} is open to the network without encryption: use serve_dtls, insecure=True or coap-gateway")
        loop = asyncio.get_running_loop()
        _, server = await loop.create_datagram_endpoint(
            lambda: UdpServer(self, max_body, verify_addresses), local_addr=(host, port)
        )
        return server

    async def serve_dtls(
        self,
        host: str = "127.0.0.1",
        port: int = 5684,
        *,
        devices: Mapping[str, bytes] = {},
        certificate: Optional[Certificate] = None,
        client_ca: Optional[str] = None,
        max_body: int = 1024 * 1024,
        max_sessions: Optional[int] = None,
        idle: Optional[float] = None,
        on_connect: Optional[Callable[[Session], Any]] = None,
    ) -> DtlsServer:
        """Starts a server on DTLS 1.2 and 1.3 (``coaps``). ``request.identity`` is the name of the
        device. A device with a Connection ID keeps its session after it gets a new address.

        devices: shared keys by device name, with at least 16 random bytes each.
        certificate: for clients that check certificates.
        client_ca: PEM. Then a device without a shared key needs a certificate of this authority, and
            the name in it is ``request.identity``. Without this, everybody can connect, and has no
            ``identity``.
        max_sessions: default 10,000.
        idle: a session ends after this many seconds without a message. Default 24 hours.
        """
        from ._dtls import serve

        return await serve(
            self, host, port, devices, certificate, client_ca, max_body, max_sessions, idle, on_connect
        )

    def run_udp(self, host: str = "127.0.0.1", port: int = 5683, *, insecure: bool = False) -> None:
        """Runs a UDP server until the process stops."""

        async def run() -> None:
            await self.serve_udp(host, port, insecure=insecure)
            await asyncio.Event().wait()

        asyncio.run(run())


class UdpServer(asyncio.DatagramProtocol):
    """Made by :meth:`App.serve_udp`."""

    def __init__(self, app: App, max_body: int, verify_addresses: bool) -> None:
        self._app = app
        self._endpoint = _core.UdpEndpoint(secrets.randbits(128), app._recognize, max_body, verify_addresses)
        self._timer: Optional[asyncio.TimerHandle] = None
        self._tasks: set = set()
        # The paths that changed while a request to observe has no answer yet.
        self._starting: List[List[List[str]]] = []
        # For each notify that runs: the observers that already have a newer state.
        self._notifying: List[set] = []
        self._transport: Any = None
        self._closed = False
        self._leave = app._attach(self)

    @property
    def port(self) -> int:
        return self._transport.get_extra_info("sockname")[1]

    def close(self) -> None:
        """Stops the server. A handler can also call this, but then its client gets no answer."""
        if self._closed:
            return
        self._closed = True
        self._leave()
        if self._timer:
            self._timer.cancel()
        for task in self._tasks:
            task.cancel()
        close_socket(self._transport)

    def connection_made(self, transport: Any) -> None:
        self._transport = transport
        more_space(transport)

    def datagram_received(self, data: bytes, addr: Any) -> None:
        if not self._closed:
            self._receive(_peer(addr), data)

    def _receive(self, peer: Tuple[str, int], data: bytes) -> None:
        kind, reply, raw, id, token = self._endpoint.receive(peer, data, _now())
        if raw is not None:
            task = asyncio.get_running_loop().create_task(self._run(id, raw, *self._who(peer, token or b"")))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        elif reply is not None:
            self._send(peer, reply)
        self._schedule()

    def _who(self, peer: Tuple[str, int], token: bytes) -> Tuple[Sender, Optional[str]]:
        return Sender(*peer, token), None

    async def _run(self, id: int, raw: _core.RawRequest, sender: Sender, identity: Optional[str]) -> None:
        missed: List[List[str]] = []
        if any(n == OBSERVE for n, _ in raw[3]):
            self._starting.append(missed)
        try:
            code, options, payload = await self._app._dispatch(raw, identity, True, None, sender)
        except (Exception, asyncio.CancelledError):
            if self._closed:
                raise
            # For example a store that does not answer. A request without an answer keeps its place for 4 minutes.
            log.exception("CoAP request failed")
            code, options, payload = Response(code="5.00")._raw()
        finally:
            self._starting = [m for m in self._starting if m is not missed]
        sent = self._endpoint.complete(id, code, options, payload, _now())
        if sent:
            self._send(*sent)
        self._schedule()
        if missed:
            # The answer can have the state before the change.
            started = [to for to in self.observers() if to.sender.key == sender.key]
            for path in missed:
                await self._tell(started, path)

    async def notify(self, path: str) -> None:
        """Runs the handler again for each client that observes ``path``, and sends the new
        state. The route must have the attribute ``obs=True``."""
        wanted = [s for s in path.split("/") if s]
        for missed in self._starting:
            missed.append(wanted)
        await self._tell(self.observers(), wanted)

    async def _tell(self, observers: List[Observed], path: List[str]) -> None:
        """A handler can be slow. So an older notify must not send its state after a newer one."""
        older, done = list(self._notifying), set()

        async def one(to: Observed) -> None:
            r = await self._app._changed(to, path)
            if r and to.id not in done:
                for ids in older:
                    ids.add(to.id)
                self.send(to, r)

        self._notifying.append(done)
        try:
            all_ = await asyncio.gather(*(one(to) for to in observers), return_exceptions=True)
            # An error of one observer, for example of its store, must not stop the others.
            for failed in all_:
                if isinstance(failed, BaseException):
                    raise failed
        finally:
            self._notifying = [d for d in self._notifying if d is not done]

    def observers(self) -> List[Observed]:
        open_ = self._endpoint.observers()
        return [Observed(raw, *self._who(peer, token), id) for id, raw, peer, token in open_]

    def send(self, to: Observed, response: RawResponse) -> None:
        """Sends a notification. Does nothing if the observation is over."""
        if self._closed:
            return
        sent = self._endpoint.notify(to.id, *response, _now())
        if sent:
            self._send(*sent)
        self._schedule()

    def _send(self, peer: Tuple[str, int], data: bytes) -> None:
        self._transport.sendto(data, _address(peer))

    def _schedule(self) -> None:
        if self._timer:
            self._timer.cancel()
        at = self._endpoint.next_deadline()
        if at is not None and not self._closed:
            delay = max(at - _now(), 1) / 1000
            self._timer = asyncio.get_running_loop().call_later(delay, self._poll)

    def _poll(self) -> None:
        for peer, data in self._endpoint.poll(_now()):
            self._send(peer, data)
        self._schedule()


def _now() -> int:
    return time.monotonic_ns() // 1_000_000


def _peer(addr: Any) -> Tuple[str, int]:
    """Keeps the IPv6 scope in the host, so that the peer is (host, port)."""
    host, port, *rest = addr
    scope = rest[1] if rest else 0
    return (f"{host}%{scope}" if scope and "%" not in host else host), port


def _address(peer: Tuple[str, int]) -> Any:
    host, port = peer
    name, _, scope = host.partition("%")
    return (name, port, 0, int(scope)) if scope.isdigit() else (host, port)
