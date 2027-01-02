"""A CoAP client for asyncio."""

from __future__ import annotations

import asyncio
import contextlib
import os
import random
import secrets
import ssl
import tempfile
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, AsyncGenerator, Deque, Dict, Optional, Protocol, Sequence, Tuple, Union

from ._app import CONTENT_FORMAT, OBSERVE, Option, Response, _now, _uint
from ._dtls import Certificates, SecureLink, SharedKey
from ._secure import _call
from ._socket import close_socket
from ._values import Handle, call, raw_response

METHODS = {"GET": 1, "POST": 2, "PUT": 3, "DELETE": 4, "FETCH": 5, "PATCH": 6, "IPATCH": 7}
ETAG, MAX_AGE, ACCEPT, BLOCK2, OSCORE, ECHO = 4, 14, 17, 23, 9, 252
MAX_TRIES = 4
WS_CONNECT_TIMEOUT = 10.0
WS_TIMEOUT = 60.0  # As over UDP (RFC 7252 section 4.8).
# The size that each server takes (RFC 8323 section 5.3.1). Some announce more than they can take.
WS_MAX_SEND = 1152

Plain = Dict[str, Any]


class RequestError(Exception):
    """There is no valid response. ``reason`` is one of:

    - ``timeout``: no answer, also after all repetitions. The server can have the request or not.
    - ``rejected``: the server does not know this request.
    - ``invalid``: the response is not complete, too long, or not valid.
    - ``unprotected``: the response has no correct encryption. ``response`` can say why, but
      anybody in the network can write it.
    - ``handshake``: the server did not prove its key or its certificate. ``__cause__`` says why.
    - ``closed``: you closed the client.
    """

    def __init__(self, reason: str, response: Optional[Response] = None) -> None:
        super().__init__(f"CoAP request failed: {reason}{f' ({response.code})' if response else ''}")
        self.reason = reason
        self.response = response


class NumberStore(Protocol):
    """Keeps one number in permanent memory. The methods can also be ``async``."""

    def load(self) -> Any:
        """The last number, or 0 for new keys only."""

    def save(self, next: int) -> Any:
        """It must be complete before it returns. It runs one time for 100 messages."""


@dataclass(frozen=True)
class ClientKeys:
    """The OSCORE keys of this client (RFC 8613).

    A number must never be used two times with the same keys, because that opens the encryption.
    ``numbers`` is a :class:`NumberStore`, for a server with ``SecureApp``. Or it is ``"renew"``: new
    keys after each start (Appendix B.2), if the server supports it, as ``RenewApp`` and libcoap do.
    """

    master_secret: bytes = field(repr=False)
    client_id: bytes
    """The ``kid`` that the server sees."""
    numbers: Union[NumberStore, str]
    master_salt: bytes = b""
    server_id: bytes = b"\x53"
    algorithm: str = "AES-CCM-16-64-128"
    """The same as in ``DeviceKeys``."""


@dataclass(frozen=True)
class Notification:
    response: Response
    stale: bool
    """The last state is too old, and nobody knows the new one. The observation goes on."""


class _Channel:
    """Encrypts requests and decrypts their responses."""

    def __init__(self, handle: Handle, store: Optional[NumberStore] = None, next: int = 0) -> None:
        self.handle, self.store = handle, store
        self.next = self.limit = next
        self.saving: Optional[asyncio.Task] = None

    async def protect(self, message: Plain) -> Tuple[Plain, int]:
        # Reserves numbers before their use, so a stop of the program can never repeat one. If the
        # caller is cancelled, the write goes on: a late write must not come after the next one.
        while self.store and self.next >= self.limit:
            if self.saving is None:
                self.saving = asyncio.get_running_loop().create_task(self._reserve())
            await asyncio.shield(self.saving)
        self.next += 1
        r = self.handle.call("protect", message)
        return r["message"], r["id"]

    async def _reserve(self) -> None:
        assert self.store
        try:
            limit = self.handle.call("reserve", 100)
            await _call(self.store.save, limit)
            self.limit = limit
        finally:
            self.saving = None


async def _channel(keys: ClientKeys) -> _Channel:
    ids = keys.master_secret, keys.master_salt, keys.client_id, keys.server_id
    if isinstance(keys.numbers, str):
        if keys.numbers != "renew":
            raise ValueError('numbers must be a store or "renew"')
        return _Channel(Handle("renew.client", *ids, secrets.token_bytes(8), keys.algorithm))
    number = await _call(keys.numbers.load)
    if type(number) is not int or number < 0:
        raise ValueError("the stored number is damaged")
    return _Channel(Handle("oscore", *ids, number, keys.algorithm), keys.numbers, number)


async def connect(
    uri: str,
    *,
    keys: Optional[ClientKeys] = None,
    dtls: Union[SharedKey, Certificates, None] = None,
    tls: Optional[Certificates] = None,
    max_body: int = 1024 * 1024,
    proxy: bool = False,
    timeout: Optional[float] = None,
) -> Client:
    """A client for one server. ``uri`` is for example ``coap://192.0.2.1``,
    ``coap://lamp.example:5683``, ``coap+ws://lamp.example``, or ``coaps+ws://lamp.example:8443``.

    It repeats lost messages, joins large bodies from blocks, and answers the address checks of a
    server. Without ``dtls``, ``tls``, ``keys`` or :meth:`Client.login`, there is no encryption.
    ``coaps://`` needs ``dtls``; ``coaps+ws://`` uses TLS (``tls`` or the system roots).

    proxy: the server is a proxy. Requests can then have a full address,
        ``coap://other.example/path``.
    timeout: for ``coap+ws://`` and ``coaps+ws://``, the seconds to wait for a response. Default 60,
        as over UDP. Each block of a large body starts the time again. While a request waits or an
        observation runs, the client sends a Ping after a quarter of this time without a message,
        and closes the connection if nothing arrives in another quarter.
    """
    target = call("uri.parse", uri)
    scheme = target["scheme"]
    if scheme not in ("coap", "coaps", "coap+ws", "coaps+ws"):
        raise ValueError(f"{scheme} is not possible here, only coap, coaps, coap+ws and coaps+ws")
    is_ws = scheme in ("coap+ws", "coaps+ws")
    if not is_ws and (scheme == "coaps") != (dtls is not None):
        raise ValueError("coaps:// and the argument dtls belong together")
    if not is_ws and tls is not None:
        raise ValueError("tls is only for coaps+ws://")
    if is_ws and dtls is not None:
        raise ValueError("dtls is not for WebSocket; use tls for coaps+ws://")
    if scheme == "coap+ws" and tls is not None:
        raise ValueError("tls is only for coaps+ws://")
    if tls is not None and not isinstance(tls, Certificates):
        raise TypeError("tls must be Certificates")
    if timeout is not None:
        if not is_ws:
            raise ValueError("timeout is only for coap+ws:// and coaps+ws://")
        if not timeout > 0:
            raise ValueError("timeout is a number of seconds")
    if any(n != 3 for n, _ in target["options"]):
        raise ValueError("give the path to each request")
    channel = await _channel(keys) if keys else None
    options = [(n, v) for n, v in target["options"]]
    if is_ws:
        return await _connect_ws(
            scheme, target["host"], target["port"], options, channel, max_body, proxy, tls, timeout or WS_TIMEOUT
        )
    return await _connect(target["host"], target["port"], options, channel, max_body, proxy, dtls)


async def _connect(
    host: str,
    port: int,
    base: Sequence[Option] = (),
    channel: Optional[_Channel] = None,
    max_body: int = 1024 * 1024,
    proxy: bool = False,
    dtls: Union[SharedKey, Certificates, None] = None,
) -> Client:
    client = Client(base, channel, max_body, proxy)
    protocol = SecureLink(client, dtls, host) if dtls else client
    # The system then drops datagrams from each other address.
    await asyncio.get_running_loop().create_datagram_endpoint(lambda: protocol, remote_addr=(host, port))
    return client


def _ws_url(scheme: str, host: str, port: int) -> str:
    ws_scheme = "wss" if scheme == "coaps+ws" else "ws"
    authority = f"[{host}]" if ":" in host and not host.startswith("[") else host
    default = 443 if scheme == "coaps+ws" else 80
    suffix = "" if port == default else f":{port}"
    return f"{ws_scheme}://{authority}{suffix}/.well-known/coap"


def _ws_tls_kwargs(scheme: str, tls: Optional[Certificates]) -> Dict[str, Any]:
    if scheme != "coaps+ws" or tls is None:
        return {}
    ctx = ssl.create_default_context(cadata=tls.ca)
    if tls.certificate is not None:
        with tempfile.TemporaryDirectory() as tmp:
            cert_path = os.path.join(tmp, "cert.pem")
            key_path = os.path.join(tmp, "key.pem")
            with open(cert_path, "w", encoding="utf-8") as cf:
                cf.write(tls.certificate.chain)
            with open(key_path, "w", encoding="utf-8") as kf:
                kf.write(tls.certificate.key)
            ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    out: Dict[str, Any] = {"ssl": ctx}
    if tls.server is not None:
        out["server_hostname"] = tls.server
    return out


async def _connect_ws(
    scheme: str,
    host: str,
    port: int,
    base: Sequence[Option],
    channel: Optional[_Channel],
    max_body: int,
    proxy: bool,
    tls: Optional[Certificates],
    timeout: float,
) -> Client:
    try:
        from websockets.asyncio.client import connect as ws_connect
        from websockets.exceptions import WebSocketException
    except ImportError:
        try:
            from websockets.client import connect as ws_connect  # type: ignore[no-redef]
            from websockets.exceptions import WebSocketException
        except ImportError as exc:
            raise ImportError("install coap-verified[ws] for coap+ws:// and coaps+ws://") from exc

    url = _ws_url(scheme, host, port)
    tls_kwargs = _ws_tls_kwargs(scheme, tls)
    try:
        ws = await ws_connect(
            url,
            subprotocols=["coap"],  # type: ignore[arg-type]
            open_timeout=min(timeout, WS_CONNECT_TIMEOUT),
            max_size=1 << 20,
            **tls_kwargs,
        )
    except (OSError, ssl.SSLError, TimeoutError, asyncio.TimeoutError, WebSocketException) as exc:
        raise RequestError("handshake") from exc

    if ws.subprotocol != "coap":
        with contextlib.suppress(Exception):
            await ws.close(code=1002, reason="missing coap subprotocol")
        raise RequestError("handshake") from ConnectionError(f"subprotocol {ws.subprotocol or 'none'}")

    client = Client(base, channel, max_body, proxy, ws=ws, ws_timeout=timeout)
    try:
        init = client._core.call("poll")
        for frame in init["send"]:
            await ws.send(frame)
    except (OSError, ssl.SSLError, WebSocketException) as exc:
        with contextlib.suppress(Exception):
            await ws.close()
        client._closed = True
        raise RequestError("handshake") from exc
    client._start_ws()
    return client


class _Listener:
    """Only the newest state has a meaning, without dropping terminal errors behind a reply."""

    def __init__(self) -> None:
        self.queue: Deque[Plain] = deque()
        self.changed = asyncio.Event()

    def hear(self, event: Plain) -> None:
        kind = event["kind"]
        tail = self.queue[-1]["kind"] if self.queue else None
        if kind == "stale":
            if tail is None:
                self.queue.append(event)
        elif kind == "response" and tail in ("response", "stale", "timeout"):
            self.queue[-1] = event
        else:
            self.queue.append(event)
        self.changed.set()

    async def next(self) -> Plain:
        while not self.queue:
            self.changed.clear()
            await self.changed.wait()
        item = self.queue.popleft()
        if not self.queue:
            self.changed.clear()
        return item


class Client(asyncio.DatagramProtocol):
    """Made by :func:`connect`. ``async with`` closes it at the end."""

    def __init__(
        self,
        base: Sequence[Option],
        channel: Optional[_Channel],
        max_body: int,
        proxy: bool,
        *,
        ws: Any = None,
        ws_timeout: float = WS_TIMEOUT,
    ) -> None:
        self._base, self._channel, self._max_body, self._proxy = list(base), channel, max_body, proxy
        # Always OSCORE: the server can answer with encryption only after a login.
        self._core = (
            Handle("connection.ws", {"max_body": max_body, "max_send": WS_MAX_SEND, "recognize": [OSCORE]})
            if ws is not None
            else Handle("client", secrets.token_bytes(8), max_body, [OSCORE])
        )
        self._listeners: Dict[int, _Listener] = {}
        self._timer: Optional[asyncio.TimerHandle] = None
        self._transport: Any = None
        self._ws: Any = ws
        self._ws_timeout = ws_timeout
        self._ws_queue: Optional[asyncio.Queue[Optional[Tuple[str, Any]]]] = asyncio.Queue() if ws is not None else None
        self._ws_reader: Optional[asyncio.Task[None]] = None
        self._ws_writer: Optional[asyncio.Task[None]] = None
        self._ws_watchdog_handle: Optional[asyncio.TimerHandle] = None
        self._ws_last_rx = time.monotonic()
        self._ws_ping_at: Optional[float] = None
        self._ws_req_deadlines: Dict[int, float] = {}
        self._ws_close_queued = False
        self._closed = False

    async def __aenter__(self) -> Client:
        return self

    async def __aexit__(self, *_: Any) -> None:
        self.close()
        if self._ws_writer is not None:
            with contextlib.suppress(BaseException):
                await self._ws_writer
        if self._ws_reader is not None:
            with contextlib.suppress(BaseException):
                await self._ws_reader

    async def get(self, path: str, **options: Any) -> Response:
        """The options are those of :meth:`request`."""
        return await self.request("GET", path, **options)

    async def post(self, path: str, payload: Union[bytes, str] = b"", **options: Any) -> Response:
        return await self.request("POST", path, payload=payload, **options)

    async def put(self, path: str, payload: Union[bytes, str] = b"", **options: Any) -> Response:
        return await self.request("PUT", path, payload=payload, **options)

    async def delete(self, path: str, **options: Any) -> Response:
        return await self.request("DELETE", path, **options)

    async def request(
        self,
        method: str,
        path: str,
        *,
        payload: Union[bytes, str] = b"",
        content_format: Optional[int] = None,
        accept: Optional[int] = None,
        options: Sequence[Option] = (),
        confirmable: bool = True,
    ) -> Response:
        """Returns the response, also if its code is an error such as 4.04. Raises
        :class:`RequestError`. To stop earlier, use ``asyncio.wait_for``.

        accept: the Content-Format that you want to have.
        confirmable: False sends the request one time only.
        """
        return await self._send(self._message(method, path, payload, content_format, accept, options, confirmable))

    async def observe(
        self, path: str, *, accept: Optional[int] = None, options: Sequence[Option] = ()
    ) -> AsyncGenerator[Notification, None]:
        """The state now, and then each new state (RFC 7641). If your loop is slow, it gets only the
        newest one. The end of the loop ends the observation. The sequence ends if the server
        ends it. If the state becomes stale, for example after a restart of the server, the client
        observes again after 5 to 15 seconds."""
        message = self._message("GET", path, b"", None, accept, [*options, (OBSERVE, b"")], True)
        steps = self._exchange(message, self._channel)
        try:
            async for r, stale in steps:
                yield Notification(Response._of(raw_response(r)), stale)
        finally:
            await steps.aclose()

    async def login(self, grant: bytes) -> None:
        """Sends an access token to the device and uses its keys from now on (RFC 9203). ``grant`` is
        the payload of the answer from the authorization server."""
        handle = Handle("login", grant, secrets.token_bytes(4), secrets.token_bytes(8))
        response = await self._plain(handle.call("request"), None)
        if response["code"] != 0x41:
            raise RequestError("rejected", Response._of(raw_response(response)))
        handle.call("finish", response)
        self._channel = _Channel(handle)

    async def update(self, token: bytes) -> None:
        """Changes the rights of the login with a new token."""
        if not self._channel:
            raise ValueError("log in first")
        response = await self._plain(call("ace.update", token), self._channel)
        if response["code"] != 0x41:
            raise RequestError("rejected", Response._of(raw_response(response)))

    def close(self) -> None:
        if self._closed:
            return
        if self._ws is not None:
            s = self._core.call("release")
            self._enqueue_frames(s["send"])
            self._enqueue_close(1000, "")
            self._finish_ws("closed")
            return
        self._closed = True
        if self._timer:
            self._timer.cancel()
        if isinstance(self._transport, SecureLink):
            self._transport.close()
        else:
            close_socket(self._transport)
        for listener in self._listeners.values():
            listener.hear({"kind": "closed"})

    def _start_ws(self) -> None:
        loop = asyncio.get_running_loop()
        self._ws_writer = loop.create_task(self._write_ws())
        self._ws_reader = loop.create_task(self._read_ws())

    def _enqueue_frames(self, frames: Sequence[bytes]) -> None:
        if self._ws_queue is None or self._ws_close_queued:
            return
        for frame in frames:
            self._ws_queue.put_nowait(("frame", frame))

    def _enqueue_close(self, code: int, reason: str) -> None:
        if self._ws_queue is None or self._ws_close_queued:
            return
        self._ws_close_queued = True
        self._ws_queue.put_nowait(("close", (code, reason)))
        self._ws_queue.put_nowait(None)

    def _finish_ws(self, failure: str) -> None:
        if self._closed:
            return
        self._closed = True
        if self._ws_watchdog_handle is not None:
            self._ws_watchdog_handle.cancel()
            self._ws_watchdog_handle = None
        self._ws_req_deadlines.clear()
        if self._ws_queue is not None and not self._ws_close_queued:
            self._ws_close_queued = True
            self._ws_queue.put_nowait(None)
        reader = self._ws_reader
        if reader is not None and asyncio.current_task() is not reader:
            reader.cancel()
        terminal: Plain = {"kind": "timeout"} if failure == "timeout" else {"kind": "closed", "failure": failure}
        for listener in list(self._listeners.values()):
            listener.hear(terminal)
        self._listeners.clear()

    def _arm_ws_watchdog(self) -> None:
        if self._ws_watchdog_handle is not None:
            self._ws_watchdog_handle.cancel()
            self._ws_watchdog_handle = None
        if self._closed or (not self._listeners and not self._ws_req_deadlines):
            return
        quiet_since = self._ws_last_rx if self._ws_ping_at is None else self._ws_ping_at
        next_at = quiet_since + self._ws_timeout / 4
        for deadline in self._ws_req_deadlines.values():
            if deadline < next_at:
                next_at = deadline
        delay = max(next_at - time.monotonic(), 0.02)
        self._ws_watchdog_handle = asyncio.get_running_loop().call_later(delay, self._check_ws_watchdog)

    def _check_ws_watchdog(self) -> None:
        self._ws_watchdog_handle = None
        if self._closed:
            return
        now = time.monotonic()
        for rid, deadline in list(self._ws_req_deadlines.items()):
            if now >= deadline:
                del self._ws_req_deadlines[rid]
                self._step_ws(self._core.call("cancel", rid))
                listener = self._listeners.get(rid)
                if listener:
                    listener.hear({"kind": "timeout"})
        if self._listeners:
            if self._ws_ping_at is not None and now - self._ws_ping_at >= self._ws_timeout / 4:
                self._enqueue_close(1000, "timeout")
                self._finish_ws("timeout")
                return
            if self._ws_ping_at is None and now - self._ws_last_rx >= self._ws_timeout / 4:
                s = self._core.call("ping", secrets.token_bytes(4))
                self._enqueue_frames(s["send"])
                self._ws_ping_at = now
        self._arm_ws_watchdog()

    def _abort_ws(self, reason: str, ws_code: int) -> None:
        s = self._core.call("abort", reason)
        self._enqueue_frames(s["send"])
        self._enqueue_close(ws_code, reason[:120])
        self._finish_ws("invalid")

    async def _write_ws(self) -> None:
        assert self._ws is not None and self._ws_queue is not None
        try:
            while True:
                item = await self._ws_queue.get()
                if item is None:
                    break
                kind, payload = item
                if kind == "frame":
                    await self._ws.send(payload)
                elif kind == "close":
                    code, reason = payload
                    await self._ws.close(code=code, reason=reason)
                    break
        except Exception:
            pass
        finally:
            with contextlib.suppress(Exception):
                await self._ws.close()

    async def _read_ws(self) -> None:
        assert self._ws is not None
        try:
            while not self._closed:
                frame = await self._ws.recv()
                if self._closed:
                    return
                if isinstance(frame, str):
                    self._abort_ws("text frame", 1003)
                    return
                if not isinstance(frame, (bytes, bytearray)):
                    self._abort_ws("unsupported frame", 1003)
                    return
                self._ws_last_rx = time.monotonic()
                self._ws_ping_at = None
                self._step_ws(self._core.call("receive", bytes(frame)))
        except asyncio.CancelledError:
            return
        except Exception:
            if not self._closed:
                self._finish_ws("closed")

    def _step_ws(self, step: Plain) -> None:
        self._enqueue_frames(step["send"])
        for rid in step["progress"]:
            if rid in self._ws_req_deadlines:
                self._ws_req_deadlines[rid] = time.monotonic() + self._ws_timeout
        for event in step["events"]:
            kind = event["kind"]
            if kind == "closed":
                reason = str(event.get("reason", "closed"))[:120]
                self._enqueue_close(1002, reason)
                self._finish_ws("invalid")
                return
            if kind in ("response", "failed"):
                self._ws_req_deadlines.pop(event["id"], None)
                listener = self._listeners.get(event["id"])
                if listener:
                    listener.hear(event)
        if step["finished"] and not self._closed:
            self._enqueue_close(1000, "")
            self._finish_ws("closed")

    # asyncio calls these

    def connection_made(self, transport: Any) -> None:
        self._transport = transport

    def datagram_received(self, data: bytes, addr: Any) -> None:
        if not self._closed:
            self._step(self._core.call("receive", data, _now()))

    def error_received(self, exc: Exception) -> None:
        """For example a closed port. The server can start later, so the client goes on."""

    def _handshake_failed(self, cause: str) -> None:
        for listener in self._listeners.values():
            listener.hear({"kind": "handshake", "cause": cause})

    def _message(
        self,
        method: str,
        path: str,
        payload: Union[bytes, str],
        content_format: Optional[int],
        accept: Optional[int],
        options: Sequence[Option],
        confirmable: bool,
    ) -> Plain:
        if method not in METHODS:
            raise ValueError(f"unknown method {method!r}")
        if path.startswith("/"):
            all_ = [*self._base, *call("uri.options", path)]
        elif self._proxy:
            all_ = call("uri.proxy", path)
        else:
            raise ValueError("a path starts with /, and a full address needs a proxy")
        all_ = [*all_, *options]
        if content_format is not None:
            all_.append((CONTENT_FORMAT, _uint(content_format)))
        if accept is not None:
            all_.append((ACCEPT, _uint(accept)))
        body = payload.encode() if isinstance(payload, str) else payload
        return {"code": METHODS[method], "options": all_, "payload": body, "confirmable": confirmable}

    async def _send(self, message: Plain) -> Response:
        return Response._of(raw_response(await self._plain(message, self._channel)))

    async def _plain(self, message: Plain, channel: Optional[_Channel]) -> Plain:
        steps = self._exchange(message, channel)
        try:
            async for response, _ in steps:
                return response
        finally:
            await steps.aclose()
        raise RequestError("closed")

    async def _exchange(self, message: Plain, channel: Optional[_Channel]) -> Any:
        last = None
        steps = self._raw(message, channel)
        try:
            async for answer in steps:
                if answer:
                    last = await self._join(channel, message, answer) if channel else answer
                    yield last, False
                elif last:
                    yield last, True
        finally:
            await steps.aclose()

    async def _raw(self, message: Plain, channel: Optional[_Channel]) -> Any:
        """Gives the answers. None: the last one is too old, and the client asks again."""
        observes = _find(message, OBSERVE) is not None
        plain = message
        tries, stale = 0, False
        while True:
            tries += 1
            sealed, number = await channel.protect(plain) if channel else (plain, 0)
            if self._closed:
                if channel:
                    channel.handle.call("forget", number)
                raise RequestError("closed")
            step = self._core.call("request", sealed) if self._ws is not None else self._core.call("send", sealed, _now())
            id, listener = step["id"], _Listener()
            self._listeners[id] = listener
            try:
                if self._ws is not None:
                    self._ws_req_deadlines[id] = time.monotonic() + self._ws_timeout
                    self._step_ws(step)
                    self._arm_ws_watchdog()
                else:
                    self._step(step)
                until: Optional[float] = None
                while True:
                    try:
                        left = None if until is None else max(until - time.monotonic(), 0)
                        event = await asyncio.wait_for(listener.next(), left)
                    except asyncio.TimeoutError:
                        event = {"kind": "timeout" if stale else "stale"}
                    else:
                        # The core cannot see the Max-Age inside the encryption.
                        if channel and event["kind"] == "stale":
                            continue
                    kind = event["kind"]
                    if kind == "stale":
                        stale = True
                        yield None
                        # The new state can be on its way. 5 to 15 seconds: RFC 7641 section 3.3.1.
                        until = time.monotonic() + random.uniform(5, 15)
                        continue
                    # The server can have lost the observation, or it is off for some time.
                    if kind == "timeout" and stale and not self._closed:
                        tries = 0
                        break
                    if kind == "handshake":
                        raise RequestError("handshake") from ConnectionError(event["cause"])
                    if kind == "closed":
                        raise RequestError(event.get("failure", "closed"))
                    if kind != "response":
                        raise RequestError("invalid" if kind == "failed" else kind)
                    outer = event["response"]
                    answer = self._unprotect(channel, number, outer) if channel else outer
                    echo = _find(answer, ECHO) if answer else None
                    if answer is None or (channel and answer["code"] == 0x81 and echo is not None):
                        if tries >= MAX_TRIES:
                            raise RequestError("rejected", Response._of(raw_response(answer)) if answer else None)
                        # The server wants to see that the request is new, or it has new keys.
                        if echo is not None:
                            plain = {**message, "options": [*message["options"], (ECHO, echo)]}
                        break
                    observed = _find(answer, OBSERVE) is not None
                    good = answer["code"] >> 5 == 2
                    asks_proof = channel and _find(outer, ECHO) is not None
                    if observes and good and not observed and asks_proof and tries < MAX_TRIES:
                        # The server does not know our address yet, so it did not register us. The
                        # core sends the proof with the next request, and that must be a new one:
                        # a copy is a replay.
                        break
                    stale, until = False, None
                    if channel and observed:
                        age = _find(answer, MAX_AGE)
                        until = time.monotonic() + (60 if age is None else int.from_bytes(age, "big"))
                    yield answer
                    if not (observes and good and observed):
                        return
            finally:
                self._listeners.pop(id, None)
                self._ws_req_deadlines.pop(id, None)
                if not self._closed:
                    if self._ws is not None:
                        self._step_ws(self._core.call("cancel", id))
                        self._arm_ws_watchdog()
                    else:
                        self._step(self._core.call("cancel", id, _now()))
                if channel:
                    channel.handle.call("forget", number)

    @staticmethod
    def _unprotect(channel: _Channel, number: int, response: Plain) -> Optional[Plain]:
        """None: the server has new keys, and the request must go out again."""
        try:
            r = channel.handle.call("unprotect", number, response, secrets.token_bytes(8))
        except ValueError as e:
            raise RequestError("unprotected", Response._of(raw_response(response))) from e
        return r.get("response")

    async def _join(self, channel: _Channel, message: Plain, first: Plain) -> Plain:
        """Gets the other blocks of a large response, if the server made blocks inside the
        encryption."""
        part, block = first, _block(first)
        if block is None or not (block[0] or block[1]):
            return first
        # Only for these methods, a second request changes nothing. For the others, the server keeps
        # the answer, and the tag says which one. A request for block 0 would run the command again.
        command = message["code"] not in (METHODS["GET"], METHODS["FETCH"])
        options = [o for o in message["options"] if o[0] not in (OBSERVE, BLOCK2)]
        if command:
            options += [o for o in first["options"] if o[0] == ETAG]
            message = {**message, "payload": b""}

        async def ask(num: int, szx: int) -> Plain:
            steps = self._raw({**message, "options": [*options, (BLOCK2, _uint(num * 16 + szx))]}, channel)
            try:
                async for answer in steps:
                    if answer:
                        return answer
            finally:
                await steps.aclose()
            raise RequestError("closed")

        for _ in range(MAX_TRIES):
            head, szx, body = part, block[2], b""
            num = 0
            while block and block[0] == num and block[2] == szx and _tag(part) == _tag(head):
                more = block[1]
                body += part["payload"]
                if len(body) > self._max_body or (more and len(part["payload"]) != 16 << szx):
                    raise RequestError("invalid")
                if not more:
                    # The options of the body that was complete, and the Observe option of the notification.
                    kept = [o for o in head["options"] if o[0] not in (BLOCK2, OBSERVE)]
                    kept += [o for o in first["options"] if o[0] == OBSERVE]
                    return {"code": head["code"], "options": kept, "payload": body}
                num += 1
                part = await ask(num, szx)
                block = _block(part)
            if command:
                raise RequestError("invalid")
            # The resource changed between two blocks.
            if part["code"] >> 5 != 2:
                return part
            part = await ask(0, szx)
            block = _block(part)
            if part["code"] >> 5 != 2 or block is None:
                return part
        raise RequestError("invalid")

    def _step(self, step: Plain) -> None:
        # The protocol repeats what is lost, also if a send fails.
        for data in step["send"]:
            self._transport.sendto(data)
        for event in step["events"]:
            # The server can have lost the session, for example after a restart.
            if event["kind"] == "timeout" and isinstance(self._transport, SecureLink):
                self._transport.reset()
            listener = self._listeners.get(event["id"])
            if listener:
                listener.hear(event)
        if self._timer:
            self._timer.cancel()
            self._timer = None
        if step.get("at") is not None:
            delay = max(step["at"] - _now(), 1) / 1000
            self._timer = asyncio.get_running_loop().call_later(delay, self._poll)

    def _poll(self) -> None:
        if not self._closed:
            self._step(self._core.call("poll", _now()))


def _find(m: Plain, number: int) -> Optional[bytes]:
    return next((v for n, v in m["options"] if n == number), None)


def _block(m: Plain) -> Optional[Tuple[int, bool, int]]:
    """(number, more, size exponent)"""
    value = _find(m, BLOCK2)
    if value is None:
        return None
    n = int.from_bytes(value, "big")
    if len(value) > 3 or n & 7 == 7:
        raise RequestError("invalid")
    return n >> 4, bool(n & 8), n & 7


def _tag(m: Plain) -> Tuple[int, Optional[bytes]]:
    return m["code"], _find(m, ETAG)

