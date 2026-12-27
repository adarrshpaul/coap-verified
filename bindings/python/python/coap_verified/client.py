"""A CoAP client for asyncio."""

from __future__ import annotations

import asyncio
import random
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, AsyncGenerator, Dict, Optional, Protocol, Sequence, Tuple, Union

from ._app import CONTENT_FORMAT, OBSERVE, Option, Response, _now, _uint
from ._dtls import Certificates, SecureLink, SharedKey
from ._secure import _call
from ._socket import close_socket
from ._values import Handle, call, raw_response

METHODS = {"GET": 1, "POST": 2, "PUT": 3, "DELETE": 4, "FETCH": 5, "PATCH": 6, "IPATCH": 7}
ETAG, MAX_AGE, ACCEPT, BLOCK2, OSCORE, ECHO = 4, 14, 17, 23, 9, 252
MAX_TRIES = 4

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
    max_body: int = 1024 * 1024,
    proxy: bool = False,
) -> Client:
    """A client for one server. ``uri`` is for example ``coap://192.0.2.1`` or
    ``coap://lamp.example:5683``.

    It repeats lost messages, joins large bodies from blocks, and answers the address checks of a
    server. Without ``dtls``, ``keys`` or :meth:`Client.login`, there is no encryption.
    ``coaps://`` needs ``dtls``.

    proxy: the server is a proxy. Requests can then have a full address,
        ``coap://other.example/path``.
    """
    target = call("uri.parse", uri)
    if target["scheme"] not in ("coap", "coaps"):
        raise ValueError(f"{target['scheme']} is not possible here, only coap and coaps")
    if (target["scheme"] == "coaps") != (dtls is not None):
        raise ValueError("coaps:// and the argument dtls belong together")
    if any(n != 3 for n, _ in target["options"]):
        raise ValueError("give the path to each request")
    channel = await _channel(keys) if keys else None
    options = [(n, v) for n, v in target["options"]]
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


class _Listener:
    """Only the newest state has a meaning."""

    def __init__(self) -> None:
        self.newest: Optional[Plain] = None
        self.changed = asyncio.Event()

    def hear(self, event: Plain) -> None:
        self.newest = event
        self.changed.set()

    async def next(self) -> Plain:
        await self.changed.wait()
        self.changed.clear()
        assert self.newest is not None
        return self.newest


class Client(asyncio.DatagramProtocol):
    """Made by :func:`connect`. ``async with`` closes it at the end."""

    def __init__(self, base: Sequence[Option], channel: Optional[_Channel], max_body: int, proxy: bool) -> None:
        self._base, self._channel, self._max_body, self._proxy = list(base), channel, max_body, proxy
        # Always OSCORE: the server can answer with encryption only after a login.
        self._core = Handle("client", secrets.token_bytes(8), max_body, [OSCORE])
        self._listeners: Dict[int, _Listener] = {}
        self._timer: Optional[asyncio.TimerHandle] = None
        self._transport: Any = None
        self._closed = False

    async def __aenter__(self) -> Client:
        return self

    async def __aexit__(self, *_: Any) -> None:
        self.close()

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
        self._closed = True
        if self._timer:
            self._timer.cancel()
        if isinstance(self._transport, SecureLink):
            self._transport.close()
        else:
            close_socket(self._transport)
        for listener in self._listeners.values():
            listener.hear({"kind": "closed"})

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
            step = self._core.call("send", sealed, _now())
            id, listener = step["id"], _Listener()
            self._listeners[id] = listener
            try:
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
                    if kind == "timeout" and stale:
                        tries = 0
                        break
                    if kind == "handshake":
                        raise RequestError("handshake") from ConnectionError(event["cause"])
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
                del self._listeners[id]
                if not self._closed:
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

