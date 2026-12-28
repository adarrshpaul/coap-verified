"""CoAP over DTLS 1.2 and 1.3 (``coaps``)."""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Dict, Mapping, Optional, Tuple, Union

from ._app import Sender, UdpServer, _address, _now, _peer
from ._socket import close_socket
from ._values import Handle

if TYPE_CHECKING:
    from ._app import App
    from .client import Client

log = logging.getLogger("coap_verified")


@dataclass(frozen=True)
class SharedKey:
    """A secret that the server has too. At least 16 random bytes. DTLS 1.2."""

    identity: str
    key: bytes = field(repr=False)


@dataclass(frozen=True)
class Certificate:
    """PEM. ``chain`` starts with the certificate of this side. ECDSA only, not RSA."""

    chain: str
    key: str = field(repr=False)


@dataclass(frozen=True)
class Certificates:
    """DTLS 1.3, or 1.2 if the server has nothing newer."""

    ca: str
    """PEM: the authority of the server. There is no default."""
    certificate: Optional[Certificate] = None
    """Our own, if the server asks who we are."""
    server: Optional[str] = None
    """The name in the certificate of the server. Default: the host of the address."""


def _plain(c: Optional[Certificate]) -> Optional[Dict[str, str]]:
    return {"chain": c.chain, "key": c.key} if c else None


class SecureLink(asyncio.DatagramProtocol):
    """Between the client and its socket. It makes a new session if the old one ended."""

    def __init__(self, client: Client, dtls: Union[SharedKey, Certificates], host: str) -> None:
        self.client = client
        self._settings = (
            {"identity": dtls.identity, "key": dtls.key}
            if isinstance(dtls, SharedKey)
            else {"server": dtls.server or host, "ca": dtls.ca, "certificate": _plain(dtls.certificate)}
        )
        self._socket: Any = None
        self._timer: Optional[asyncio.TimerHandle] = None
        self._connected = self._closed = False
        self._dtls: Optional[Handle] = None
        # Refuses wrong settings before there is a socket.
        self._start()

    def _start(self) -> None:
        self._dtls = Handle("dtls.client", self._settings, _now())
        self._connected = False

    # asyncio calls these

    def connection_made(self, transport: Any) -> None:
        self._socket = transport
        self.client.connection_made(self)
        self._run("poll")

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self._run("receive", data)

    def error_received(self, exc: Exception) -> None:
        """The protocol repeats what is lost."""

    # The client calls these

    def sendto(self, data: bytes) -> None:
        if self._closed:
            return
        if self._dtls is None:
            self._start()
        self._run("send", data)

    def reset(self) -> None:
        self._run("close")
        self._end()

    def close(self) -> None:
        if not self._closed:
            self.reset()
            self._closed = True
            close_socket(self._socket)

    def _end(self) -> None:
        if self._timer:
            self._timer.cancel()
        self._timer = self._dtls = None

    def _run(self, name: str, *args: Any) -> None:
        if self._dtls is None:
            return
        step = self._dtls.call(name, *args, _now())
        for data in step["send"]:
            self._socket.sendto(data)
        if self._timer:
            self._timer.cancel()
            self._timer = None
        if step.get("at") is not None:
            delay = max(step["at"] - _now(), 1) / 1000
            self._timer = asyncio.get_running_loop().call_later(delay, self._run, "poll")
        for event in step["events"]:
            kind, detail = event["kind"], event.get("detail")
            if kind == "connected":
                self._connected = True
            elif kind == "message":
                self.client.datagram_received(detail, None)
            elif kind == "closed":
                failed = not self._connected and not self._closed
                self._end()
                if failed:
                    self.client._handshake_failed(detail or "the server closed the session")


@dataclass(frozen=True)
class Session:
    """A device that connected."""

    identity: Optional[str]
    sender: Sender
    version: str
    """``1.2`` or ``1.3``"""


class DtlsServer(UdpServer):
    """Made by :meth:`App.serve_dtls`."""

    # In the endpoint, the peer is (number of the session + space + name of the device, 0).

    def __init__(
        self, app: App, max_body: int, settings: Dict[str, Any], on_connect: Optional[Callable[[Session], Any]]
    ) -> None:
        self._dtls = Handle("dtls.server", settings, _now())
        self._sessions: Dict[int, Session] = {}
        # Another server can have a session with the same number.
        self._name = uuid.uuid4().hex
        self._on_connect = on_connect
        self._dtls_timer: Optional[asyncio.TimerHandle] = None
        super().__init__(app, max_body, True)

    def add_device(self, name: str, key: bytes) -> None:
        """Adds a device or changes its key. Sessions with an old key end."""
        self._step(self._dtls.call("add", name, key))

    def remove_device(self, name: str) -> None:
        """Removes the key and ends the sessions. A device with a certificate can connect again:
        refuse it in ``authorize``."""
        self._step(self._dtls.call("remove", name))

    def close(self) -> None:
        if self._closed:
            return
        for session in list(self._sessions):
            self._step(self._dtls.call("close", session))
        if self._dtls_timer:
            self._dtls_timer.cancel()
        super().close()

    def datagram_received(self, data: bytes, addr: Any) -> None:
        if self._closed:
            return
        host, port = _peer(addr)
        self._step(self._dtls.call("receive", f"{port} {host}", data, _now()))

    def _send(self, peer: Tuple[str, int], data: bytes) -> None:
        if not self._closed:
            self._step(self._dtls.call("send", _number(peer), data, _now()))

    def _who(self, peer: Tuple[str, int], token: bytes) -> Tuple[Sender, Optional[str]]:
        session = self._sessions.get(_number(peer))
        if session is None:
            return Sender("", 0, token), None
        return session.sender._replace(token=token), session.identity

    def _sender_of(self, session: int) -> Sender:
        port, _, host = (self._dtls.call("address", session) or "0 ").partition(" ")
        return Sender(host, int(port), b"", f"{self._name} {session}")

    def _step(self, step: Dict[str, Any]) -> None:
        for to, data in step["send"]:
            port, _, host = to.partition(" ")
            self._transport.sendto(data, _address((host, int(port))))
        if self._dtls_timer:
            self._dtls_timer.cancel()
            self._dtls_timer = None
        if step.get("at") is not None and not self._closed:
            delay = max(step["at"] - _now(), 1) / 1000
            self._dtls_timer = asyncio.get_running_loop().call_later(delay, self._dtls_poll)
        for event in step["events"]:
            kind, id, detail = event["kind"], event["session"], event.get("detail")
            known = self._sessions.get(id)
            peer = (f"{id} {(known and known.identity) or ''}", 0)
            if kind == "connected":
                session = Session(detail or None, self._sender_of(id), "1.3" if event["version"] == 13 else "1.2")
                self._sessions[id] = session
                if self._on_connect:
                    try:
                        self._on_connect(session)
                    except Exception:
                        log.exception("on_connect failed")
            elif kind == "moved":
                old = self._sessions[id]
                self._sessions[id] = Session(old.identity, self._sender_of(id), old.version)
                self._endpoint.distrust(peer)
            elif kind == "closed":
                self._sessions.pop(id, None)
                self._endpoint.end_peer(peer)
            elif kind == "message":
                # Without a proof of the new address, the endpoint asks for one before a large answer.
                if event["proven"]:
                    self._endpoint.trust(peer, _now())
                self._receive(peer, detail)

    def _dtls_poll(self) -> None:
        self._step(self._dtls.call("poll", _now()))


def _number(peer: Tuple[str, int]) -> int:
    return int(peer[0].partition(" ")[0])


async def serve(
    app: App,
    host: str,
    port: int,
    devices: Mapping[str, bytes],
    certificate: Optional[Certificate],
    client_ca: Optional[str],
    max_body: int,
    max_sessions: Optional[int],
    idle: Optional[float],
    on_connect: Optional[Callable[[Session], Any]],
) -> DtlsServer:
    settings = {
        "certificate": _plain(certificate),
        "client_ca": client_ca,
        "max_sessions": max_sessions,
        "idle_ms": None if idle is None else int(idle * 1000),
    }
    server = DtlsServer(app, max_body, settings, on_connect)
    try:
        for name, key in devices.items():
            server._dtls.call("add", name, key)
        await asyncio.get_running_loop().create_datagram_endpoint(lambda: server, local_addr=(host, port))
    except BaseException:
        server._leave()
        raise
    return server
