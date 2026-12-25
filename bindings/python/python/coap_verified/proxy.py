"""A proxy with a cache, from CoAP to CoAP (RFC 7252 section 5.7)."""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import logging
import secrets
import socket
from typing import Any, Awaitable, Callable, Dict, Optional, Sequence, Set, Union

from ._app import Request, Response, _address, _is_loopback, _now, _peer
from ._socket import close_socket
from ._values import Handle, call, plain_of, raw_request, settings

log = logging.getLogger("coap_verified")

Permit = Callable[[str, str, int], Union[bool, Awaitable[bool]]]


class _Socket(asyncio.DatagramProtocol):
    def __init__(self, receive: Callable[[str, bytes], None]) -> None:
        self._receive = receive

    def datagram_received(self, data: bytes, addr: Any) -> None:
        host, port = _peer(addr)
        self._receive(f"{port} {host}", data)

    def error_received(self, exc: Exception) -> None:
        """The protocol repeats what is lost."""


def _is_v6(host: str) -> bool:
    try:
        return ipaddress.ip_address(host.partition("%")[0]).version == 6
    except ValueError:
        return False


class ProxyServer:
    """Made by :func:`serve_proxy`."""

    def __init__(self, proxy: Handle, allow_internal: bool, permit: Optional[Permit], reverse: Any) -> None:
        self._proxy, self._allow, self._permit, self._reverse = proxy, allow_internal, permit, reverse
        self._clients: Any = None
        self._servers: Dict[bool, Any] = {}
        self._timer: Optional[asyncio.TimerHandle] = None
        self._tasks: Set[asyncio.Task] = set()
        self._closed = False

    async def _start(self, host: str, port: int) -> None:
        loop = asyncio.get_running_loop()

        def receiver(name: str) -> Callable[[], _Socket]:
            return lambda: _Socket(lambda peer, data: self._run(name, peer, data))

        try:
            self._clients, _ = await loop.create_datagram_endpoint(receiver("client"), local_addr=(host, port))
            self._servers[False], _ = await loop.create_datagram_endpoint(receiver("server"), local_addr=("0.0.0.0", 0))
            try:
                self._servers[True], _ = await loop.create_datagram_endpoint(receiver("server"), local_addr=("::", 0))
            except OSError:
                pass  # There is no IPv6 here.
        except BaseException:
            self.close()
            raise

    @property
    def port(self) -> int:
        return self._clients.get_extra_info("sockname")[1]

    def close(self) -> None:
        self._closed = True
        if self._timer:
            self._timer.cancel()
        for task in self._tasks:
            task.cancel()
        for transport in [self._clients, *self._servers.values()]:
            if transport:
                close_socket(transport)

    def _run(self, name: str, *args: Any) -> None:
        if self._closed:
            return
        step = self._proxy.call(name, _now(), *args)
        for a in step["actions"]:
            peer = a.get("client", a.get("server"))
            if peer is None:
                task = asyncio.get_running_loop().create_task(self._forward(a))
                self._tasks.add(task)
                task.add_done_callback(self._tasks.discard)
                continue
            port, _, host = peer.partition(" ")
            transport = self._clients if "client" in a else self._servers.get(_is_v6(host))
            if transport:
                transport.sendto(a["bytes"], _address((host, int(port))))
        if self._timer:
            self._timer.cancel()
            self._timer = None
        if step.get("at") is not None:
            delay = max(step["at"] - _now(), 1) / 1000
            self._timer = asyncio.get_running_loop().call_later(delay, self._run, "poll")

    async def _forward(self, a: Dict[str, Any]) -> None:
        try:
            found = await self._route(a)
        except Exception:
            log.exception("CoAP proxy failed")
            found = Response(code="5.00")
        if isinstance(found, str):
            self._run("forward", a["id"], found)
        else:
            self._run("complete", a["id"], plain_of(found._raw()))

    async def _route(self, a: Dict[str, Any]) -> Union[str, Response]:
        if a.get("host") is not None:
            if a.get("port") is None:
                return Response(code="5.05")
            return await self._find(a["host"], a["port"], False)
        server = None
        if self._reverse:
            method, path, query, options, payload = raw_request(a["request"])
            pairs = (q.partition("=") for q in query)
            names = {1: "GET", 2: "POST", 3: "PUT", 4: "DELETE", 5: "FETCH", 6: "PATCH", 7: "IPATCH"}
            fields = {key: value for key, _, value in pairs}
            server = self._reverse(Request(names[method], tuple(path), fields, tuple(options), payload))
        if server is None:
            return Response(b"no such resource", "4.04")
        uri = call("uri.parse", server)
        return await self._find(uri["host"], uri["port"], True)

    async def _find(self, name: str, port: int, chosen: bool) -> Union[str, Response]:
        """The proxy uses exactly the address that this checks, so a second lookup cannot change it."""
        try:
            found = await asyncio.get_running_loop().getaddrinfo(name, port, type=socket.SOCK_DGRAM)
        except (OSError, UnicodeError):
            return Response(b"unknown host", "5.02")
        for family, _, _, _, addr in found:
            address = _peer(addr)[0]
            usable = family == socket.AF_INET or (family == socket.AF_INET6 and True in self._servers)
            if usable and (chosen or self._allow or not call("uri.internal", address)):
                break
        else:
            return Response(b"not a public address", "4.03")
        if self._permit and not chosen:
            allowed = self._permit(name, address, port)
            if inspect.isawaitable(allowed):
                allowed = await allowed
            if allowed is not True:
                return Response(code="4.03")
        return f"{port} {address}"


async def serve_proxy(
    host: str = "127.0.0.1",
    port: int = 5683,
    *,
    insecure: bool = False,
    allow_internal: bool = False,
    permit: Optional[Permit] = None,
    reverse: Optional[Callable[[Request], Optional[str]]] = None,
    verify_addresses: Optional[bool] = None,
    name: str = "proxy",
    hosts: Sequence[str] = (),
    hop_limit: int = 16,
    max_cache_entries: int = 1000,
    max_cache_bytes: int = 8 * 1024 * 1024,
    timeout: float = 50.0,
    max_servers: int = 1000,
    max_body: int = 1024 * 1024,
) -> ProxyServer:
    """Starts a proxy on the running event loop. Clients that observe the same resource share one
    observation.

    insecure: an address that other computers can reach needs True: there is no encryption to the
        proxy.
    allow_internal: permits servers on this computer and on local networks. A stranger could use the
        proxy to reach them.
    permit: called with the name from the request, the address that the proxy found for it, and the
        port. Any result but True refuses the server.
    reverse: for requests that do not name a server: returns the address of one, for example
        ``coap://10.0.0.7:5683``, or None for a 4.04. The clients then need no proxy options.
        ``allow_internal`` and ``permit`` do not apply, because you choose the server and not a
        client.
    verify_addresses: see :meth:`App.serve_udp`. Default: True, except on a loopback address.
    name: for the text of a 5.08 response, without spaces.
    hosts: the names and addresses of this proxy itself, in lower case.
    timeout: seconds. Then the client gets a 5.04.
    """
    if not insecure and not _is_loopback(host):
        raise ValueError(f"{host} is open to the network without encryption: use insecure=True")
    options = settings(
        verify_addresses=not _is_loopback(host) if verify_addresses is None else verify_addresses,
        reverse=reverse is not None,
        name=name,
        hosts=list(hosts),
        hop_limit=hop_limit,
        max_cache_entries=max_cache_entries,
        max_cache_bytes=max_cache_bytes,
        timeout_ms=int(timeout * 1000),
        max_servers=max_servers,
        max_body=max_body,
    )
    proxy = ProxyServer(Handle("proxy", options, secrets.token_bytes(16)), allow_internal, permit, reverse)
    await proxy._start(host, port)
    return proxy
