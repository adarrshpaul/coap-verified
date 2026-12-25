"""DNS over CoAP (RFC 9953)."""

from __future__ import annotations

import asyncio
import logging
import secrets
import urllib.request
from typing import Any, Awaitable, Callable, Optional, Union

from ._app import Request, Response
from ._socket import close_socket
from ._values import call, plain_of, raw_response
from .client import Client

log = logging.getLogger("coap_verified")

DNS_MESSAGE = 553
"""The Content-Format."""

Resolver = Callable[[bytes], Awaitable[bytes]]
"""Sends one DNS message to a DNS server. It has the ID 0, as DNS over HTTPS wants it."""

_TYPES = {"A": 1, "AAAA": 28}


def query(name: str, type: Union[str, int] = "AAAA") -> bytes:
    """A question for one name, as bytes. ``type`` is ``A``, ``AAAA`` or a number."""
    return call("dns.query", name, _TYPES[type] if isinstance(type, str) else type)


async def ask(client: Client, query: bytes, path: str = "/") -> Optional[bytes]:
    """Asks a DNS server over CoAP. Returns the DNS message with the correct times, or None if the
    answer is not one for this question."""
    m = call("dns.request", query)
    options = [(n, v) for n, v in m["options"]]
    r = await client.request("FETCH", path, payload=m["payload"], options=options)
    return call("dns.answer", query, plain_of(r._raw()))


def handler(resolver: Resolver, *, max_open: int = 1000) -> Callable[[Request], Awaitable[Response]]:
    """A handler that answers DNS questions: ``app.route("FETCH", "/")(handler(resolver))``.

    If the resolver fails, the client gets the DNS answer SERVFAIL. At most ``max_open`` questions
    run at the same time, and the next one gets 5.03.
    """
    open_ = 0

    async def answer(request: Request) -> Response:
        nonlocal open_
        asked = call("dns.question", {"method": 5, "options": request.options, "payload": request.payload})
        if asked.get("response"):
            return Response._of(raw_response(asked["response"]))
        if open_ >= max_open:
            return Response(code="5.03")
        open_ += 1
        try:
            found = await resolver(asked["query"])
        except Exception:
            log.exception("DNS question failed")
            found = b""
        finally:
            open_ -= 1
        return Response._of(raw_response(call("dns.response", asked["query"], found)))

    return answer


def https_resolver(url: str, timeout: float = 5.0) -> Resolver:
    """Uses a DNS server over HTTPS (RFC 8484). It works in cloud functions too."""
    if not url.startswith("https://"):
        raise ValueError("the address must start with https://")
    kind = "application/dns-message"

    def send(query: bytes) -> bytes:
        request = urllib.request.Request(url, query, {"content-type": kind, "accept": kind})
        with urllib.request.urlopen(request, timeout=timeout) as r:
            return r.read(65_536)

    return lambda query: asyncio.to_thread(send, query)


class _Question(asyncio.DatagramProtocol):
    def __init__(self, id: bytes, answer: asyncio.Future) -> None:
        self._id, self._answer = id, answer

    def datagram_received(self, data: bytes, addr: Any) -> None:
        if data[:2] == self._id and not self._answer.done():
            self._answer.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self._answer.done():
            self._answer.set_exception(exc)


def udp_resolver(address: str, port: int = 53, timeout: float = 5.0) -> Resolver:
    """Uses a DNS server over UDP. Each question has its own port and a random ID, so that an
    attacker who sends false answers must guess both."""

    async def resolve(query: bytes) -> bytes:
        loop = asyncio.get_running_loop()
        id, answer = secrets.token_bytes(2), loop.create_future()
        # The system then drops datagrams from each other address.
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _Question(id, answer), remote_addr=(address, port)
        )
        try:
            transport.sendto(id + query[2:])
            return await asyncio.wait_for(answer, timeout)
        finally:
            close_socket(transport)

    return resolve
