"""A resource directory (RFC 9176): devices register, and clients find them."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import secrets
from typing import Any, Callable, List, Optional, Sequence, Set, Tuple

from . import _core
from ._app import OBSERVE, App, ContentFormat, Host, RawResponse, Response, Sender, _now
from ._values import Handle, plain_of, raw_response, request_of
from .client import Client, RequestError, _connect

log = logging.getLogger("coap_verified")


class ResourceDirectory(App):
    """Devices register at ``/rd``, and clients find them at ``/rd-lookup/ep`` and
    ``/rd-lookup/res``. Clients can observe a lookup. It is an ``App``, so you can add routes, and
    put ``TokenApp`` or ``RenewApp`` around it.

    Only the owner of a registration can change it: ``request.identity``, or without encryption the
    IP address, which protects against accidents only. All is in the memory of this process, so use
    it for a server on UDP and not for cloud functions.

    max_per_owner: registrations for one owner.
    max_bytes: for all registrations together.
    keep: seconds that an ended registration stays reserved for its owner.
    fresh: a change needs a proof that the request is new, with an Echo option (RFC 9175). Without
        encryption the proof protects nothing, and some clients do not have the option: then use
        False.
    simple: accept the simple registration (RFC 9176 section 5.1): the directory asks the sender for
        its links. A request with a false address then registers a device that did not ask for it, so
        permit it only in a network that you trust.
    Other options are those of ``App``.
    """

    def __init__(
        self,
        *,
        max_registrations: int = 10_000,
        max_per_owner: int = 100,
        max_bytes: int = 16 * 1024 * 1024,
        keep: float = 86_400,
        fresh: bool = True,
        simple: bool = False,
        **options: Any,
    ) -> None:
        super().__init__(**options)
        self._simple = simple
        limits = {
            "max_registrations": max_registrations,
            "max_per_owner": max_per_owner,
            "max_bytes": max_bytes,
            "keep_ms": int(keep * 1000),
            "fresh": fresh,
        }
        self._directory = Handle("directory", limits, secrets.token_bytes(8))
        self._version = self._directory.call("version")
        self._last = _now()
        self._end: Optional[asyncio.TimerHandle] = None
        self._tasks: Set[asyncio.Task] = set()

    @property
    def size(self) -> int:
        """Registrations, with those that are over but still reserved."""
        return self._directory.call("size")

    async def _dispatch(
        self,
        raw: _core.RawRequest,
        identity: Optional[str] = None,
        can_observe: bool = False,
        id: Optional[str] = None,
        sender: Optional[Sender] = None,
    ) -> RawResponse:
        path = raw[1]
        # The own routes, `authorize` and its errors are those of each app.
        r = await super()._dispatch(raw, identity, can_observe, id, sender)
        if self._discovery and path == [".well-known", "core"] and r[0] == 0x45:
            known = ",".join(filter(None, [r[2].decode(), self._directory.call("links")]))
            return Response(known.encode(), content_format=ContentFormat.LINK_FORMAT)._raw()
        mine = path[:1] in (["rd"], ["rd-lookup"]) or (self._simple and path == [".well-known", "rd"])
        if not mine or r[0] != 0x84:
            return r
        if sender is None:
            return Response(b"the address of the sender is not known here", "5.01")._raw()
        who = _sender_fields(identity, sender)
        answer = self._directory.call("handle", request_of(raw), *who, _now())
        if not answer:
            return r
        if "fetch" in answer:
            links = await _links_of(sender)
            if links is None:
                self._directory.call("forget", answer["fetch"])
                r = Response(b"no list of resources", "5.02")._raw()
            else:
                r = raw_response(self._directory.call("finish", answer["fetch"], *who, _now(), links))
        else:
            r = raw_response(answer["response"])
        self._update()
        if can_observe and path[0] == "rd-lookup" and r[0] >> 5 == 2:
            r[1].append((OBSERVE, b""))
        return r

    def _attach(self, host: Host) -> Callable[[], None]:
        leave = super()._attach(host)
        self._schedule()

        def end() -> None:
            leave()
            self._schedule()

        return end

    def _update(self) -> None:
        """Tells the observers if something changed or ended."""
        time = _now()
        ended = self._directory.call("poll", self._last, time)
        self._last = time
        version = self._directory.call("version")
        if ended or version != self._version:
            self._version = version
            task = asyncio.get_running_loop().create_task(self._tell())
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        self._schedule()

    async def _tell(self) -> None:
        # First the answer to the request that changed it.
        await asyncio.sleep(0)
        try:
            for host in list(self._hosts):
                for to in host.observers():
                    if to.raw[1][:1] == ["rd-lookup"]:
                        host.send(to, await self._dispatch(to.raw, to.identity, True, None, to.sender))
        except Exception:
            log.exception("CoAP notification failed")

    def _schedule(self) -> None:
        if self._end:
            self._end.cancel()
            self._end = None
        at = self._directory.call("deadline", _now()) if self._hosts else None
        if at is not None:
            wait = min(max(at - _now(), 1) / 1000, 86_400)
            self._end = asyncio.get_running_loop().call_later(wait, self._update)


def _sender_fields(identity: Optional[str], sender: Sender) -> Tuple[bytes, str, Optional[int]]:
    """The owner, the address and the network of a sender."""
    ip, _, scope = sender.host.partition("%")
    # Nobody can choose a name that looks like an address.
    owner = f"ip {ip}" if identity is None else f"id {identity}"
    host = f"[{ip}]" if ipaddress.ip_address(ip).version == 6 else ip
    base = f"coap://{host}" if sender.port == 5683 else f"coap://{host}:{sender.port}"
    return owner.encode(), base, int(scope) if scope.isdigit() else None


async def _links_of(sender: Sender) -> Optional[bytes]:
    """Asks a device for its links, for the simple registration (RFC 9176 section 5.1)."""
    try:
        async with await _connect(sender.host, sender.port, max_body=64 * 1024) as client:
            r = await client.get("/.well-known/core", accept=ContentFormat.LINK_FORMAT)
            return r.payload if r.code == "2.05" else None
    except (RequestError, OSError):
        return None


class Registration:
    """Keeps a device in a directory until you call :meth:`close`. Make it while the event loop runs.

    links: a list as in ``/.well-known/core``, for example ``</light>;rt="light"``.
    lifetime: seconds. The class renews the registration before that.
    parameters: more query parameters, for example ``et=lamp`` or ``base=coap://192.0.2.1``.
    """

    def __init__(
        self, client: Client, name: str, links: str, *, lifetime: int = 3600, parameters: Sequence[str] = ()
    ) -> None:
        self._client = client
        self._device = Handle("registrant", name, lifetime, links, list(parameters))
        self._changed = asyncio.Event()
        self._waiting: List[asyncio.Future] = []
        self._task = asyncio.get_running_loop().create_task(self._run())

    @property
    def registered(self) -> bool:
        return self._device.call("registered")

    async def ready(self) -> None:
        """Waits until the directory has the device."""
        while not self.registered:
            if self._task.done():
                raise RuntimeError("the registration is closed")
            waiter = asyncio.get_running_loop().create_future()
            self._waiting.append(waiter)
            await waiter

    def set_links(self, links: str) -> None:
        self._device.call("links", links)
        self._changed.set()

    def close(self) -> None:
        """Stops to renew. The registration ends after its lifetime. The client stays open."""
        self._task.cancel()

    def _wake(self) -> None:
        for waiter in self._waiting:
            if not waiter.done():
                waiter.set_result(None)
        self._waiting.clear()

    async def _run(self) -> None:
        try:
            while True:
                self._changed.clear()
                message = self._device.call("request", _now())
                if message:
                    try:
                        r = await self._client._send(message)
                        self._device.call("response", plain_of(r._raw()), _now())
                    except (RequestError, OSError):
                        self._device.call("failed", _now())
                    self._wake()
                    continue
                at = self._device.call("deadline")
                wait = None if at is None else min(max(at - _now(), 1) / 1000, 86_400)
                try:
                    await asyncio.wait_for(self._changed.wait(), wait)
                except asyncio.TimeoutError:
                    pass
        finally:
            asyncio.get_running_loop().call_soon(self._wake)
