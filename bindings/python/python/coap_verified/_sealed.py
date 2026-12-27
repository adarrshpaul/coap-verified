"""Encryption around an app, with the keys in the memory of this process."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import _core
from ._app import OBSERVE, App, Host, Observed, RawResponse, Response, Sender

log = logging.getLogger("coap_verified")
OSCORE = 9


@dataclass
class Opened:
    """One request that is open: ``forget`` ends it."""

    request: _core.RawRequest
    client: str
    seal: Callable[[RawResponse], Optional[RawResponse]]
    """Gives None if the client has no keys any more."""
    forget: Callable[[], Any]


@dataclass
class _Watch:
    opened: Opened
    sender: Sender
    since: float
    outside: Optional[Observed] = None
    """What the server calls this observation. Before it has one, the observation can only be new."""

    def observed(self) -> Observed:
        return Observed(self.opened.request, self.sender, self.opened.client)

    def seal(self, r: RawResponse) -> RawResponse:
        return self.opened.seal(r) or Response(code="4.01")._raw()


class _Inner:
    """What the app inside sees of a server: its own requests, without the encryption."""

    def __init__(self, outer: SealedApp, host: Host) -> None:
        self._outer, self._host = outer, host

    def observers(self) -> List[Observed]:
        return [watch.observed() for _, watch in self._outer._open_watches(self._host)]

    def send(self, to: Observed, response: RawResponse) -> None:
        # No search through all: that takes the square of the time for a message to each observer.
        watch = self._outer._watches.get(to.sender.key)
        if watch and watch.outside and watch.opened.request is to.raw:
            self._host.send(watch.outside, watch.seal(response))


class SealedApp(App):
    _encrypted = True

    def __init__(self, app: App) -> None:
        super().__init__(recognize=[OSCORE], discovery=False)
        self._app = app
        self._watches: Dict[Tuple[str, bytes], _Watch] = {}
        self._look_at = 64

    async def _open(self, raw: _core.RawRequest) -> Tuple[Optional[Opened], Optional[RawResponse]]:
        """The request inside, or the answer to one that cannot be opened."""
        raise NotImplementedError

    async def _dispatch(
        self,
        raw: _core.RawRequest,
        identity: Optional[str] = None,
        can_observe: bool = False,
        id: Optional[str] = None,
        sender: Optional[Sender] = None,
    ) -> RawResponse:
        opened, refusal = await self._open(raw)
        if opened is None:
            assert refusal is not None
            return refusal
        keep = False
        try:
            watch = can_observe and sender is not None
            r = await self._app._dispatch(opened.request, opened.client, watch, None, sender)
            sealed = opened.seal(r)
            if sealed is None:
                return Response(code="4.01")._raw()
            wanted = any(n == OBSERVE and not any(v) for n, v in opened.request[3])
            if watch and sender and wanted and any(n == OBSERVE for n, _ in r[1]):
                old = self._watches.get(sender.key)
                if old:
                    old.opened.forget()
                self._watches[sender.key] = _Watch(opened, sender, time.monotonic())
                keep = True
                # Without this, those that ended stay. Not each time: that is slow with many.
                if len(self._watches) > self._look_at:
                    for host in self._hosts:
                        self._open_watches(host)
                    self._look_at = max(64, 2 * len(self._watches))
            return sealed
        finally:
            if not keep:
                opened.forget()

    def _attach(self, host: Host) -> Callable[[], None]:
        leave, inner = super()._attach(host), self._app._attach(_Inner(self, host))

        def end() -> None:
            inner()
            leave()

        return end

    async def _changed(self, to: Observed, path: List[str]) -> Optional[RawResponse]:
        watch = self._watches.get(to.sender.key)
        r = await self._app._changed(watch.observed(), path) if watch else None
        # The client can have ended it in the meantime. Then its keys are gone.
        return watch.seal(r) if watch and r and self._watches.get(to.sender.key) is watch else None

    async def _refresh(self) -> None:
        """Sends the state again to each observer. The end of its keys ends the observation."""
        for host in list(self._hosts):
            for to, watch in self._open_watches(host):
                o = watch.observed()
                r = await self._app._dispatch(o.raw, o.identity, True, None, o.sender)
                if self._watches.get(to.sender.key) is watch:
                    host.send(to, watch.seal(r))

    def _open_watches(self, host: Host) -> List[Tuple[Observed, _Watch]]:
        """The open observations. Forgets those that the server does not have any more."""
        open_, there = [], set()
        for to in host.observers():
            there.add(to.sender.key)
            watch = self._watches.get(to.sender.key)
            if watch:
                watch.outside = to
                open_.append((to, watch))
        # With two servers for one app, only the last look at both can say that one is gone.
        if len(self._hosts) > 1:
            there.update(to.sender.key for h in self._hosts for to in h.observers())
        for key, watch in list(self._watches.items()):
            if key not in there and (watch.outside or time.monotonic() - watch.since > 10):
                del self._watches[key]
                watch.opened.forget()
        return open_
