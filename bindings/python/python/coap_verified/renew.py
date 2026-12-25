"""OSCORE without a store (RFC 8613 Appendix B.2)."""

from __future__ import annotations

import inspect
import secrets
from typing import Awaitable, Callable, Dict, Optional, Tuple, Union

from . import _core
from ._app import App, RawResponse
from ._sealed import Opened, SealedApp
from ._secure import DeviceKeys, _refusal
from ._values import Handle, plain_of, raw_request, raw_response, request_of


class RenewApp(SealedApp):
    """Both sides make new keys from the master secret after each restart, with one more exchange.
    Use it for one server process. For many servers or cloud functions, use ``SecureApp``.

    keys: finds the keys for a key ID. Return None for each unknown ID. It runs for each request
        on the event loop, so it must be fast or ``async``.
    """

    def __init__(
        self, app: App, *, keys: Callable[[bytes], Union[Optional[DeviceKeys], Awaitable[Optional[DeviceKeys]]]]
    ) -> None:
        super().__init__(app)
        self._keys = keys
        self._devices: Dict[bytes, Tuple[DeviceKeys, Handle]] = {}

    async def _open(self, raw: _core.RawRequest) -> Tuple[Optional[Opened], Optional[RawResponse]]:
        found = _core.sender_of(raw[3])
        if found is None:
            return None, _refusal(0x81, "use OSCORE")
        kid = found[0]
        keys = self._keys(kid)
        if inspect.isawaitable(keys):
            keys = await keys
        device = self._devices.get(kid)
        if device and device[0] != keys:
            # An open observation holds the old object, and gets a 4.01.
            del self._devices[kid]
            device = None
        if keys is None:
            return None, _refusal(0x81, "Security context not found")
        if device is None:
            device = keys, Handle(
                "renew.server",
                keys.master_secret,
                keys.master_salt,
                keys.server_id,
                kid,
                secrets.token_bytes(32),
                keys.algorithm,
            )
            self._devices[kid] = device
        server = device[1]
        r = server.call("open", request_of(raw), self._app._recognize, secrets.token_bytes(8))
        if r.get("refusal"):
            return None, raw_response(r["refusal"])

        def seal(answer: RawResponse) -> Optional[RawResponse]:
            now = self._devices.get(kid)
            sealed = server.call("seal", r["id"], plain_of(answer)) if now and now[1] is server else None
            return raw_response(sealed) if sealed else None

        return Opened(raw_request(r["request"]), keys.name, seal, lambda: server.call("forget", r["id"])), None

    async def forget(self, kid: bytes) -> None:
        """Forgets the keys of a device in memory, and ends its observations."""
        if self._devices.pop(kid, None):
            await self._refresh()
