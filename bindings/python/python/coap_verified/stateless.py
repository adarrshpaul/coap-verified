"""Keeps the state of an open request in its token and not in memory (RFC 8974), for gateways with
very many open requests."""

from __future__ import annotations

from typing import Optional

from ._values import Handle


class Tokens:
    """The state is encrypted, and it belongs to one server address.

    key: 16 random bytes.
    max_age: after it, a token is not valid. It has the unit of ``now``.
    """

    def __init__(self, key: bytes, max_age: int) -> None:
        self._handle = Handle("tokens", key, max_age)

    def seal(self, server: bytes, state: bytes, now: int) -> Optional[bytes]:
        """The token for a request to ``server``. None if the state is too long."""
        return self._handle.call("seal", server, state, now)

    def open(self, server: bytes, token: bytes, now: int) -> Optional[bytes]:
        """The state. None if the token is false, too old, or from a different server."""
        return self._handle.call("open", server, token, now)
