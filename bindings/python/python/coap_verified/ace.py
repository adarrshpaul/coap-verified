"""Access tokens for devices (ACE, RFC 9200, RFC 9203 and RFC 9770). Times are in seconds since 1970."""

from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from . import _core
from ._app import App, Host, RawResponse, Response
from ._sealed import OSCORE, Opened, SealedApp, log
from ._values import Handle, call, fields, plain_of, raw_request, raw_response, request_of, settings

ACE_CBOR = 19
"""The Content-Format of messages with and about tokens."""
ACE_REVOKED = 262
"""The Content-Format of a list of revoked tokens."""

Rights = Mapping[str, Sequence[str]]
"""Paths and the methods that are permitted there, for example ``{"/lamp": ["GET", "PUT"]}``.
``created:DELETE`` permits DELETE only for resources that the same client made below the path."""


@dataclass(frozen=True)
class TokenSecret:
    """The secret for one client and one device."""

    id: bytes
    """A name for it, different for each secret."""
    secret: bytes = field(repr=False)
    """16 random bytes or more."""


@dataclass
class Claims:
    """What a token says."""

    rights: Rights
    expires: int
    audience: Optional[str] = None
    """The name of the device."""
    key: Optional[TokenSecret] = None
    """For a new login. Either this or ``known`` is necessary."""
    known: Optional[bytes] = None
    """New rights for the login with the secret of this ID."""
    issuer: Optional[str] = None
    not_before: Optional[int] = None
    issued: Optional[int] = None
    id: Optional[bytes] = None


@dataclass
class TokenRequest:
    """What a client sends to the authorization server."""

    audience: Optional[str] = None
    rights: Optional[Rights] = None
    known: Optional[bytes] = None
    """The ID of a secret that the client has: it wants new rights for the same login."""


def issue_token(device_key: bytes, claims: Claims) -> bytes:
    """Makes an encrypted token. ``device_key``: 16 bytes that only the authorization server and
    the device know."""
    return call("ace.issue", device_key, fields(claims), secrets.token_bytes(13))


def read_token(device_key: bytes, token: bytes) -> Claims:
    """Reads a token. It checks the encryption, but not the times and the names."""
    claims = call("ace.read", device_key, token)
    if "key" in claims:
        claims["key"] = TokenSecret(**claims["key"])
    return Claims(**claims)


def token_hash(token: bytes) -> bytes:
    """How a list of revoked tokens names a token."""
    return call("ace.hash", token)


def write_revoked(hashes: Sequence[bytes]) -> bytes:
    return call("ace.write_revoked", list(hashes))


def read_revoked(data: bytes) -> List[bytes]:
    return call("ace.read_revoked", data)


def read_token_request(data: bytes) -> TokenRequest:
    return TokenRequest(**call("ace.parse_request", data))


def write_token_request(request: TokenRequest) -> bytes:
    return call("ace.write_request", fields(request))


_ERRORS = ("invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope")


def refuse_token(error: str) -> Response:
    """The answer to a client that gets no token, for example ``invalid_scope`` (RFC 9200, table 3)."""
    if error not in _ERRORS:
        raise ValueError(f"not one of {_ERRORS}: {error!r}")
    return Response._of(raw_response(call("ace.refusal", _ERRORS.index(error) + 1)))


def grant_token(token: bytes, *, seconds: Optional[int] = None, key: Optional[TokenSecret] = None) -> Response:
    """The answer with a token. It contains the secret, so send it only through encryption."""
    plain = settings(token=token, seconds=seconds, key=fields(key) if key else None)
    return Response._of(raw_response(call("ace.grant", plain)))


def common_rights(wanted: Rights, permitted: Rights) -> Dict[str, List[str]]:
    """Those of the ``wanted`` rights that ``permitted`` also has."""
    return call("ace.only", wanted, permitted)


class TokenApp(SealedApp):
    """An app for clients with an access token. A client sends its token to ``/authz-info``, and
    then all is encrypted from end to end. The class checks the rights before each handler. In a
    handler, ``request.identity`` is a name for the login: a new login has a new name.

    The logins are in the memory of this process, so use it for a server and not for cloud
    functions. After a restart, each client sends its token again. The clock must be correct.

    key: the key that this device shares with the authorization server: 16 random bytes.
    audience: the name of this device in the tokens.
    issuer: if you set it, a token of another authorization server is refused.
    token_address: tells a client without a token where to get one, for example
        ``coaps://as.example/token``.
    public: what each client with a token can do, in addition to the rights in its token.
    """

    def __init__(
        self,
        app: App,
        *,
        key: bytes,
        audience: str,
        issuer: Optional[str] = None,
        token_address: Optional[str] = None,
        public: Optional[Rights] = None,
        max_logins: int = 100,
        max_revoked: int = 1000,
    ) -> None:
        super().__init__(app)
        self._guard = Handle(
            "guard",
            key,
            settings(
                audience=audience,
                issuer=issuer,
                token_address=token_address,
                public=public,
                max_logins=max_logins,
                max_revoked=max_revoked,
            ),
        )
        self._end: Optional[asyncio.TimerHandle] = None
        self._tasks: Set[asyncio.Task] = set()

    async def _open(self, raw: _core.RawRequest) -> Tuple[Optional[Opened], Optional[RawResponse]]:
        guard, request = self._guard, request_of(raw)
        encrypted = any(n == OSCORE for n, _ in raw[3])
        if not encrypted and raw[1] == ["authz-info"]:
            response = guard.call("login", request, secrets.token_bytes(8), _unix())
            self._schedule()
            return None, raw_response(response)
        r = guard.call("open", request, self._app._recognize, _unix())
        self._schedule()
        if r.get("refusal"):
            return None, raw_response(r["refusal"])

        def seal(answer: RawResponse) -> Optional[RawResponse]:
            sealed = guard.call("seal", r["id"], plain_of(answer), _unix())
            return raw_response(sealed) if sealed else None

        return Opened(raw_request(r["request"]), r["client"], seal, lambda: guard.call("forget", r["id"])), None

    async def revoke(self, hashes: Sequence[bytes]) -> None:
        """Ends the logins with these tokens and refuses the tokens from now on. The hashes come
        from the authorization server, see :func:`read_revoked`."""
        if self._guard.call("revoke", list(hashes)):
            await self._refresh()

    def _attach(self, host: Host) -> Callable[[], None]:
        leave = super()._attach(host)
        self._schedule()

        def end() -> None:
            leave()
            self._schedule()

        return end

    def _schedule(self) -> None:
        """The end of a token also ends the observations."""
        if self._end:
            self._end.cancel()
            self._end = None
        at = self._guard.call("deadline") if self._hosts else None
        if at is not None:
            wait = min(max(at - time.time(), 0) + 0.05, 86_400)
            self._end = asyncio.get_running_loop().call_later(wait, self._poll)

    def _poll(self) -> None:
        ended = self._guard.call("poll", _unix())
        self._schedule()
        if ended:
            task = asyncio.get_running_loop().create_task(self._tell())
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _tell(self) -> None:
        try:
            await self._refresh()
        except Exception:
            log.exception("CoAP notification failed")


def _unix() -> int:
    return int(time.time())
