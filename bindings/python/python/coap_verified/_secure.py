"""End-to-end encryption (OSCORE) for an app that runs on many servers or functions.

The records in the store are the same as those of ``SecureApp`` in the TypeScript package, so
servers in both languages can answer the same devices.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import logging
import random
import secrets
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional, Protocol, Tuple, Union
from urllib.parse import quote

from . import _core
from ._app import _NO_TOKEN, App, Observed, RawResponse, Response, Sender

log = logging.getLogger("coap_verified")

Record = Dict[str, Any]
OSCORE, OBSERVE, BLOCK1, SIZE1 = 9, 6, 27, 60
ETAG, URI_PATH, URI_QUERY, ACCEPT, BLOCK2 = 4, 11, 15, 17, 23
KEEP = 8
# Bytes of all kept answers. More would make the record too large for some stores.
MAX_KEPT = 2400
# Bytes of one block inside the encryption.
BLOCK = 512
# Large answers to commands that wait for requests for their next blocks.
ANSWERS = 8
# Bytes. A larger answer to a command is one message, and the server outside makes the blocks.
MAX_ANSWER = 8000
# An observer that ``serve_udp`` knows, and not ``push``.
UDP = "udp "
MAX_BLOCKS = 128
MAX_OBSERVERS = 8


@dataclass(frozen=True, repr=False)
class DeviceKeys:
    """The OSCORE keys of one device (RFC 8613)."""

    name: str
    """The device name that your handlers see as ``request.identity``."""
    master_secret: bytes
    """16 random bytes or more, different for each device. Not a password."""
    master_salt: bytes = b""
    server_id: bytes = b"\x53"
    algorithm: str = "AES-CCM-16-64-128"
    """The name in the COSE registry. Both sides must have the same one. The others are
    ``AES-CCM-16-64-256``, ``AES-CCM-16-128-128``, ``AES-CCM-16-128-256``, ``A128GCM``, ``A256GCM``
    and ``ChaCha20/Poly1305``. With the last three, an ID has at most 6 bytes."""

    def __repr__(self) -> str:
        return f"DeviceKeys(name={self.name!r})"


class SharedStore(Protocol):
    """One record for each device, shared by all servers. The methods can also be ``async``.

    Everything depends on ``save``: it must replace the record in one step, and only if the
    version is still the one that ``load`` gave. Never use a store with old reads only.
    """

    def load(self, key: str) -> Any:
        """Returns (data, version), or None."""

    def save(self, key: str, data: str, version: Any) -> Any:
        """``version`` is None for a new record. Returns False if a different server was first."""


Keys = Callable[[bytes, Optional[bytes]], Union[Optional[DeviceKeys], Awaitable[Optional[DeviceKeys]]]]
Push = Callable[[str, RawResponse], Union[bool, Awaitable[bool]]]


async def _call(function: Callable[..., Any], *args: Any) -> Any:
    """The libraries of the clouds block, so they run in a thread."""
    if inspect.iscoroutinefunction(function):
        return await function(*args)
    result = await asyncio.to_thread(function, *args)
    return await result if inspect.isawaitable(result) else result


def _refusal(code: int, text: str) -> RawResponse:
    return code, [(14, b"")], text.encode()


def _pack(r: RawResponse) -> Record:
    return {"code": r[0], "options": [[n, v.hex()] for n, v in r[1]], "payload": r[2].hex()}


def _unpack(a: Record) -> RawResponse:
    return a["code"], [(n, bytes.fromhex(v)) for n, v in a["options"]], bytes.fromhex(a["payload"])


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def _path_key(segments: List[str]) -> str:
    return "/".join(quote(s, safe="!'()*-._~") for s in segments)


def _slot(key: str, num: int) -> str:
    return f"{key}-block-{num}"


def _udp_target(sender: Sender) -> str:
    return f"{UDP}{sender.port} {sender.host} {sender.token.hex()}"


def _limited(observers: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """If there is one too many, it drops the oldest one with a newer one for the same path, else the
    oldest. A client whose cancellation was lost observes the same path again."""
    if len(observers) <= MAX_OBSERVERS:
        return observers
    paths = [o["path"] for o in observers]
    drop = next((i for i, p in enumerate(paths) if p in paths[i + 1 :]), 0)
    return observers[:drop] + observers[drop + 1 :]


def _runs_again(request: _core.RawRequest) -> bool:
    """GET and FETCH change nothing, so they can run again for each block. But a client can leave out
    the query of a FETCH there."""
    return request[0] == 1 or request[0] == 5 and bool(request[4])


def _block2(request: _core.RawRequest) -> Tuple[int, int]:
    """(number, size)"""
    value = next((int.from_bytes(v, "big") for n, v in request[3] if n == BLOCK2), 7)
    return value >> 4, min(BLOCK, 16 << (value & 7))


def _command(request: _core.RawRequest) -> str:
    """What a request for the next block repeats."""
    same = [[n, v.hex()] for n, v in request[3] if n in (URI_PATH, URI_QUERY, ACCEPT)]
    return hashlib.sha256(_json([request[0], same]).encode()).digest()[:16].hex()


def _record_key(kid: bytes, context: Optional[bytes], device: DeviceKeys) -> str:
    """New keys for the same ID must not continue with the old numbers."""
    digest = hashlib.sha256(device.master_secret + b"\0" + device.master_salt).digest()[:8]
    return f"coap-{'none' if context is None else context.hex()}-{kid.hex()}-{digest.hex()}"


@dataclass
class _Step:
    """What to do with a request that is one block of an upload."""

    refuse: Optional[RawResponse] = None
    keep: bool = False
    part: Optional[Record] = None
    num: int = 0
    body: bytes = b""


class SecureApp(App):
    """Encrypts from the device to your handler. The gateway and the network see no data.

    Any instance can answer any request, from any address of the device. Each command runs at most
    one time, also if it arrives at two instances. If an instance stops while a handler runs,
    nobody knows how far it came: the device gets 5.03 and the command does not run again. Use
    ``request.id`` as the idempotency key for the systems that your handler calls.

    keys: finds the keys for a key ID. Return None for each unknown ID.
    store: see :class:`SharedStore`.
    token: as for :class:`App`, for callers over HTTP.
    wait: seconds that a repeated request waits for the first one.
    max_body: largest joined upload. An upload has at most 128 blocks.
    push: sends a notification to ``target``, see :meth:`notify`. Returns False if the connection
        is gone. Clients of ``serve_udp`` can observe without it: call ``notify`` of the server.
    """

    _encrypted = True

    def __init__(
        self,
        app: App,
        *,
        keys: Keys,
        store: SharedStore,
        token: str = _NO_TOKEN,
        wait: float = 10.0,
        max_body: int = 64 * 1024,
        push: Optional[Push] = None,
    ) -> None:
        super().__init__(token=token, recognize=[OSCORE], discovery=False)
        self._app = app
        self._keys = keys
        self._store = store
        self._wait = wait
        self._max_body = max_body
        self._push = push

    async def _dispatch(
        self,
        raw: _core.RawRequest,
        identity: Optional[str] = None,
        can_observe: bool = False,
        id: Optional[str] = None,
        sender: Optional[Sender] = None,
    ) -> RawResponse:
        target = _udp_target(sender) if can_observe and sender else None
        found = _core.sender_of(raw[3])
        # The server outside ends the observation for this too. The number inside can be the old one.
        if target and found and any(n == OBSERVE and v == b"\1" for n, v in raw[3]):
            await self.forget(found[0], target, found[1])
        return await self._answer(raw, target)

    async def _changed(self, to: Observed, path: List[str]) -> Optional[RawResponse]:
        """The new state for an observer of ``serve_udp``."""
        found = _core.sender_of(to.raw[3])
        device = await self._device(*found) if found else None
        if not found or not device:
            return Response(code="4.01")._raw()
        target = _udp_target(to.sender)
        r = await self._notification(*found, device, target, _path_key(path))
        if r is None:
            return None
        if not r[1]:
            await self.forget(found[0], target, found[1])
        return r[0]

    async def _load(self, key: str) -> Tuple[Optional[Record], Any]:
        stored = await _call(self._store.load, key)
        return (json.loads(stored[0]), stored[1]) if stored else (None, None)

    async def _device(self, kid: bytes, context: Optional[bytes]) -> Optional[DeviceKeys]:
        found = self._keys(kid, context)
        return await found if inspect.isawaitable(found) else found

    async def answer(self, raw: _core.RawRequest, target: Optional[str] = None) -> RawResponse:
        """Answers one encrypted request. ``target`` says how to reach the device later."""
        return await self._answer(raw, target if self._push else None)

    async def _answer(self, raw: _core.RawRequest, target: Optional[str]) -> RawResponse:
        method, _, _, options, payload = raw
        sender = _core.sender_of(options)
        if sender is None:
            return _refusal(0x81, "use OSCORE")
        kid, context = sender
        device = await self._device(kid, context)
        if device is None:
            return _refusal(0x81, "Security context not found")
        key = _record_key(kid, context, device)
        option = next(v for n, v in options if n == OSCORE)
        id = f"{option.hex()}-{payload[-8:].hex()}"
        keys, cipher = self._crypto(kid, context, device)
        end, pause = time.monotonic() + self._wait, 0.005
        while True:
            stored, version = await self._load(key)
            record = stored or {"requests": []}
            if record.get("removed"):
                return _refusal(0x81, "Security context not found")
            known = next((r for r in record["requests"] if r["id"] == id), None)
            if known and known.get("answer"):
                return _unpack(known["answer"])
            if not known:
                state = bytes.fromhex(record["state"]) if "state" in record else None
                recognize = self._app._recognize
                save, request, block, piv, binding, refusal = keys.open(state, method, options, payload, recognize)
                if save is None:
                    assert refusal is not None
                    return refusal
                by = secrets.token_hex(16)
                new = {**record, "state": save.hex()}
                new["requests"] = [*record["requests"], {"id": id, "by": by}][-KEEP:]
                step = None
                watch: Optional[List[Record]] = None
                if request is not None:
                    assert piv is not None
                    step = await self._step(key, cipher, record.get("upload"), request, block, piv, id)
                    if step and not step.keep:
                        new.pop("upload", None)
                    if step and step.part:
                        new["upload"] = step.part
                        # First the data, then the number. A block that nobody counts does no harm.
                        await self._put(_slot(key, step.num), step.part["id"], cipher, request[4])
                    watch = self._watch(cipher, request, piv, target)
                    if watch is not None:
                        # Before the handler reads the state: so no change is missed.
                        others = [o for o in record.get("observers", []) if o["target"] != target]
                        new["observers"] = _limited([*others, *watch])
                if await self._claimed(key, new, version, id, by):
                    if refusal is not None:
                        return await self._keep(key, id, refusal)
                    assert request is not None and binding is not None and piv is not None
                    # From here, no other server can run this request.
                    num, size = _block2(request)
                    if num and not _runs_again(request):
                        r = await self._kept(key, cipher, request)
                    else:
                        r = await self._run(step, request, device.name, bool(watch), id)
                        if request[0] != 1 and len(r[2]) > size:
                            r = await self._keep_large(key, cipher, request, binding, r)
                    observed = any(n == OBSERVE for n, _ in r[1])
                    sealed = keys.seal(binding, *r)
                    return await self._keep(key, id, sealed, target if watch and not observed else None)
            if time.monotonic() > end:
                return _refusal(0xA3, "the result is not known" if known else "too many requests")
            # Different pauses, so that two servers do not meet again and again.
            await asyncio.sleep(pause * (0.5 + random.random()))
            pause = min(pause * 2, 0.25)

    @staticmethod
    def _crypto(kid: bytes, context: Optional[bytes], d: DeviceKeys) -> Tuple[_core.OscoreKeys, _core.StoreCipher]:
        return (
            _core.OscoreKeys(d.master_secret, d.master_salt, d.server_id, kid, context, d.algorithm),
            _core.StoreCipher(d.master_secret, d.master_salt, kid),
        )

    async def _run(
        self, step: Optional[_Step], request: _core.RawRequest, name: str, observe: bool, id: str
    ) -> RawResponse:
        if step and step.refuse:
            return step.refuse
        if step and step.part:
            return 0x5F, [], b""
        if step:
            request = (*request[:4], step.body)
        return await self._app._dispatch(request, name, observe, id)

    async def _step(
        self,
        key: str,
        cipher: _core.StoreCipher,
        old: Optional[Record],
        request: _core.RawRequest,
        block: Optional[Tuple[int, bool, int]],
        piv: bytes,
        id: str,
    ) -> Optional[_Step]:
        if block is None or (block[0] == 0 and not block[1]):
            return None
        num, more, size = block
        method, _, _, options, payload = request
        number = int.from_bytes(piv, "big")
        # Somebody in the network can hold back a block and send it during the next upload to the
        # same path. The encryption is right, so only its number shows it (RFC 9175 section 3.1).
        if old and number <= old["start"]:
            return _Step(refuse=_refusal(0x88, "an older upload"), keep=True)
        if len(payload) > size or (more and len(payload) != size):
            return _Step(refuse=_refusal(0x80, "wrong block length"))
        if num >= MAX_BLOCKS or num * size + len(payload) > self._max_body:
            return _Step(refuse=_refusal(0x8D, "upload too large"))
        rest = [[n, v.hex()] for n, v in options if n not in (BLOCK1, SIZE1, OSCORE)]
        match = hashlib.sha256(_json([method, rest]).encode()).digest()[:16].hex()
        if num == 0:
            return _Step(part={"id": id, "match": match, "start": number, "next": 1, "size": size})
        again = _Step(refuse=_refusal(0x88, "send the upload again"))
        if not old or old["match"] != match or old["size"] != size:
            return again
        # The device did not get the answer to a block and sends it again, with a new number.
        if more and num == old["next"] - 1:
            return _Step(part=old, num=num)
        if num != old["next"]:
            return again
        if more:
            return _Step(part={**old, "next": num + 1}, num=num)
        places = [_slot(key, i) for i in range(num)]
        rows = await asyncio.gather(*(_call(self._store.load, p) for p in places))
        parts = [r and cipher.open(f"{p} {old['id']}", bytes.fromhex(r[0])) for p, r in zip(places, rows)]
        if any(not p or len(p) != size for p in parts):
            return again
        return _Step(body=b"".join(p for p in parts if p) + payload)

    async def _put(self, place: str, name: str, cipher: _core.StoreCipher, data: bytes) -> None:
        """Keeps one block. A late write over a block of the next upload does not open there."""
        sealed = cipher.seal(secrets.token_bytes(13), f"{place} {name}", data).hex()
        for i in range(20):
            row = await _call(self._store.load, place)
            if row and row[0] == sealed:
                return
            if await _call(self._store.save, place, sealed, row[1] if row else None):
                return
            await asyncio.sleep(random.random() * 0.02 * (i + 1))
        raise RuntimeError("the block changes too often")

    async def _keep_large(
        self,
        key: str,
        cipher: _core.StoreCipher,
        request: _core.RawRequest,
        binding: _core.OscoreBinding,
        r: RawResponse,
    ) -> RawResponse:
        """Keeps a large answer, so that requests for its next blocks do not run the command again."""
        code, options, payload = r
        if not any(n == ETAG for n, _ in options):
            options = [*options, (ETAG, hashlib.sha256(payload).digest()[:8])]
        number = 0

        def count(record: Optional[Record]) -> Optional[Record]:
            nonlocal number
            number = (record or {}).get("large", 0)
            return {**record, "large": number + 1} if record else None

        kept = len(payload) <= MAX_ANSWER
        try:
            if kept:
                await self._change(key, count)
                text = f"{code >> 5}.{code & 31:02}"
                data = _json([number, text, [[n, v.hex()] for n, v in options]]).encode() + b"\n" + payload
                await self._put(f"{key}-answer-{number % ANSWERS}", _command(request), cipher, data)
        except Exception:
            log.exception("CoAP answer not stored")
            kept = False
        if not kept:
            # libcoap cannot read this, but the others get the answer.
            binding.one_message()
        return code, options, payload

    async def _kept(self, key: str, cipher: _core.StoreCipher, request: _core.RawRequest) -> RawResponse:
        """The kept answer that a request for a later block wants."""
        command = _command(request)
        tag = next((v.hex() for n, v in request[3] if n == ETAG), None)
        places = [f"{key}-answer-{i}" for i in range(ANSWERS)]
        rows = await asyncio.gather(*(_call(self._store.load, p) for p in places))
        newest, found = -1, _refusal(0x88, "the answer is gone")
        for place, row in zip(places, rows):
            data = row and cipher.open(f"{place} {command}", bytes.fromhex(row[0]))
            if not data:
                continue
            head, _, payload = data.partition(b"\n")
            number, code, options = json.loads(head)
            if number > newest and (tag is None or [ETAG, tag] in options):
                newest = number
                pairs = [(n, bytes.fromhex(v)) for n, v in options]
                found = int(code[0]) << 5 | int(code[2:]), pairs, payload
        return found

    def _watch(
        self, cipher: _core.StoreCipher, request: _core.RawRequest, piv: bytes, target: Optional[str]
    ) -> Optional[List[Record]]:
        """None: the request says nothing about observing. Empty: the device stops to observe."""
        method, path, _, options, payload = request
        value = next((v for n, v in options if n == OBSERVE), None)
        if value is None or target is None:
            return None
        number = int.from_bytes(value, "big")
        if number:
            return [] if number == 1 else None
        plain = _json([method, [[n, v.hex()] for n, v in options], payload.hex()])
        sealed = cipher.seal(secrets.token_bytes(13), target, plain.encode())
        # More than the store should keep for one device.
        if len(sealed) > 1000:
            return None
        return [{"target": target, "path": _path_key(path), "piv": piv.hex(), "request": sealed.hex()}]

    async def notify(self, kid: bytes, path: str, kid_context: Optional[bytes] = None) -> int:
        """The resource at ``path`` changed: runs its handler for each connection on which this
        device observes it, and sends the result with ``push``. Returns how many went out."""
        device = await self._device(kid, kid_context)
        if device is None or self._push is None:
            return 0
        key = _record_key(kid, kid_context, device)
        wanted = _path_key([s for s in path.split("/") if s])
        record, _ = await self._load(key)
        sent = 0
        for target in [o["target"] for o in (record or {}).get("observers", []) if o["path"] == wanted]:
            if target.startswith(UDP):
                continue
            r = await self._notification(kid, kid_context, device, target, wanted)
            if r is None:
                continue
            message, goes_on = r
            delivered = await _call(self._push, target, message)
            sent += bool(delivered)
            # The connection is gone, or the resource is (RFC 7641 section 4.2).
            if not delivered or not goes_on:
                await self.forget(kid, target, kid_context)
        return sent

    async def _notification(
        self, kid: bytes, context: Optional[bytes], device: DeviceKeys, target: str, path: str
    ) -> Optional[Tuple[RawResponse, bool]]:
        """The new state, encrypted, and if the observation goes on."""
        keys, cipher = self._crypto(kid, context, device)
        claim = await self._claim_number(_record_key(kid, context, device), keys, cipher, target, path)
        if claim is None:
            return None
        request, binding = claim
        r = await self._app._dispatch(request, device.name, True)
        return keys.seal(binding, *r), any(n == OBSERVE for n, _ in r[1])

    async def _claim_number(
        self, key: str, keys: _core.OscoreKeys, cipher: _core.StoreCipher, target: str, path: str
    ) -> Optional[Tuple[_core.RawRequest, _core.OscoreBinding]]:
        """Reserves the number of one notification. No other instance can use it."""
        for i in range(20):
            record, version = await self._load(key)
            if not record or record.get("removed") or "state" not in record:
                return None
            open_ = record.get("observers", [])
            o = next((o for o in open_ if o["target"] == target and o["path"] == path), None)
            plain = o and cipher.open(target, bytes.fromhex(o["request"]))
            if not o or not plain:
                return None
            method, options, payload = json.loads(plain)
            pairs = [(n, bytes.fromhex(v)) for n, v in options]
            state, piv = bytes.fromhex(record["state"]), bytes.fromhex(o["piv"])
            claim = keys.notification(state, piv, method, pairs, bytes.fromhex(payload), self._app._recognize)
            if claim is None:
                return None
            # If the reply to this write is lost, the number is lost too. That does no harm.
            if await _call(self._store.save, key, _json({**record, "state": claim[0].hex()}), version):
                return claim[1], claim[2]
            await asyncio.sleep(random.random() * 0.02 * (i + 1))
        raise RuntimeError("the record changes too often")

    async def _claimed(self, key: str, new: Record, version: Any, id: str, by: str) -> bool:
        """Saves a claim and says if this write is the one in the store.

        If the reply to a write is lost, the libraries of the clouds write again, and the store
        then reports a conflict with our own first write. Only ``by`` shows that.
        """
        error: Optional[Exception] = None
        try:
            if await _call(self._store.save, key, _json(new), version):
                return True
        except Exception as e:
            error = e
        record, _ = await self._load(key)
        if record and any(r["id"] == id and r.get("by") == by for r in record["requests"]):
            return True
        if error:
            raise error
        return False

    async def _keep(
        self, key: str, id: str, answer: RawResponse, not_observed: Optional[str] = None
    ) -> RawResponse:
        """Keeps the answer for a repeated request. The answer also goes out if this fails.

        If there are too many large ones, a repetition of an old request gets 5.03, and does not
        run again.
        """

        def edit(record: Optional[Record]) -> Optional[Record]:
            entry = next((r for r in record["requests"] if r["id"] == id), None) if record else None
            if not record or not entry:
                return None
            entry["answer"] = _pack(answer)
            size = 0
            for r in reversed(record["requests"]):
                size += len(r["answer"]["payload"]) // 2 if r.get("answer") else 0
                if r.get("answer") and size > MAX_KEPT:
                    r["answer"] = _pack(_refusal(0xA3, "the result is not kept"))
            if not_observed is not None:
                record["observers"] = [o for o in record.get("observers", []) if o["target"] != not_observed]
            return record

        try:
            await self._change(key, edit)
        except Exception:
            log.exception("CoAP answer not stored")
        return answer

    async def _change(self, key: str, edit: Callable[[Optional[Record]], Optional[Record]]) -> None:
        for i in range(20):
            record, version = await self._load(key)
            new = edit(record)
            if new is None or await _call(self._store.save, key, _json(new), version):
                return
            await asyncio.sleep(random.random() * 0.02 * (i + 1))
        raise RuntimeError("the record changes too often")

    async def forget(self, kid: bytes, target: Optional[str] = None, kid_context: Optional[bytes] = None) -> None:
        """The connection ``target`` is closed. Without it: all connections of the device."""

        def edit(record: Optional[Record]) -> Optional[Record]:
            old = (record or {}).get("observers", [])
            left = [o for o in old if target is not None and o["target"] != target]
            return {**record, "observers": left} if record and len(left) != len(old) else None

        device = await self._device(kid, kid_context)
        if device:
            await self._change(_record_key(kid, kid_context, device), edit)

    async def revoke(self, kid: bytes, kid_context: Optional[bytes] = None) -> None:
        """Refuses a device from now on, on all servers. New keys make a new record.

        Call it before you delete the keys: it raises ``LookupError`` if ``keys`` does not find them.
        """
        device = await self._device(kid, kid_context)
        if device is None:
            raise LookupError("no keys for this device: revoke it before you delete them")
        await self._change(_record_key(kid, kid_context, device), lambda _: {"requests": [], "removed": True})
