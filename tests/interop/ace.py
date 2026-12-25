"""Access tokens (RFC 9200, 9203, 9237, 9770). Python makes the tokens and is the client.

It shares no code with our library: CBOR is from cbor2, AES-CCM from cryptography, and OSCORE from
aiocoap. Needs `aiocoap[oscore]`, cbor2 and `cargo build --example ace --features oscore`.
"""

import asyncio
import base64
import contextlib
import hashlib
import os
import pathlib
import socket
import subprocess
import time

import aiocoap
import cbor2
from aiocoap import Code, oscore
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

OURS = pathlib.Path(__file__).resolve().parents[2] / "target/debug/examples/ace"
KEY = b"public test key!"
checks = 0


def check(name, ok, detail=""):
    global checks
    print("PASS" if ok else "FAIL", name, "" if ok else repr(detail)[:500], flush=True)
    if not ok:
        raise SystemExit(1)
    checks += 1


def make_token(claims, key=KEY):
    """COSE_Encrypt0 in the form of RFC 9770 section 3."""
    iv = os.urandom(13)
    header = cbor2.dumps({1: 10, 5: iv})
    aad = cbor2.dumps(["Encrypt0", header, b""])
    data = AESCCM(key, tag_length=8).encrypt(iv, cbor2.dumps(claims), aad)
    return cbor2.dumps(cbor2.CBORTag(61, cbor2.CBORTag(16, [header, {}, data])))


def claims(name, secret, rights, seconds=60, **more):
    cnf = {4: {0: name, 2: secret}} if secret else {3: name}
    now = int(time.time())
    return {3: "lamp-7", 6: now, 4: now + seconds, 9: cbor2.dumps(rights), 8: cnf, **more}


class Keys(oscore.CanProtect, oscore.CanUnprotect, oscore.SecurityContextUtils):
    """An OSCORE context of aiocoap that is only in memory."""

    def __init__(self, secret, salt, sender, recipient):
        self.alg_aead = oscore.algorithms[oscore.DEFAULT_ALGORITHM]
        self.hashfun = oscore.hashfunctions[oscore.DEFAULT_HASHFUNCTION]
        self.sender_id, self.recipient_id, self.id_context = sender, recipient, None
        self.derive_keys(salt, secret)
        self.sender_sequence_number = 0
        self.recipient_replay_window = oscore.ReplayWindow(32, lambda: None)
        self.recipient_replay_window.initialize_empty()

    def post_seqnoincrease(self):
        pass


async def main():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    uri = f"coap://127.0.0.1:{port}"
    device = subprocess.Popen([OURS, f"127.0.0.1:{port}"], stdout=subprocess.PIPE)
    device.stdout.readline()
    contexts = []

    async def send(ctx, code, path, **options):
        message = aiocoap.Message(code=code, uri=uri + path, **options)
        return await asyncio.wait_for(ctx.request(message).response, 10)

    async def login(token, secret):
        ctx = await aiocoap.Context.create_client_context()
        contexts.append(ctx)
        n1, id1 = os.urandom(8), b"\x16\x45"
        payload = cbor2.dumps({1: token, 40: n1, 43: id1})
        r = await send(ctx, Code.POST, "/authz-info", payload=payload, content_format=19)
        if r.code != Code.CREATED:
            return ctx, r
        answer = cbor2.loads(r.payload)
        salt = b"".join(cbor2.dumps(part) for part in (b"", n1, answer[42]))
        ctx.client_credentials[uri + "/*"] = Keys(secret, salt, answer[44], id1)
        return ctx, r

    try:
        secret = os.urandom(16)
        token = make_token(claims(b"one", secret, [["/lamp", 1]]))
        ctx, r = await login(token, secret)
        check("a token from Python is accepted", r.code == Code.CREATED, r)
        r = await send(ctx, Code.GET, "/lamp")
        check("aiocoap reads with the new keys", r.payload == b"off", r)
        r = await send(ctx, Code.GET, "/name")
        check("a public resource", r.payload == b"a lamp", r)
        r = await send(ctx, Code.PUT, "/lamp", payload=b"on")
        check("the token does not permit PUT", r.code == Code.METHOD_NOT_ALLOWED, r)
        r = await send(ctx, Code.GET, "/door")
        check("the token does not permit another path", r.code == Code.FORBIDDEN, r)

        plain = await aiocoap.Context.create_client_context()
        contexts.append(plain)
        r = await send(plain, Code.GET, "/lamp")
        hints = cbor2.loads(r.payload)
        check("without a token: the address of the authorization server",
              r.code == Code.UNAUTHORIZED and hints == {1: "coaps://as.example/token", 5: "lamp-7"}, hints)

        update = make_token(claims(b"one", None, [["/lamp", 5]]))
        r = await send(ctx, Code.POST, "/authz-info", payload=cbor2.dumps({1: update}), content_format=19)
        check("a second token changes the rights", r.code == Code.CREATED, r)
        r = await send(ctx, Code.PUT, "/lamp", payload=b"on")
        check("now PUT works", r.code == Code.CHANGED, r)

        for name, wrong, code in [
            ("another key", make_token(claims(b"x", secret, []), os.urandom(16)), Code.UNAUTHORIZED),
            ("an old token", make_token(claims(b"x", secret, [], seconds=-1)), Code.UNAUTHORIZED),
            ("another device", make_token({**claims(b"x", secret, []), 3: "door"}), Code.FORBIDDEN),
            ("text as rights", make_token({**claims(b"x", secret, []), 9: "read"}), Code.BAD_REQUEST),
        ]:
            _, r = await login(wrong, secret)
            check(f"refused: {name}", r.code == code, r)

        # The end of a token also ends the observation.
        for name, seconds in [("revoked", 60), ("expired", 3)]:
            secret = os.urandom(16)
            token = make_token(claims(name.encode(), secret, [["/lamp", 1]], seconds))
            ctx, _ = await login(token, secret)
            message = aiocoap.Message(code=Code.GET, uri=uri + "/lamp", observe=0)
            request = ctx.request(message)
            first = await asyncio.wait_for(request.response, 10)
            check(f"observation, later {name}", first.payload == b"on", first)
            if name == "revoked":
                digest = hashlib.sha256(base64.urlsafe_b64encode(token).rstrip(b"=")).digest()
                revoked = cbor2.dumps({0: [b"\x01" + digest]})
                await send(plain, Code.POST, "/test-revoke", payload=revoked)
            ended = False
            with contextlib.suppress(asyncio.TimeoutError):
                try:
                    async with asyncio.timeout(8):
                        async for _ in request.observation:
                            pass
                    ended = True
                except (aiocoap.error.Error, oscore.ProtectionInvalid):
                    ended = True
            check(f"the observation ends when the token is {name}", ended)
            _, r = await login(token, secret)
            check(f"no login with a token that is {name}", r.code == Code.UNAUTHORIZED, r)
    finally:
        device.terminate()
        device.wait()
        for ctx in contexts:
            await ctx.shutdown()
    print(f"{checks} checks passed")


asyncio.run(main())
