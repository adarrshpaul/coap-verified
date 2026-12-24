"""Group OSCORE (RFC 10021) with aiocoap: both sides, group mode and pairwise mode, and
false members. The group requests go to one address: aiocoap has no multicast test on macOS.

aiocoap 0.4.18 implements draft 23 and names the pairwise algorithm -7 on P-256. RFC 10021
section 2.1.10 says -27, so this test changes that one number in aiocoap.

Needs `aiocoap[oscore]` and `cargo build --example group --features group`.
"""

import asyncio
import os
import pathlib
import socket
import subprocess
import time

import aiocoap
import aiocoap.resource as resource
from aiocoap import oscore
from aiocoap.oscore_sitewrapper import OscoreSiteWrapper
from cryptography.hazmat.primitives.asymmetric import ec
import cbor2

PROGRAM = pathlib.Path(__file__).resolve().parents[2] / "target/debug/examples/group"
checks = 0


class Pairwise(oscore.ECDSA_SHA256_P256):
    value = -27


def check(name, ok, detail=""):
    global checks
    print("PASS" if ok else "FAIL", name, "" if ok else detail, flush=True)
    if not ok:
        raise SystemExit(1)
    checks += 1


def member(n):
    """The keys of examples/group.rs."""
    key = ec.derive_private_key(int.from_bytes(bytes([n]) * 32, "big"), ec.SECP256R1())
    p = key.public_key().public_numbers()
    cose = {1: 2, 3: -7, -1: 1, -2: p.x.to_bytes(32, "big"), -3: p.y.to_bytes(32, "big")}
    return key, cbor2.dumps({2: f"device {n}", 8: {1: cose}})


def group(n, key=None):
    aead = oscore.algorithms["AES-CCM-16-64-128"]
    return oscore.SimpleGroupContext(
        aead, oscore.hashfunctions["sha256"], oscore.ECDSA_SHA256_P256(), aead, Pairwise(),
        b"group 1", bytes([7]) * 16, bytes([9]) * 8, bytes([n]), key or member(n)[0], member(key and 3 or n)[1],
        {bytes([i]): member(i)[1] for i in (1, 2, 3) if i != n}, b"the group manager",
    )


def free_port():
    # aiocoap opens other ports above this one, so stay away from 65535.
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            if s.getsockname()[1] < 60000:
                return s.getsockname()[1]


async def ask(uri, context, code, payload=b""):
    ctx = await aiocoap.Context.create_client_context()
    try:
        ctx.client_credentials[f"{uri}/*"] = context
        m = aiocoap.Message(code=code, uri=f"{uri}/lamp", payload=payload)
        return await asyncio.wait_for(ctx.request(m).response, 5)
    finally:
        await ctx.shutdown()


async def their_client():
    port = free_port()
    server = subprocess.Popen([PROGRAM, "serve", "2", f"127.0.0.1:{port}"], stdout=subprocess.DEVNULL)
    uri = f"coap://127.0.0.1:{port}"
    try:
        time.sleep(0.5)
        # Our server started again, so it asks each member for a proof first. aiocoap repeats
        # the request with the proof by itself, in the pairwise mode.
        mine = group(1)
        r = await ask(uri, mine, aiocoap.PUT, b"zero")
        check("aiocoap client, first group request, with a proof", r.code == aiocoap.CHANGED, r)
        r = await ask(uri, mine.pairwise_for(b"\x02"), aiocoap.PUT, b"one")
        check("aiocoap client, pairwise request", r.code == aiocoap.CHANGED, r)
        r = await ask(uri, mine, aiocoap.PUT, b"two")
        check("aiocoap client, group request", r.code == aiocoap.CHANGED, r)
        r = await ask(uri, mine, aiocoap.GET)
        check("the last value arrived", r.payload == b"two", r)
        other = group(3)
        r = await ask(uri, other.pairwise_for(b"\x02"), aiocoap.GET)
        check("a second member can read", r.payload == b"two", r)
        r = await ask(uri, other, aiocoap.PUT, b"three")
        check("but it has no right to write", r.code == aiocoap.FORBIDDEN, r)
        false_one = group(1, key=member(3)[0])
        false_one.sender_sequence_number = 1000
        try:
            r = await ask(uri, false_one, aiocoap.PUT, b"four")
        except oscore.NotAProtectedMessage as e:  # a plain 4.00
            r = e.plain_message
        check("member 3 cannot speak for member 1", r.code == aiocoap.BAD_REQUEST, r)
        r = await ask(uri, mine, aiocoap.GET)
        check("the value did not change", r.payload == b"two", r)
    finally:
        server.terminate()
        server.wait()


class Lamp(resource.Resource):
    value = b"off"

    async def render_put(self, request):
        self.value = request.payload
        return aiocoap.Message(code=aiocoap.CHANGED)


async def their_server():
    port = free_port()
    site, lamp = resource.Site(), Lamp()
    site.add_resource(["lamp"], lamp)
    ctx = await aiocoap.Context.create_server_context(None, bind=("127.0.0.1", port))
    ctx.serversite = OscoreSiteWrapper(site, ctx.server_credentials)
    ctx.server_credentials[":group"] = group(2)
    try:
        for to in (["all"], ["one", "2"]):
            value = to[0]
            p = await asyncio.create_subprocess_exec(
                PROGRAM, *to, f"127.0.0.1:{port}", value,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={**os.environ, "WAIT_MS": "1500"},
            )
            out, err = await asyncio.wait_for(p.communicate(), 15)
            ok = out == b"2: 2.04\n" and lamp.value == value.encode()
            check(f"aiocoap server, request to {value}", ok, (out, err, lamp.value))
    finally:
        await ctx.shutdown()


def multicast():
    """Our own two servers with real multicast on this machine."""
    port, group_ip = str(free_port()), "239.1.2.3"
    env = {**os.environ, "MULTICAST_PORT": port, "LEISURE_MS": "300", "WAIT_MS": "2000"}
    # One multicast socket for each address and port on macOS, so two groups of one server.
    p = subprocess.Popen([PROGRAM, "serve", "2", "0.0.0.0:0", group_ip], stdout=subprocess.DEVNULL, env=env)
    try:
        time.sleep(0.5)
        out = subprocess.run([PROGRAM, "all", f"{group_ip}:{port}", "on"], capture_output=True, env=env).stdout
        check("real multicast request", out == b"2: 2.04\n", out)
    finally:
        p.terminate()
        p.wait()


async def main():
    await their_client()
    await their_server()
    multicast()
    print(checks, "checks passed")


asyncio.run(main())
