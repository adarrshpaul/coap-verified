"""EDHOC (RFC 9528) and the combined request (RFC 9668) with aiocoap, which uses the
independent library lakers for the handshake. Both sides, both flows, and wrong keys.

Needs `aiocoap[oscore]`, lakers-python, and `cargo build --example edhoc --features edhoc`.
"""

import asyncio
import pathlib
import socket
import subprocess
import time

import aiocoap
import aiocoap.resource as resource
from aiocoap.edhoc import CoseKeyForEdhoc
from aiocoap.oscore_sitewrapper import OscoreSiteWrapper

PROGRAM = pathlib.Path(__file__).resolve().parents[2] / "target/debug/examples/edhoc"
checks = 0


def check(name, ok, detail=""):
    global checks
    print("PASS" if ok else "FAIL", name, "" if ok else detail, flush=True)
    if not ok:
        raise SystemExit(1)
    checks += 1


def key(byte, kid, subject):
    """The key pairs of examples/edhoc.rs."""
    k = CoseKeyForEdhoc.from_map({1: 2, -1: 1, -4: bytes([byte]) * 32})
    return k.secret_to_map(), k.as_ccs(kid, subject)


LOCK, PHONE, STRANGER = key(5, b"lock", "door 1"), key(6, b"phone", "Anna"), key(8, b"phone", "Anna")


def free_port():
    # aiocoap opens other ports above this one, so stay away from 65535.
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            if s.getsockname()[1] < 60000:
                return s.getsockname()[1]


def credentials(own, peer, **more):
    return {
        "edhoc-oscore": {
            "suite": 2,
            "method": 3,
            "own_cred_style": "by-key-id",
            "own_cred": own[1],
            "private_key": own[0],
            **({"peer_cred": peer[1]} if peer else {}),
            **more,
        }
    }


async def ask(uri, own, peer, combined, code=aiocoap.GET, path="temperature", payload=b""):
    ctx = await aiocoap.Context.create_client_context()
    try:
        use = credentials(own, peer, use_combined_edhoc=combined)
        ctx.client_credentials.load_from_dict({f"{uri}/*": use})
        for _ in range(2):  # the second request uses the keys of the first one
            m = aiocoap.Message(code=code, uri=f"{uri}/{path}", payload=payload)
            r = await asyncio.wait_for(ctx.request(m).response, 5)
        return r
    finally:
        await ctx.shutdown()


async def refused(*args):
    try:
        r = await ask(*args)
        return not r.code.is_successful()
    except Exception:
        return True


async def their_client():
    port = free_port()
    server = subprocess.Popen([PROGRAM, "serve", f"127.0.0.1:{port}"], stdout=subprocess.DEVNULL)
    uri = f"coap://127.0.0.1:{port}"
    try:
        time.sleep(0.5)
        for combined in (True, False):
            name = f"aiocoap client, {'combined' if combined else 'sequential'}"
            r = await ask(uri, PHONE, LOCK, combined)
            check(name, r.payload == b"22.3 C", r)
            r = await ask(uri, PHONE, LOCK, combined, aiocoap.POST, "echo", b"hello")
            check(f"{name}, POST", (r.code, r.payload) == (aiocoap.CHANGED, b"hello"), r)
            check(f"{name}, unknown client key", await refused(uri, STRANGER, LOCK, combined))
            check(f"{name}, wrong server key", await refused(uri, PHONE, STRANGER, combined))
        check("the server still works", (await ask(uri, PHONE, LOCK, True)).payload == b"22.3 C")
    finally:
        server.terminate()
        server.wait()


class Temperature(resource.Resource):
    async def render_get(self, request):
        assert isinstance(request.remote.authenticated_claims, list)
        return aiocoap.Message(payload=b"22.3 C", content_format=0)


class Echo(resource.Resource):
    async def render_post(self, request):
        return aiocoap.Message(code=aiocoap.CHANGED, payload=request.payload)


async def their_server(known, expect):
    port = free_port()
    site = resource.Site()
    site.add_resource(["temperature"], Temperature())
    site.add_resource(["echo"], Echo())
    ctx = await aiocoap.Context.create_server_context(None, bind=("127.0.0.1", port))
    ctx.serversite = OscoreSiteWrapper(site, ctx.server_credentials)
    ctx.server_credentials.load_from_dict(
        {
            f"coap://127.0.0.1:{port}/*": credentials(LOCK, None),
            ":phone": {"edhoc-oscore": {"suite": 2, "method": 3, "peer_cred": known[1]}},
        }
    )
    try:
        for flow in ("combined", "sequential"):
            p = await asyncio.create_subprocess_exec(
                PROGRAM, flow, f"127.0.0.1:{port}", stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            out, err = await asyncio.wait_for(p.communicate(), 15)
            good = out == b"2.05 22.3 C\n2.04 hello\n"
            check(f"aiocoap server, {flow}, {'known' if expect else 'unknown'} client", good == expect, (out, err))
    finally:
        await ctx.shutdown()


async def main():
    await their_client()
    await their_server(PHONE, True)
    await their_server(STRANGER, False)
    print(checks, "checks passed")


asyncio.run(main())
