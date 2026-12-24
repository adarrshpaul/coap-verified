"""Independent check with the aiocoap client: python client.py coap://HOST:PORT

Every server in this repository (Rust, Python, TypeScript, gateway) must pass it.
With coap+ws:// it checks a WebSocket server, which does not accept block-wise uploads.
A server needs these resources:
  GET /temperature -> "22.3 C"      GET /large -> 5000 bytes of 0xFF
  GET /slow -> "done"               POST /echo -> the request body
"""

import asyncio
import sys

import aiocoap
from aiocoap import GET, POST, PUT, Message
from aiocoap.numbers import codes


async def main(base: str) -> None:
    ctx = await aiocoap.Context.create_client_context()

    async def ask(code, path, payload=b"", **options):
        msg = Message(code=code, uri=f"{base}/{path}", payload=payload, **options)
        return await asyncio.wait_for(ctx.request(msg).response, 40)

    async def check(name, response, code, payload=None):
        r = await response
        assert r.code == code, f"{name}: expected {code}, got {r.code} {r.payload[:80]!r}"
        if payload is not None:
            assert r.payload == payload, f"{name}: wrong body ({len(r.payload)} bytes)"
        print(f"ok   {name}")

    big = bytes(i % 256 for i in range(5000))
    await check("GET", ask(GET, "temperature"), codes.CONTENT, b"22.3 C")
    await check("GET block-wise", ask(GET, "large"), codes.CONTENT, b"\xff" * 5000)
    await check("GET slow", ask(GET, "slow"), codes.CONTENT, b"done")
    await check("POST", ask(POST, "echo", b"\xff\x00hi"), codes.CHANGED, b"\xff\x00hi")
    if base.startswith("coap://"):
        await check("POST block-wise both ways", ask(POST, "echo", big), codes.CHANGED, big)
    await check("not found", ask(GET, "missing"), codes.NOT_FOUND)
    await check("wrong Accept", ask(GET, "temperature", accept=60), codes.NOT_ACCEPTABLE)
    await check("If-Match is refused", ask(PUT, "echo", if_match=[b"x"]), codes.BAD_OPTION)
    many = [ask(POST, "echo", str(i).encode()) for i in range(100)]
    for i, r in enumerate(await asyncio.gather(*many)):
        assert r.payload == str(i).encode()
    print("ok   100 requests at the same time")
    await ctx.shutdown()


asyncio.run(main(sys.argv[1]))
