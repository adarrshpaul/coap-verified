"""DNS over CoAP (RFC 9953): aiocoap asks our forwarder, and a small DNS server in Python answers.

Needs aiocoap and `cargo build --example dns`.
"""

import asyncio
import socket
import struct
import subprocess

import aiocoap
from aiocoap import Code

from programs import ours

OURS = ours("dns")
QUERY = bytes.fromhex("0000010000010000000000000765 78616d706c65036f7267 00001c0001")
checks = 0


def check(name, ok, detail=""):
    global checks
    print("PASS" if ok else "FAIL", name, "" if ok else repr(detail)[:500], flush=True)
    if not ok:
        raise SystemExit(1)
    checks += 1


class Dns(asyncio.DatagramProtocol):
    def __init__(self):
        self.ids = []

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.ids.append(data[:2])
        if b"silent" in data:
            return
        ip = bytes(range(16))
        record = struct.pack(">HHHIH", 0xC00C, 28, 1, 300, 16) + ip
        answer = data[:2] + b"\x81\x80" + data[4:6] + b"\0\x01" + data[8:] + record
        # First a false answer with a wrong ID, as an attacker sends it.
        wrong = bytes([data[0] ^ 1]) + answer[1:-1] + b"\xff"
        self.transport.sendto(wrong, addr)
        self.transport.sendto(answer, addr)


async def main():
    loop = asyncio.get_running_loop()
    transport, dns = await loop.create_datagram_endpoint(Dns, local_addr=("127.0.0.1", 0))
    upstream = "%s:%d" % transport.get_extra_info("sockname")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    mine = subprocess.Popen([*OURS, f"127.0.0.1:{port}", upstream], stdout=subprocess.PIPE)
    mine.stdout.readline()
    ctx = await aiocoap.Context.create_client_context()

    async def ask(payload, code=Code.FETCH, **options):
        options = {"content_format": 553, "accept": 553, **options}
        m = aiocoap.Message(code=code, uri=f"coap://127.0.0.1:{port}/", payload=payload, **options)
        return await asyncio.wait_for(ctx.request(m).response, 10)

    try:
        r = await ask(QUERY)
        check("the answer has the correct address", r.code == Code.CONTENT and r.payload.endswith(bytes(range(16))), r.payload)
        check("the time is in Max-Age and not in the record", r.opt.max_age == 300 and r.payload[-22:-18] == bytes(4), r)
        check("Content-Format 553", r.opt.content_format == 553, r.opt.content_format)
        parts = await ask(QUERY, block2=(0, False, 1))
        check("the answer in parts of 32 bytes is the same", parts.payload == r.payload, parts)
        check("the forwarder uses a new random ID each time", len(set(dns.ids)) == 2 and r.payload[:2] == b"\0\0", dns.ids)
        slow = asyncio.create_task(ask(QUERY.replace(b"\x07example", b"\x06silent")))
        fast = await asyncio.wait_for(ask(QUERY), 2)
        check("one slow question does not stop the others", fast.code == Code.CONTENT and not slow.done(), fast)
        r = await slow
        check("no answer from the DNS server: SERVFAIL", r.code == Code.CONTENT and r.payload[3] & 15 == 2 and r.opt.max_age == 0, r)
        r = await ask(QUERY, content_format=0)
        check("another Content-Format is refused", r.code == Code.UNSUPPORTED_CONTENT_FORMAT, r)
        r = await ask(QUERY[:9])
        check("half a question is refused", r.code == Code.BAD_REQUEST, r)
    finally:
        mine.terminate()
        mine.wait()
        await ctx.shutdown()
        transport.close()
    print(f"{checks} checks passed")


asyncio.run(main())
