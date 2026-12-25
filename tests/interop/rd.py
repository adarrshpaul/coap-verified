"""The resource directory (RFC 9176) with aiocoap in both roles, and lookups by libcoap.

Needs aiocoap with linkheader, coap-client (libcoap), and `cargo build --example directory`.
"""

import asyncio
import contextlib
import shutil
import socket
import subprocess
import sys

import aiocoap
import aiocoap.resource as resource
from aiocoap import Code
from aiocoap.resourcedirectory.client.register import Registerer

from programs import ours
from udp_only import udp_server

OURS = ours("directory")
checks = 0


def check(name, ok, detail=""):
    global checks
    print("PASS" if ok else "FAIL", name, "" if ok else repr(detail)[:500], flush=True)
    if not ok:
        raise SystemExit(1)
    checks += 1


def tool(name):
    for full in (name, f"{name}-openssl", f"{name}-notls"):
        if path := shutil.which(full) or shutil.which(full, path="/opt/homebrew/opt/libcoap/bin"):
            return path
    raise SystemExit(f"{name} is missing")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Lamp(resource.Resource):
    rt = "light"

    async def render_get(self, request):
        return aiocoap.Message(payload=b"on")


@contextlib.asynccontextmanager
async def program(*command, **options):
    p = await asyncio.create_subprocess_exec(*command, stdout=subprocess.PIPE, **options)
    try:
        yield p
    finally:
        with contextlib.suppress(ProcessLookupError):
            p.terminate()
        await p.wait()


async def main():
    site = resource.Site()
    site.add_resource([".well-known", "core"], resource.WKCResource(site.get_resources_as_linkheader))
    site.add_resource(["lamp"], Lamp())
    port, device_port = free_port(), free_port()
    device = await udp_server(site, device_port)
    # Here one socket is client and server, as in a real device.
    client = await aiocoap.Context.create_client_context()

    async def get(uri, **options):
        for attempt in range(40):
            message = aiocoap.Message(code=options.pop("code", Code.GET), uri=uri, **options)
            try:
                return await asyncio.wait_for(client.request(message).response, 10)
            except aiocoap.error.NetworkError:
                await asyncio.sleep(0.25)
        raise SystemExit(f"no answer from {uri}")

    async def until(uri, condition):
        for _ in range(80):
            r = await get(uri)
            if condition(r):
                return r
            await asyncio.sleep(0.1)
        return r

    rd = f"coap://127.0.0.1:{port}"
    base = f"coap://127.0.0.1:{device_port}"
    async with program(*OURS, f"127.0.0.1:{port}") as mine:
        await asyncio.wait_for(mine.stdout.readline(), 10)
        request = client.request(aiocoap.Message(code=Code.GET, uri=rd + "/rd-lookup/res?rt=light", observe=0))
        first = await asyncio.wait_for(request.response, 10)
        check("a lookup without devices is an empty list", first.code == Code.CONTENT and first.payload == b"", first)
        changes = request.observation.__aiter__()

        # aiocoap finds the directory, reads its own links and registers. It renews after 1.5 s.
        # Not with link_source: aiocoap 0.4.18 then sends the POST as an acknowledgement and stops.
        client.serversite = site
        parameters = {"ep": "lamp1", "et": "x", "base": base}
        registerer = Registerer(client, rd=rd, lt=2, registration_parameters=parameters)
        r = await asyncio.wait_for(changes.__anext__(), 10)
        check("the observer sees the new device of aiocoap", f"<{base}/lamp>".encode() in r.payload, r.payload)
        await asyncio.sleep(3)
        r = await get(rd + "/rd-lookup/ep?et=x")
        check("aiocoap renews its registration", b'ep="lamp1"' in r.payload and f'base="{base}"'.encode() in r.payload, r.payload)
        # The next renewal can be on its way at this moment.
        for _ in range(20):
            if registerer.state == "registered":
                break
            await asyncio.sleep(0.05)
        check("aiocoap is satisfied", registerer.state == "registered", registerer.state)
        await registerer.shutdown()
        r = await until(rd + "/rd-lookup/ep", lambda r: r.payload == b"")
        check("the device disappears without a renewal", r.payload == b"", r.payload)

        r = await get(rd + "/.well-known/rd?ep=x&base=coap://h", code=Code.POST)
        check("a simple registration with a base is refused", r.code == Code.BAD_REQUEST, r)
        # The device sends from the port of its server.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            s.settimeout(5)
            loop = asyncio.get_running_loop()
            message = aiocoap.Message(code=Code.POST, mtype=aiocoap.CON, mid=1, token=b"a")
            message.opt.uri_path, message.opt.uri_query = (".well-known", "rd"), ("ep=simple",)
            s.sendto(message.encode(), ("127.0.0.1", port))
            answered = {}
            for _ in range(4):
                data, peer = await loop.run_in_executor(None, s.recvfrom, 2048)
                m = aiocoap.Message.decode(data)
                if m.code == Code.GET:
                    check("the directory asks for the links", m.opt.uri_path == (".well-known", "core"), m.opt)
                    reply = aiocoap.Message(code=Code.CONTENT, mtype=aiocoap.ACK, mid=m.mid, token=m.token, payload=b"</s>;rt=light")
                    reply.opt.content_format = 40
                    s.sendto(reply.encode(), peer)
                elif m.code == Code.CHANGED:
                    answered = m
                    break
            check("the simple registration succeeds", answered and answered.token == b"a", answered)

        request.observation.cancel()
        command = [tool("coap-client"), "-B", "5", rd + "/rd-lookup/res?ep=simple"]
        p = await asyncio.create_subprocess_exec(*command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out, _ = await asyncio.wait_for(p.communicate(), 20)
        check("libcoap finds the simple device", b'/s>;rt="light"' in out, out)

    # Our device in the directory of aiocoap.
    port = free_port()
    rd = f"coap://127.0.0.1:{port}"
    async with program(sys.executable, "-m", "aiocoap.cli.rd", "--bind", f"127.0.0.1:{port}"):
        core = await get(rd + "/.well-known/core?rt=core.rd*")
        links = aiocoap.util.linkformat.parse(core.payload.decode()).links
        lookup = next(l.href for l in links if "core.rd-lookup-ep" in str(l))
        async with program(*OURS, "register", f"127.0.0.1:{port}", "ours", "</t>;rt=heat") as mine:
            lines = [await asyncio.wait_for(mine.stdout.readline(), 10) for _ in range(2)]
            check("our device registers with aiocoap", b"registered: true" in lines[1], lines)
            r = await get(rd + lookup)
            check("aiocoap lists our device", b'ep="ours"' in r.payload or b"ep=ours" in r.payload, r.payload)
    for context in (client, device):
        await context.shutdown()
    print(f"{checks} checks passed")


asyncio.run(main())
