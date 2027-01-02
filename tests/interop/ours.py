"""The same programs as in examples/*.rs, with the Python package. See programs.py."""

import asyncio
import pathlib
import sys
import time

from coap_verified import App, Certificate, Certificates, ClientKeys, DeviceKeys, SecureApp, SharedKey, connect
from coap_verified.ace import TokenApp, read_revoked
from coap_verified.directory import Registration, ResourceDirectory
from coap_verified.dns import handler, udp_resolver
from coap_verified.proxy import serve_proxy
from coap_verified.renew import RenewApp
from coap_verified.stores import MemoryStore

forever = asyncio.Event


def split(address):
    host, _, port = address.rpartition(":")
    return host, int(port)


async def serve(app, address):
    # Nobody on the network can send from a loopback address, and aiocoap has no Echo option here.
    server = await app.serve_udp(*split(address), verify_addresses=False)
    print(f"listening on {address}", flush=True)
    return server


async def directory(first, *more):
    if first != "register":
        keep = await serve(ResourceDirectory(fresh=False, simple=True), first)
        return await forever().wait(), keep
    address, name, links = more
    print("registering", flush=True)
    device = Registration(await connect(f"coap://{address}"), name, links)
    await device.ready()
    print(f"registered: {str(device.registered).lower()}", flush=True)
    await forever().wait()


async def proxy(address, flag=""):
    keep = await serve_proxy(*split(address), allow_internal=flag == "--allow-internal")
    print(f"listening on {address}", flush=True)
    return await forever().wait(), keep


async def ace(address):
    app = App()
    state = {"lamp": "off"}
    app.get("/name")(lambda _: "a lamp")
    app.get("/lamp", obs=True)(lambda _: state["lamp"])

    @app.put("/lamp")
    async def put(r):
        state["lamp"] = r.text()
        state["news"] = asyncio.ensure_future(server.notify("/lamp"))

    class Device(TokenApp):
        async def _dispatch(self, raw, *more, **named):
            if raw[1] != ["test-revoke"]:
                return await super()._dispatch(raw, *more, **named)
            # Only for the test. A real device observes this list at its authorization server.
            await self.revoke(read_revoked(raw[4]))
            return 0x44, [], b""

    device = Device(
        app,
        key=b"public test key!",
        audience="lamp-7",
        token_address="coaps://as.example/token",
        public={"/name": ["GET"]},
    )
    server = await serve(device, address)
    await forever().wait()


async def dns(address, upstream):
    app = App()
    app.route("FETCH", "/")(handler(udp_resolver(*split(upstream))))
    keep = await serve(app, address)
    return await forever().wait(), keep


async def secure(address):
    app, runs = App(), []

    @app.post("/{up}/{down}")
    async def command(r):
        if len(r.payload) != int(r.params["up"]):
            return "damaged"
        runs.append(1)
        return chr(96 + len(runs)) * int(r.params["down"])

    device = DeviceKeys("c", bytes(range(1, 17)))
    keep = await serve(SecureApp(app, keys=lambda *_: device, store=MemoryStore()), address)
    return await forever().wait(), keep


async def renew(role, address, path="", count="1"):
    secret, salt = bytes(range(1, 17)), bytes.fromhex("9e7ca92223786340")
    if role == "serve":
        app, requests = App(), []

        @app.get("/time")
        async def time(_):
            requests.append(1)
            return f"request {len(requests)}"

        device = DeviceKeys("client", secret, salt, b"\1")
        keep = await serve(RenewApp(app, keys=lambda kid: device if kid == b"" else None), address)
        return await forever().wait(), keep
    async with await connect(f"coap://{address}", keys=ClientKeys(secret, b"", "renew", salt, b"\1")) as client:
        for i in range(int(count)):
            if i:
                await asyncio.sleep(1)
            r = await client.get(f"/{path}")
            print(f"{r.code}: {r.text()}", flush=True)


async def dtls(role, address, *more):
    def own(chain, key):
        return Certificate(pathlib.Path(chain).read_text(), pathlib.Path(key).read_text())

    key = SharedKey("lamp-7", b"public test key!")
    if role == "serve":
        start, app = time.monotonic(), App()
        app.get("/clock", obs=True)(lambda _: str(int(time.monotonic() - start)))
        app.get("/large")(lambda _: b"\xff" * 3000)
        app.post("/echo")(lambda r: r.payload)
        settings = {"devices": {key.identity: key.key}}
        if more:
            settings["certificate"] = own(*more[:2])
        if more[2:]:
            settings["client_ca"] = pathlib.Path(more[2]).read_text()

        def log(s):
            print(f'connected: "{s.identity or ""}" with DTLS {s.version.replace(".", "")}', flush=True)

        server = await app.serve_dtls(*split(address), **settings, on_connect=log)
        print(f"listening on {address}", flush=True)
        while True:
            await asyncio.sleep(1)
            await server.notify("/clock")
    path, *files = more
    if files:
        name, ca, *mine = files
        key = Certificates(pathlib.Path(ca).read_text(), own(*mine) if mine else None, name)
    async with await connect(f"coaps://{address}", dtls=key) as client:
        r = await client.get(f"/{path}")
        print(r.code, r.text(), flush=True)


async def ws(action, uri, path, *more):
    from coap_verified import Certificates

    is_obs = action == "observe"
    count = int(more[0]) if is_obs else 0
    rest = more[1:] if is_obs else more
    ca, server = (rest[0], rest[1] if len(rest) > 1 else None) if rest else (None, None)
    tls = Certificates(pathlib.Path(ca).read_text(), server=server) if ca else None
    async with await connect(uri, tls=tls) as client:
        if action == "get":
            r = await client.get(path)
            print(r.code, file=sys.stderr, flush=True)
            sys.stdout.buffer.write(r.payload)
            sys.stdout.buffer.flush()
        elif action == "put":
            r = await client.put(path, sys.stdin.buffer.read())
            print(r.code, file=sys.stderr, flush=True)
        elif is_obs:
            seen = 0
            async for item in client.observe(path):
                print(item.response.text(), flush=True)
                seen += 1
                if seen >= count:
                    break
        else:
            raise SystemExit(f"unknown action {action}")


programs = {"dtls": dtls, "directory": directory, "proxy": proxy, "ace": ace, "dns": dns, "renew": renew, "secure": secure, "ws": ws}
asyncio.run(programs[sys.argv[1]](*sys.argv[2:]))
