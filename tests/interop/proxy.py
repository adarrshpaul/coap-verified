"""Our proxy between independent implementations: aiocoap and libcoap.

Needs aiocoap, coap-client (libcoap), and `cargo build --example proxy`.
"""

import asyncio
import contextlib
import pathlib
import shutil
import socket
import subprocess

import aiocoap
import aiocoap.resource as resource
from aiocoap import Code
from aiocoap.proxy.client import ProxyForwarder

OURS = pathlib.Path(__file__).resolve().parents[2] / "target/debug/examples/proxy"
LARGE = bytes(i * 7 % 251 for i in range(20_000))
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


class Counted(resource.Resource):
    def __init__(self, body, max_age=60):
        super().__init__()
        self.body, self.max_age, self.asked = body, max_age, 0

    async def render_get(self, request):
        self.asked += 1
        return aiocoap.Message(payload=self.body, max_age=self.max_age)

    async def render_put(self, request):
        self.body = request.payload
        return aiocoap.Message(code=Code.CHANGED)


class Clock(resource.ObservableResource):
    def __init__(self):
        super().__init__()
        self.value, self.observers = 0, 0

    def tick(self):
        self.value += 1
        self.updated_state()

    def update_observation_count(self, count):
        self.observers = count

    async def render_get(self, request):
        return aiocoap.Message(payload=str(self.value).encode())


async def start(*arguments):
    port = free_port()
    process = await asyncio.create_subprocess_exec(
        str(OURS), f"127.0.0.1:{port}", *arguments, stdout=subprocess.PIPE
    )
    await asyncio.wait_for(process.stdout.readline(), 10)
    return process, port


async def until(condition):
    for _ in range(100):
        if condition():
            return True
        await asyncio.sleep(0.1)
    return False


async def main():
    small, large, clock = Counted(b"22.5"), Counted(LARGE), Clock()
    site = resource.Site()
    site.add_resource(["small"], small)
    site.add_resource(["large"], large)
    site.add_resource(["clock"], clock)
    server_port = free_port()
    server = await aiocoap.Context.create_server_context(site, bind=("127.0.0.1", server_port))
    base = f"coap://127.0.0.1:{server_port}"
    proxy, port = await start("--allow-internal")
    strict, strict_port = await start()
    contexts = [await aiocoap.Context.create_client_context() for _ in range(3)]
    through = [ProxyForwarder(f"coap://127.0.0.1:{port}", c) for c in contexts]

    async def ask(client, path, code=Code.GET, payload=b""):
        message = aiocoap.Message(code=code, uri=base + path, payload=payload)
        return await asyncio.wait_for(client.request(message).response, 20)

    try:
        r = await ask(through[0], "/small")
        check("aiocoap gets a response through the proxy", r.payload == b"22.5", r)
        r = await ask(through[1], "/small")
        check("the second client gets it from the cache", r.payload == b"22.5" and small.asked == 1, small.asked)
        r = await ask(through[0], "/small", Code.PUT, b"23")
        check("aiocoap changes the value", r.code == Code.CHANGED, r)
        r = await ask(through[1], "/small")
        check("the cache has no old value", r.payload == b"23", r.payload)
        r = await ask(through[0], "/large")
        check("20,000 bytes arrive in blocks", r.payload == LARGE, len(r.payload))
        r = await ask(through[0], "/large", Code.PUT, LARGE[::-1])
        check("20,000 bytes go in blocks", r.code == Code.CHANGED and large.body == LARGE[::-1], r)
        r = await ask(through[0], "/none")
        check("an error of the server arrives", r.code == Code.NOT_FOUND, r)

        seen = [[], []]
        requests = []
        for client, values in zip(through, seen):
            message = aiocoap.Message(code=Code.GET, uri=base + "/clock", observe=0)
            request = client.request(message)
            values.append((await asyncio.wait_for(request.response, 20)).payload)
            request.observation.register_callback(lambda m, values=values: values.append(m.payload))
            requests.append(request)
        check("two clients share one observation", clock.observers == 1, clock.observers)
        clock.tick()
        arrived = await until(lambda: all(v[-1] == b"1" for v in seen))
        check("both clients get the new state", arrived, seen)
        for request in requests:
            request.observation.cancel()


        def ended():
            clock.tick()
            return clock.observers == 0

        # aiocoap accepts one more notification, and refuses the next one with a Reset.
        check("the observation ends with the last client", await until(ended), clock.observers)

        r = await ask(ProxyForwarder(f"coap://127.0.0.1:{strict_port}", contexts[2]), "/small")
        check("without the flag, local servers are closed", r.code == Code.FORBIDDEN, r)

        async def libcoap(*arguments):
            command = [tool("coap-client"), "-B", "10", *arguments]
            p = await asyncio.create_subprocess_exec(*command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            out, _ = await asyncio.wait_for(p.communicate(), 20)
            return out

        out = await libcoap("-P", f"coap://127.0.0.1:{port}", base + "/small")
        check("libcoap gets a response through the proxy", b"23" in out, out)
        out = await libcoap("-P", f"coap://127.0.0.1:{port}", base + "/large")
        check("libcoap gets 20,000 bytes", LARGE[::-1] in out, out)
        out = await libcoap("-P", f"coap://127.0.0.1:{port}", "coap://127.0.0.1:1/x", "-B", "3")
        check("a server that is off gives no content", b"2.05" not in out, out)
    finally:
        for process in (proxy, strict):
            with contextlib.suppress(ProcessLookupError):
                process.terminate()
            await process.wait()
        for context in [*contexts, server]:
            await context.shutdown()
    print(f"{checks} checks passed")


asyncio.run(main())
