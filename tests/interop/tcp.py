"""CoAP over TCP (RFC 8323) with independent implementations: aiocoap and libcoap.

Needs aiocoap, coap-client and coap-server (libcoap with TCP), and `cargo build --example tcp`.
"""

import asyncio
import contextlib
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time

import aiocoap
import aiocoap.resource as resource
from aiocoap import Code

OURS = pathlib.Path(__file__).resolve().parents[2] / "target/debug/examples/tcp"
LARGE = bytes(i * 7 % 251 for i in range(50_000))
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
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def running(port, *command):
    p = subprocess.Popen([str(c) for c in command], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), 1):
                break
            time.sleep(0.05)
        else:
            raise SystemExit(f"{command[0]} does not listen")
        yield
    finally:
        p.terminate()
        p.wait(10)


async def ours(port, method, path, payload=b""):
    p = await asyncio.create_subprocess_exec(
        str(OURS), f"127.0.0.1:{port}", method, path,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = await asyncio.wait_for(p.communicate(payload), 20)
    return out, err.decode()


async def aiocoap_client(port):
    context = await aiocoap.Context.create_client_context()
    uri = f"coap+tcp://127.0.0.1:{port}"

    async def ask(code, path, payload=b"", **options):
        m = aiocoap.Message(code=code, uri=uri + path, payload=payload, **options)
        return await asyncio.wait_for(context.request(m).response, 20)

    r = await ask(Code.GET, "/temperature")
    check("aiocoap client: GET", r.payload == b"22.3 C", r)
    r = await ask(Code.GET, "/none")
    check("aiocoap client: 4.04", r.code == Code.NOT_FOUND, r)
    r = await ask(Code.PUT, "/note", LARGE)
    check("aiocoap client: large PUT", r.code == Code.CHANGED, r)
    r = await ask(Code.GET, "/note")
    check("aiocoap client: large GET", r.payload == LARGE, len(r.payload))
    r = await ask(Code.POST, "/echo", LARGE)
    check("aiocoap client: large both ways", r.payload == LARGE, len(r.payload))
    many = await asyncio.gather(*(ask(Code.POST, "/echo", str(i).encode()) for i in range(50)))
    check("aiocoap client: 50 requests at the same time", [r.payload for r in many] == [str(i).encode() for i in range(50)])

    request = context.request(aiocoap.Message(code=Code.GET, uri=uri + "/note", observe=0))
    await asyncio.wait_for(request.response, 10)
    news = aiter(request.observation)
    await ask(Code.PUT, "/note", b"new")
    r = await asyncio.wait_for(anext(news), 10)
    check("aiocoap client: Observe", r.payload == b"new", r)
    await context.shutdown()


class Note(resource.ObservableResource):
    value = b"start"

    async def render_get(self, request):
        return aiocoap.Message(payload=self.value)

    async def render_put(self, request):
        self.value = request.payload
        self.updated_state()
        return aiocoap.Message(code=Code.CHANGED)


async def aiocoap_server(port):
    site = resource.Site()
    site.add_resource(["note"], Note())
    context = await aiocoap.Context.create_server_context(site, bind=("127.0.0.1", port), transports=["tcpserver"])
    out, err = await ours(port, "get", "note")
    check("aiocoap server: GET", out == b"start", (out, err))
    out, err = await ours(port, "put", "note", LARGE)
    check("aiocoap server: large PUT", "2.04" in err, err)
    out, err = await ours(port, "get", "note")
    check("aiocoap server: large GET", out == LARGE, (len(out), err))
    # aiocoap 0.4.18 sends an observed resource in one message, also if it is larger than our
    # Max-Message-Size. Then we end the connection. So this resource is small.
    await ours(port, "put", "note", b"old")
    p = await asyncio.create_subprocess_exec(str(OURS), f"127.0.0.1:{port}", "observe", "note",
                                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    line = await asyncio.wait_for(p.stdout.readline(), 10)
    check("aiocoap server: first state", line == b"old\n", line)
    await ours(port, "put", "note", b"new")
    line = await asyncio.wait_for(p.stdout.readline(), 10)
    p.kill()
    await p.wait()
    check("aiocoap server: Observe", line == b"new\n", line)
    await context.shutdown()


def libcoap(port, server_port):
    def client(port, *args):
        with tempfile.NamedTemporaryFile() as out:
            p = subprocess.run([tool("coap-client"), "-B", "10", "-o", out.name, *args],
                               capture_output=True, timeout=30)
            return pathlib.Path(out.name).read_bytes(), p.stderr
    uri = f"coap+tcp://127.0.0.1:{port}"
    out, err = client(port, "-m", "get", f"{uri}/temperature")
    check("libcoap client: GET", out == b"22.3 C", (out, err))
    with tempfile.NamedTemporaryFile() as f:
        f.write(LARGE)
        f.flush()
        client(port, "-m", "put", "-f", f.name, f"{uri}/note")
        out, err = client(port, "-m", "get", f"{uri}/note")
        check("libcoap client: large PUT and GET", out == LARGE, (len(out), err))

    with running(server_port, tool("coap-server"), "-A", "127.0.0.1", "-p", server_port, "-d", "10"):
        out, err = asyncio.run(ours(server_port, "get", ".well-known/core"))
        check("libcoap server: GET", b"</time>" in out, (out, err))
        asyncio.run(ours(server_port, "put", "large", LARGE))
        out, err = asyncio.run(ours(server_port, "get", "large"))
        check("libcoap server: large PUT and GET", out == LARGE, (len(out), err))


port = free_port()
with running(port, OURS, "serve", f"127.0.0.1:{port}"):
    asyncio.run(aiocoap_client(port))
    asyncio.run(aiocoap_server(free_port()))
    libcoap(port, free_port())
print(checks, "checks passed")
