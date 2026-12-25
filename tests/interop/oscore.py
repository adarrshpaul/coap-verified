"""OSCORE, Observe and Echo with independent implementations: aiocoap and libcoap.

Needs `aiocoap[oscore]`, coap-client and coap-server (libcoap with OSCORE), and
`cargo build --examples --features algorithms`. The keys are those of RFC 8613 Appendix C.
"""

import asyncio
import contextlib
import json
import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time

import aiocoap
from aiocoap import oscore

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "target/debug/examples"
SECRET, SALT = "0102030405060708090a0b0c0d0e0f10", "9e7ca92223786340"
# The COSE numbers.
ALGORITHMS = {
    "AES-CCM-16-64-256": 11, "AES-CCM-16-128-128": 30, "AES-CCM-16-128-256": 31,
    "A128GCM": 1, "A256GCM": 3, "ChaCha20/Poly1305": 24,
}
checks = 0


def check(name, ok, detail=""):
    global checks
    print("PASS" if ok else "FAIL", name, "" if ok else detail, flush=True)
    if not ok:
        raise SystemExit(1)
    checks += 1


def tool(name):
    """Debian and Ubuntu add the name of the TLS library to the program name."""
    for full in (f"{name}-openssl", f"{name}-gnutls", name):
        path = shutil.which(full) or shutil.which(full, path="/opt/homebrew/opt/libcoap/bin")
        if path:
            return path
    raise SystemExit(f"{name} is missing")


def free_port():
    # aiocoap opens other ports above this one, so stay away from 65535.
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            if s.getsockname()[1] < 60000:
                return s.getsockname()[1]


@contextlib.contextmanager
def running(*cmd, **env):
    p = subprocess.Popen([str(c) for c in cmd], env={**os.environ, **env}, stdout=subprocess.DEVNULL)
    try:
        time.sleep(0.7)
        assert p.poll() is None, f"{cmd[0]} stopped"
        yield
    finally:
        p.terminate()
        p.wait()


def run(*cmd, stdin=b"", **env):
    p = subprocess.run([str(c) for c in cmd], input=stdin, capture_output=True, timeout=30, env={**os.environ, **env})
    return p.stdout, p.stderr.decode(errors="replace")


def aiocoap_context(folder, secret=SECRET, algorithm="AES-CCM-16-64-128"):
    folder.mkdir()
    settings = {"sender-id_hex": "", "recipient-id_hex": "01", "secret_hex": secret, "salt_hex": SALT,
                "algorithm": algorithm}
    (folder / "settings.json").write_text(json.dumps(settings))
    return oscore.FilesystemSecurityContext(str(folder))


async def with_aiocoap(uri, tmp):
    ctx = await aiocoap.Context.create_client_context()
    ctx.client_credentials[uri + "/*"] = aiocoap_context(tmp / "good")

    async def ask(code, path, **kw):
        return await asyncio.wait_for(ctx.request(aiocoap.Message(code=code, uri=uri + path, **kw)).response, 10)

    r = await ask(aiocoap.GET, "/clock")
    check("aiocoap, OSCORE GET", r.code == aiocoap.CONTENT and r.payload.isdigit(), r)
    r = await ask(aiocoap.POST, "/echo", payload=b"secret \xff text")
    check("aiocoap, OSCORE POST", r.payload == b"secret \xff text", r)
    r = await ask(aiocoap.GET, "/large")
    check("aiocoap, OSCORE with encrypted blocks", r.payload == b"\xff" * 3000, r)
    r = await ask(aiocoap.GET, "/none")
    check("aiocoap, encrypted 4.04", r.code == aiocoap.NOT_FOUND, r)

    request = ctx.request(aiocoap.Message(code=aiocoap.GET, uri=uri + "/clock", observe=0))
    values = [(await request.response).payload]
    async for m in request.observation:
        values.append(m.payload)
        if len(values) == 4:
            break
    numbers = [int(v) for v in values]
    check("aiocoap, encrypted notifications", numbers == sorted(set(numbers)), numbers)
    await ctx.shutdown()

    ctx = await aiocoap.Context.create_client_context()
    ctx.client_credentials[uri + "/*"] = aiocoap_context(tmp / "bad", "ff" * 16)
    try:
        r = await asyncio.wait_for(ctx.request(aiocoap.Message(code=aiocoap.GET, uri=uri + "/clock")).response, 10)
        check("aiocoap, wrong key is refused", not r.code.is_successful(), r)
    except (oscore.ProtectionInvalid, aiocoap.error.Error) as e:
        check(f"aiocoap, wrong key is refused ({type(e).__name__})", True)
    await ctx.shutdown()


async def algorithm_with_aiocoap(uri, tmp, algorithm):
    ctx = await aiocoap.Context.create_client_context()
    ctx.client_credentials[uri + "/*"] = aiocoap_context(tmp / str(ALGORITHMS[algorithm]), algorithm=algorithm)
    for path, code, payload in (("/echo", aiocoap.POST, b"secret \xff text"), ("/large", aiocoap.GET, b"")):
        r = await asyncio.wait_for(ctx.request(aiocoap.Message(code=code, uri=uri + path, payload=payload)).response, 10)
        check(f"aiocoap, {algorithm} {path}", r.payload == (payload or b"\xff" * 3000), r)
    await ctx.shutdown()


def libcoap_conf(path, sender, recipient):
    path.write_text(
        f'master_secret,hex,"{SECRET}"\nmaster_salt,hex,"{SALT}"\n'
        f'sender_id,hex,"{sender}"\nrecipient_id,hex,"{recipient}"\n'
    )
    return path


def main():
    tmp = pathlib.Path(tempfile.mkdtemp())
    client, server = tool("coap-client"), tool("coap-server")

    port = free_port()
    with running(BIN / "secure_server", f"127.0.0.1:{port}", NO_ADDRESS_CHECK="1"):
        asyncio.run(with_aiocoap(f"coap://127.0.0.1:{port}", tmp))
        out, err = run(client, "-m", "get", "-s", "3", f"coap://127.0.0.1:{port}/clock")
        check("libcoap, Observe without encryption", len(out.split()) >= 1 and len(out) >= 3, (out, err))

    # A new server and new counters: libcoap starts at sequence number 0.
    port = free_port()
    conf = libcoap_conf(tmp / "client.conf", "", "01")
    with running(BIN / "secure_server", f"127.0.0.1:{port}"):
        seq = f"{conf},{tmp / 'seq'}"
        out, err = run(client, "-E", seq, "-m", "post", "-e", "hello", f"coap://127.0.0.1:{port}/echo")
        check("libcoap, OSCORE POST", b"hello" in out, (out, err))

    port = free_port()
    with running(BIN / "secure_server", f"127.0.0.1:{port}"):
        out, err = run(client, "-m", "get", f"coap://127.0.0.1:{port}/clock")
        check("libcoap, server that checks addresses", out.strip().isdigit(), (out, err))
        out, err = run(BIN / "client", f"127.0.0.1:{port}", "get", "clock")
        check("our client, server that checks addresses", out.isdigit(), (out, err))

    port = free_port()
    with running(server, "-A", "127.0.0.1", "-p", port, "-d", "10"):
        at = f"127.0.0.1:{port}"
        out, err = run(BIN / "client", at, "get", "/time")
        check("our client, libcoap server", "2.05" in err and out, (out, err))
        big = bytes(i % 251 for i in range(4000))
        _, err = run(BIN / "client", at, "put", "/example_data", stdin=big)
        check("our client, Block1 upload to libcoap", "2.0" in err, err)
        out, err = run(BIN / "client", at, "get", "/example_data")
        check("our client, Block2 download from libcoap", out == big, (len(out), err))
        p = subprocess.Popen([BIN / "client", at, "observe", "/time"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        time.sleep(3.5)
        p.terminate()
        lines = p.communicate()[0].splitlines()
        check("our client, Observe on libcoap", len(lines) >= 3, lines)

    port = free_port()
    conf = libcoap_conf(tmp / "server.conf", "01", "")
    with running(server, "-A", "127.0.0.1", "-p", port, "-E", conf):
        out, err = run(BIN / "client", f"127.0.0.1:{port}", "get", "/time", OSCORE="1")
        check("our client, OSCORE to libcoap", "2.05" in err and out, (out, err))

    for algorithm, number in ALGORITHMS.items():
        port = free_port()
        with running(BIN / "secure_server", f"127.0.0.1:{port}", NO_ADDRESS_CHECK="1", ALGORITHM=str(number)):
            asyncio.run(algorithm_with_aiocoap(f"coap://127.0.0.1:{port}", tmp, algorithm))
    # Not with libcoap 4.3.5: it makes keys of 16 bytes for each algorithm (CONTEXT_KEY_LEN), so its
    # AES-256 does not work with ours or with aiocoap.
    print(f"{checks} checks passed")


main()
