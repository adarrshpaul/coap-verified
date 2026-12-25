"""CoAP over TLS (`coaps+tcp`, RFC 8323) with independent implementations: libcoap and aiocoap.

Needs aiocoap, openssl, coap-client and coap-server (libcoap with TLS), and
`cargo build -p coap-tls-example`. All certificates are new for each run.
"""

import asyncio
import contextlib
import pathlib
import shutil
import socket
import ssl
import subprocess
import tempfile
import time

import aiocoap
import aiocoap.resource as resource
from aiocoap import Code
from aiocoap.credentials import CredentialsMap

OURS = pathlib.Path(__file__).resolve().parents[2] / "target/debug/coap-tls-example"
LARGE = bytes(i * 7 % 251 for i in range(50_000))
TMP = pathlib.Path(tempfile.mkdtemp())
checks = 0


def check(name, ok, detail=""):
    global checks
    print("PASS" if ok else "FAIL", name, "" if ok else repr(detail)[:700], flush=True)
    if not ok:
        raise SystemExit(1)
    checks += 1


def tool(name):
    for full in (f"{name}-openssl", f"{name}-gnutls", name):
        if path := shutil.which(full) or shutil.which(full, path="/opt/homebrew/opt/libcoap/bin"):
            return path
    raise SystemExit(f"{name} is missing")


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


def authority(name):
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
            "-subj", f"/CN={name}", "-addext", "keyUsage=critical,keyCertSign",
            "-keyout", TMP / f"{name}.key", "-out", TMP / f"{name}.pem")


def certificate(name, ca, usage, address="DNS:localhost"):
    openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-subj", f"/CN={name}", "-keyout", TMP / f"{name}.key", "-out", TMP / f"{name}.csr")
    (TMP / "ext").write_text(
        f"subjectAltName={address}\nextendedKeyUsage={usage}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
        "authorityKeyIdentifier=keyid\n")
    openssl("x509", "-req", "-days", "2", "-in", TMP / f"{name}.csr", "-CA", TMP / f"{ca}.pem",
            "-CAkey", TMP / f"{ca}.key", "-CAcreateserial", "-extfile", TMP / "ext", "-out", TMP / f"{name}.pem")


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


def ours(port, method, path, *own, payload=b"", ca="ca", host="localhost"):
    command = [OURS, TMP / f"{ca}.pem", f"{host}:{port}", method, path, *own]
    p = subprocess.run([str(c) for c in command], input=payload, capture_output=True, timeout=30)
    return p.stdout, p.stderr.decode()


def libcoap_client(port, *args, own=()):
    with tempfile.NamedTemporaryFile() as out:
        p = subprocess.run([tool("coap-client"), "-B", "5", "-o", out.name, "-R", str(TMP / "ca.pem"),
                            "-C", str(TMP / "ca.pem"), *map(str, own), *args], capture_output=True, timeout=30)
        return pathlib.Path(out.name).read_bytes(), p.stderr


def libcoap():
    port = free_port()
    # `localhost` is an IPv6 address for libcoap, and our server listens on IPv4.
    uri = f"coaps+tcp://127.0.0.1:{port}"
    client = ("-c", TMP / "client.pem", "-j", TMP / "client.key")
    with running(port, OURS, "serve", f"127.0.0.1:{port}", TMP / "server.pem", TMP / "server.key", TMP / "ca.pem"):
        out, err = libcoap_client(port, "-m", "get", f"{uri}/temperature", own=client)
        check("libcoap client with a certificate: GET", out == b"22.3 C", (out, err))
        with tempfile.NamedTemporaryFile() as f:
            f.write(LARGE)
            f.flush()
            libcoap_client(port, "-m", "put", "-f", f.name, f"{uri}/note", own=client)
        out, err = libcoap_client(port, "-m", "get", f"{uri}/note", own=client)
        check("libcoap client: large PUT and GET", out == LARGE, (len(out), err))
        wrong = ("-c", TMP / "stranger.pem", "-j", TMP / "stranger.key")
        out, err = libcoap_client(port, "-m", "get", f"{uri}/temperature", own=wrong)
        check("libcoap client with a certificate from another authority gets nothing", out == b"", (out, err))
        out, err = ours(port, "get", "temperature")
        check("our client without a certificate gets nothing", out == b"", (out, err))
        out, err = ours(port, "get", "temperature", TMP / "client.pem", TMP / "client.key")
        check("our client with a certificate, our server", out == b"22.3 C", (out, err))

    port = free_port()
    # libcoap listens for TLS on the port after the one for TCP.
    with running(port, tool("coap-server"), "-A", "127.0.0.1", "-p", port - 1, "-c", TMP / "server.pem",
                 "-j", TMP / "server.key", "-n", "-d", "10"):
        out, err = ours(port, "get", ".well-known/core")
        check("libcoap server: GET", b"</time>" in out, (out, err))
        ours(port, "put", "large", payload=LARGE)
        out, err = ours(port, "get", "large")
        check("libcoap server: large PUT and GET", out == LARGE, (len(out), err))
        out, err = ours(port, "get", "time", ca="stranger-ca")
        check("our client refuses a server from another authority", out == b"" and "UnknownIssuer" in err, (out, err))
        out, err = ours(port, "get", "time", host="127.0.0.1")
        check("our client refuses a certificate for another name", out == b"" and "NotValidForName" in err, (out, err))


def other_protocol():
    """A TLS server that is not a CoAP server."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(TMP / "server.pem", TMP / "server.key")
    with socket.create_server(("127.0.0.1", 0)) as listener:
        p = subprocess.Popen([OURS, TMP / "ca.pem", f"localhost:{listener.getsockname()[1]}", "get", "x"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        with context.wrap_socket(listener.accept()[0], server_side=True) as s:
            try:
                sent = s.recv(100)
            except OSError:  # Our client was faster and is gone.
                sent = b""
        _, err = p.communicate(timeout=20)
    check("our client leaves a server that does not select `coap`", sent == b"" and b"does not select" in err, (sent, err))


class Note(resource.Resource):
    value = b"start"

    async def render_get(self, request):
        return aiocoap.Message(payload=self.value)

    async def render_put(self, request):
        self.value = request.payload
        return aiocoap.Message(code=Code.CHANGED)


async def with_aiocoap():
    port = free_port()
    with running(port, OURS, "serve", f"127.0.0.1:{port}", TMP / "server-ip.pem", TMP / "server-ip.key"):
        uri = f"coaps+tcp://127.0.0.1:{port}"
        context = await aiocoap.Context.create_client_context()
        context.client_credentials.load_from_dict({f"{uri}/*": {"tlscert": {"certfile": str(TMP / "ca.pem")}}})

        async def ask(code, path, payload=b""):
            m = aiocoap.Message(code=code, uri=uri + path, payload=payload)
            return await asyncio.wait_for(context.request(m).response, 20)

        r = await ask(Code.GET, "/temperature")
        check("aiocoap client: GET", r.payload == b"22.3 C", r)
        r = await ask(Code.POST, "/echo", LARGE)
        check("aiocoap client: large both ways", r.payload == LARGE, len(r.payload))
        await context.shutdown()

    site = resource.Site()
    site.add_resource(["note"], Note())
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(TMP / "server.pem", TMP / "server.key")
    tls.set_alpn_protocols(["coap"])
    port = free_port()
    context = await aiocoap.Context.create_server_context(
        site, bind=("127.0.0.1", port - 1), transports=["tlsserver"], _ssl_context=tls,
        server_credentials=CredentialsMap())
    loop = asyncio.get_running_loop()
    out, err = await loop.run_in_executor(None, lambda: ours(port, "put", "note", payload=LARGE))
    check("aiocoap server: large PUT", "2.04" in err, err)
    out, err = await loop.run_in_executor(None, lambda: ours(port, "get", "note"))
    check("aiocoap server: large GET", out == LARGE, (len(out), err))
    await context.shutdown()


authority("ca")
authority("stranger-ca")
certificate("server", "ca", "serverAuth")
certificate("server-ip", "ca", "serverAuth", "IP:127.0.0.1")
certificate("client", "ca", "clientAuth")
certificate("stranger", "stranger-ca", "clientAuth")
libcoap()
other_protocol()
asyncio.run(with_aiocoap())
shutil.rmtree(TMP)
print(checks, "checks passed")
