"""CoAP over DTLS in the library, with libcoap as client and as server.

Needs coap-client and coap-server (libcoap with DTLS), and
`cargo build --example dtls --features dtls`.
"""

import contextlib
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time

from programs import ours, wait_for

OURS = ours("dtls")
KEY = "public test key!"
checks = 0


def check(name, ok, detail=""):
    global checks
    print("PASS" if ok else "FAIL", name, "" if ok else repr(detail)[-600:], flush=True)
    if not ok:
        raise SystemExit(1)
    checks += 1


def tool(name):
    # `-openssl` first: the plain name can be a build without DTLS.
    for full in (f"{name}-openssl", f"{name}-gnutls", name):
        if path := shutil.which(full) or shutil.which(full, path="/opt/homebrew/opt/libcoap/bin"):
            return path
    raise SystemExit(f"{name} is missing")


def free_ports():
    """Two free UDP ports in a row: libcoap uses the second one for DTLS."""
    while True:
        with socket.socket(type=socket.SOCK_DGRAM) as a, socket.socket(type=socket.SOCK_DGRAM) as b:
            a.bind(("127.0.0.1", 0))
            port = a.getsockname()[1]
            with contextlib.suppress(OSError, OverflowError):
                b.bind(("127.0.0.1", port + 1))
                return port


@contextlib.contextmanager
def running(*command):
    p = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if list(command[: len(OURS)]) == OURS:
        wait_for(int(command[len(OURS) + 1].rsplit(":", 1)[1]), p)
    else:
        time.sleep(1)
    try:
        yield p
    finally:
        p.terminate()
        p.wait(10)


def run(*command, timeout=20):
    p = subprocess.run(command, capture_output=True, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def libcoap(port, path, *more, key=KEY, name="lamp-7", wait="5"):
    uri = f"coaps://127.0.0.1:{port}/{path}"
    return run(tool("coap-client"), "-B", wait, "-u", name, "-k", key, *more, uri)[1]


port = free_ports() + 1
with running(*OURS, "serve", f"127.0.0.1:{port}") as server:
    check("our server starts", server.poll() is None)
    check("libcoap reads a value", libcoap(port, "clock").strip().isdigit(), libcoap(port, "clock"))
    with tempfile.TemporaryDirectory() as folder:
        out = pathlib.Path(folder) / "out"
        libcoap(port, "large", "-o", str(out))
        check("libcoap reads a body in blocks", out.exists() and out.read_bytes() == b"\xff" * 3000)
        body = bytes(i * 7 % 251 for i in range(5000))
        (pathlib.Path(folder) / "in").write_bytes(body)
        libcoap(port, "echo", "-m", "post", "-f", f"{folder}/in", "-o", str(out))
        check("libcoap sends and reads a large body", out.read_bytes() == body)
    news = libcoap(port, "clock", "-s", "4", wait="6")
    # The numbers come without space between them, so compare with one answer.
    check("libcoap observes a value", len(news.strip()) > 2 * len(libcoap(port, "clock").strip()), news)
    check("a wrong key is refused", not libcoap(port, "clock", key="another test key", wait="3").strip().isdigit())
    check("an unknown name is refused", not libcoap(port, "clock", name="lamp-8", wait="3").strip().isdigit())
    check("the server still answers", libcoap(port, "clock").strip().isdigit())
    code, text = run(*OURS, "get", f"127.0.0.1:{port}", "clock")
    check("our client reads from our server", code == 0 and b"2.05" in text, text)

port = free_ports()
with running(tool("coap-server"), "-A", "127.0.0.1", "-p", str(port), "-k", KEY) as server:
    check("libcoap's server starts", server.poll() is None)
    code, text = run(*OURS, "get", f"127.0.0.1:{port + 1}", "")
    check("our client reads from libcoap", code == 0 and b"libcoap" in text, text)
with running(tool("coap-server"), "-A", "127.0.0.1", "-p", str(port), "-k", "another test key"):
    code, text = run(*OURS, "get", f"127.0.0.1:{port + 1}", "", timeout=60)
    check("our client refuses a server with a wrong key", code != 0 and b"2.05" not in text, text)
print(f"{checks} checks passed")
