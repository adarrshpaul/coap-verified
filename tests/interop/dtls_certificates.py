"""DTLS with certificates in the library. libcoap for DTLS 1.2, OpenSSL for DTLS 1.2 and 1.3.

Needs coap-client and coap-server (libcoap with DTLS), an openssl program with DTLS 1.3 (4.1 or
later; set OPENSSL to its path), and `cargo build --example dtls --features dtls`.
All certificates are new for each run.
"""

import asyncio
import collections
import contextlib
import os
import pathlib
import random
import select
import shutil
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from programs import LANGUAGE, Relay, free_port, ours, wait_for

OURS = ours("dtls")
TMP = pathlib.Path(tempfile.mkdtemp())
OPENSSL = os.environ.get("OPENSSL") or shutil.which("openssl")
# CON GET /clock with message ID 0x1234 and token 0x77
GET = bytes.fromhex("4101123477") + b"\xb5clock"
checks = 0


def check(name, ok, detail=""):
    global checks
    print("PASS" if ok else "FAIL", name, "" if ok else repr(detail)[-900:], flush=True)
    if not ok:
        raise SystemExit(1)
    checks += 1


def tool(name):
    for full in (f"{name}-openssl", f"{name}-gnutls", name):
        if path := shutil.which(full) or shutil.which(full, path="/opt/homebrew/opt/libcoap/bin"):
            return path
    raise SystemExit(f"{name} is missing")


def openssl(*args):
    subprocess.run([OPENSSL, *map(str, args)], check=True, capture_output=True)


def authority(name):
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
            "-subj", f"/CN={name}", "-addext", "keyUsage=critical,keyCertSign",
            "-keyout", TMP / f"{name}.key", "-out", TMP / f"{name}.pem")


def certificate(name, ca, usage, names="", curve="prime256v1"):
    openssl("req", "-newkey", "ec", "-pkeyopt", f"ec_paramgen_curve:{curve}", "-nodes",
            "-subj", f"/CN={name}", "-keyout", TMP / f"{name}.key", "-out", TMP / f"{name}.csr")
    (TMP / "ext").write_text(
        f"{names}\nextendedKeyUsage={usage}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
        "authorityKeyIdentifier=keyid\n")
    openssl("x509", "-req", "-days", "2", "-in", TMP / f"{name}.csr", "-CA", TMP / f"{ca}.pem",
            "-CAkey", TMP / f"{ca}.key", "-CAcreateserial", "-extfile", TMP / "ext", "-out", TMP / f"{name}.pem")


@contextlib.contextmanager
def running(*command):
    """The output of the program goes to a file, which `.text()` reads."""
    with open(TMP / "out", "wb") as out:
        p = subprocess.Popen([*map(str, command)], stdin=subprocess.PIPE, stdout=out, stderr=out)
    p.text = lambda: (TMP / "out").read_text(errors="replace")
    if list(command[: len(OURS)]) == OURS:
        wait_for(int(command[len(OURS) + 1].rsplit(":", 1)[1]), p)
    else:
        time.sleep(0.7)
    try:
        yield p
    finally:
        p.terminate()
        p.wait(10)


def run(*command, timeout=70):
    p = subprocess.run([*map(str, command)], capture_output=True, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def own(name):
    return TMP / f"{name}.pem", TMP / f"{name}.key"


def libcoap(port, *more, wait=3):
    uri = f"coaps://127.0.0.1:{port}/clock"
    return run(tool("coap-client"), "-B", wait, *more, uri)[1]


def s_client(port, *more, wait=5):
    """Sends a CoAP request in the session until the answer comes, and returns all that comes back."""
    # Without -nbio it can wait for a datagram for ever, and does not read our request.
    command = [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-brief", "-nbio", "-nocommands",
               "-verify_return_error", "-CAfile", TMP / "root.pem", "-verify_hostname", "localhost", *more]
    p = subprocess.Popen([*map(str, command)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    data, end, again = b"", time.time() + wait, 0
    while time.time() < end and not answered(data):
        if b"ESTABLISHED" in data and time.time() > again:
            again = time.time() + 2
            with contextlib.suppress(BrokenPipeError):
                p.stdin.write(GET)
        if select.select([p.stdout], [], [], 0.2)[0]:
            more = os.read(p.stdout.fileno(), 4096)
            if not more:
                break
            data += more
    p.kill()
    p.wait(10)
    return data


def answered(data):
    # ACK 2.05 with our message ID and token
    return bytes.fromhex("6145123477") in data


for ca in "root", "other":
    authority(ca)
LOCAL = "subjectAltName=DNS:localhost,IP:127.0.0.1"
certificate("server", "root", "serverAuth", LOCAL)
certificate("server384", "root", "serverAuth", LOCAL, "secp384r1")
certificate("false-server", "other", "serverAuth", LOCAL)
certificate("lamp-7", "root", "clientAuth")
certificate("false-lamp", "other", "clientAuth")
ROOT = TMP / "root.pem"

port = free_port()
address = f"127.0.0.1:{port}"
with running(*OURS, "serve", address, *own("server"), ROOT) as server:
    cert, key = own("lamp-7")
    mine = "-c", cert, "-j", key, "-C", ROOT
    for suite in "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES128-CCM8":
        text = s_client(port, "-dtls1_2", "-cert", cert, "-key", key, "-cipher", f"{suite}:@SECLEVEL=0")
        check(f"OpenSSL reads with DTLS 1.2 and {suite}", answered(text), text)
    check("the server knows the name of the device", "\"lamp-7\" with DTLS 12" in server.text(), server.text())
    text = libcoap(port, *mine)
    check("libcoap reads with its certificate", text.strip().isdigit(), text)
    # A new libcoap offers DTLS 1.3 too, and our DTLS 1.3 has only certificates.
    text = libcoap(port, "-u", "lamp-7", "-k", "public test key!")
    check("libcoap reads with its shared key from the same server", text.strip().isdigit(), text)
    text = s_client(port, "-dtls1_3", "-cert", cert, "-key", key)
    check("OpenSSL reads with DTLS 1.3", answered(text), text)
    check("the server knows the name with DTLS 1.3", "\"lamp-7\" with DTLS 13" in server.text(), server.text())
    cert, key = own("false-lamp")
    for version in "-dtls1_2", "-dtls1_3":
        text = s_client(port, version, "-cert", cert, "-key", key)
        check(f"a device of a different authority is refused ({version})", not answered(text), text)
        text = s_client(port, version)
        check(f"a device without a certificate is refused ({version})", not answered(text), text)
    text = libcoap(port, "-c", cert, "-j", key, "-C", ROOT)
    check("libcoap with a false certificate is refused", not text.strip().isdigit(), text)
    # The other two have their own tests for this: `dtls.test.mjs` and `test_dtls.py`.
    if LANGUAGE == "rust":
        code, text = run(*OURS, "move", address, "clock", "localhost", ROOT, *own("lamp-7"))
        check("our client reads from two ports in one session", code == 0 and text.count(b"2.05") == 2, text)
        check("the server saw the new address", "a device has a new address" in server.text(), server.text())
    code, text = run(*OURS, "get", address, "clock", "example.com", ROOT, *own("lamp-7"))
    check("our client refuses a wrong name", code != 0 and b"2.05" not in text, text)

port = free_port()
with running(*OURS, "serve", f"127.0.0.1:{port}", *own("server384")):
    for version in "-dtls1_2", "-dtls1_3":
        text = s_client(port, version)
        check(f"OpenSSL accepts a server with P-384 ({version})", answered(text), text)
        # Then the hello with the cookie comes in two datagrams.
        text = s_client(port, version, "-mtu", 256)
        check(f"OpenSSL connects in a network with small packets ({version})", answered(text), text)

port = free_port()
libcoap_server = tool("coap-server"), "-A", "127.0.0.1", "-p", port
for name, good in ("server", True), ("false-server", False):
    cert, key = own(name)
    with running(*libcoap_server, "-c", cert, "-j", key, "-C", ROOT):
        code, text = run(*OURS, "get", f"127.0.0.1:{port + 1}", "", "localhost", ROOT, *own("lamp-7"))
        what = "our client reads from libcoap" if good else "our client refuses a false libcoap server"
        check(what, (code == 0 and b"libcoap" in text) == good, text)

port, relay = free_port(), free_port()
loop, stats = asyncio.new_event_loop(), collections.Counter()
loop.run_until_complete(loop.create_datagram_endpoint(
    lambda: Relay(port, random.Random(), stats), local_addr=("127.0.0.1", relay)))
threading.Thread(target=loop.run_forever, daemon=True).start()
with running(*OURS, "serve", f"127.0.0.1:{port}", *own("server"), ROOT), ThreadPoolExecutor(40) as pool:
    cert, key = own("lamp-7")
    clients = {
        "OpenSSL 1.2": lambda _: answered(s_client(relay, "-dtls1_2", "-mtu", 256, "-cert", cert, "-key", key, wait=40)),
        "OpenSSL 1.3": lambda _: answered(s_client(relay, "-dtls1_3", "-cert", cert, "-key", key, wait=40)),
        "libcoap": lambda _: libcoap(relay, "-c", cert, "-j", key, "-C", ROOT, wait=40).strip().isdigit(),
        "libcoap with a key": lambda _: libcoap(relay, "-u", "lamp-7", "-k", "public test key!", wait=40).strip().isdigit(),
    }
    tries = {name: pool.map(client, range(10)) for name, client in clients.items()}
    good = {name: sum(results) for name, results in tries.items()}
    # libcoap itself stops after 4 repeats, so some of its clients fail: 36 to 40 of 40 connected in 24 runs, and 20 before
    # we repaired the handshake.
    check("the clients connect over a network that loses 15% of the packets", sum(good.values()) >= 28, good)
    print(good, dict(stats))

for version in "-dtls1_2", "-dtls1_3":
    for name, good in ("server", True), ("false-server", False):
        cert, key = own(name)
        port = free_port()
        with running(OPENSSL, "s_server", version, "-accept", port, "-cert", cert, "-key", key, "-quiet",
                     "-Verify", "2", "-verify_return_error", "-CAfile", ROOT) as server:
            command = [*OURS, "get", f"127.0.0.1:{port}", "clock", "localhost", ROOT, *own("lamp-7")]
            p = subprocess.Popen([*map(str, command)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
            time.sleep(1.5)
            arrived = "clock" in server.text()
            p.kill()
            text = p.communicate()[0]
            what = f"our request arrives at OpenSSL ({version})" if good else f"our client refuses a false OpenSSL server ({version})"
            check(what, arrived == good, (server.text(), text))
shutil.rmtree(TMP)
print(f"{checks} checks passed")
