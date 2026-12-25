"""DTLS with certificates in the library. libcoap for DTLS 1.2, OpenSSL for DTLS 1.2 and 1.3.

Needs coap-client and coap-server (libcoap with DTLS), an openssl program with DTLS 1.3 (4.1 or
later; set OPENSSL to its path), and `cargo build --example dtls --features dtls`.
All certificates are new for each run.
"""

import contextlib
import os
import pathlib
import select
import shutil
import socket
import subprocess
import tempfile
import time

from programs import LANGUAGE, ours, wait_for

OURS = ours("dtls")
TMP = pathlib.Path(tempfile.mkdtemp())
OPENSSL = os.environ.get("OPENSSL") or shutil.which("openssl")
# NON GET /clock with message ID 0x1234 and token 0x77
GET = bytes.fromhex("5101123477") + b"\xb5clock"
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


def run(*command, timeout=20):
    p = subprocess.run([*map(str, command)], capture_output=True, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def own(name):
    return TMP / f"{name}.pem", TMP / f"{name}.key"


def libcoap(port, *more):
    uri = f"coaps://127.0.0.1:{port}/clock"
    return run(tool("coap-client"), "-B", "3", *more, uri)[1]


def s_client(port, *more):
    """Sends one CoAP request in the session, and returns all that comes back."""
    command = [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-quiet", "-verify_return_error",
               "-CAfile", TMP / "root.pem", "-verify_hostname", "localhost", *more]
    p = subprocess.Popen([*map(str, command)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    time.sleep(0.7)
    with contextlib.suppress(BrokenPipeError):
        p.stdin.write(GET)
        p.stdin.flush()
    data, end = b"", time.time() + 5
    while time.time() < end and b"\x77" not in data:
        if select.select([p.stdout], [], [], 0.2)[0]:
            more = os.read(p.stdout.fileno(), 4096)
            if not more:
                break
            data += more
    p.kill()
    p.wait(10)
    return data


def answered(data):
    # NON 2.05 with our token
    return b"\x51\x45" in data and b"\x77" in data


for ca in "root", "other":
    authority(ca)
LOCAL = "subjectAltName=DNS:localhost,IP:127.0.0.1"
certificate("server", "root", "serverAuth", LOCAL)
certificate("server384", "root", "serverAuth", LOCAL, "secp384r1")
certificate("false-server", "other", "serverAuth", LOCAL)
certificate("lamp-7", "root", "clientAuth")
certificate("false-lamp", "other", "clientAuth")
ROOT = TMP / "root.pem"

port = free_ports()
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

port = free_ports()
with running(*OURS, "serve", f"127.0.0.1:{port}", *own("server384")):
    for version in "-dtls1_2", "-dtls1_3":
        text = s_client(port, version)
        check(f"OpenSSL accepts a server with P-384 ({version})", answered(text), text)

port = free_ports()
libcoap_server = tool("coap-server"), "-A", "127.0.0.1", "-p", port
for name, good in ("server", True), ("false-server", False):
    cert, key = own(name)
    with running(*libcoap_server, "-c", cert, "-j", key, "-C", ROOT):
        code, text = run(*OURS, "get", f"127.0.0.1:{port + 1}", "", "localhost", ROOT, *own("lamp-7"))
        what = "our client reads from libcoap" if good else "our client refuses a false libcoap server"
        check(what, (code == 0 and b"libcoap" in text) == good, text)

for version in "-dtls1_2", "-dtls1_3":
    for name, good in ("server", True), ("false-server", False):
        cert, key = own(name)
        port = free_ports()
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
