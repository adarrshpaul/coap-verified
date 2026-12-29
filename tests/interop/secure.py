"""Checks the gateway with DTLS, limits and shutdown, with the independent libcoap client.

Needs coap-client with OpenSSL or GnuTLS (Homebrew: libcoap, Debian and Ubuntu: libcoap3-bin),
openssl, node, target/debug/coap-gateway and the installed examples/typescript.

`GATEWAY_IMAGE=coap-gateway` tests this container image, on Linux. `OURS=python` uses the function in
examples/python, with the installed Python package and uvicorn.
"""

import contextlib
import http.client
import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from programs import LANGUAGE, free_port, hello

ROOT = pathlib.Path(__file__).resolve().parents[2]
CLIENT = next(
    (
        found
        for name in ("coap-client-openssl", "coap-client-gnutls", "coap-client")
        for found in [shutil.which(name) or shutil.which(name, path="/opt/homebrew/opt/libcoap/bin")]
        if found
    ),
    None,
)
# Keys of letters: coap-client reads a key in hex only since libcoap 4.3.5, and Ubuntu 24.04 has 4.3.4.
KEY, OTHER, THIRD = (key.hex() for key in (b"public test key!", b"second test key!", b"a third test key"))
BIG = "0123456789abcdef" * 300
IMAGE = os.environ.get("GATEWAY_IMAGE")


def letters(key):
    return bytes.fromhex(key).decode()


def http_get(port, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path)
    r = c.getresponse()
    return r.status, r.read().decode()


def wait_until(what, check, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        with contextlib.suppress(OSError):
            if check():
                return
        time.sleep(0.1)
    raise AssertionError(f"timeout: {what}")


class Gateway:
    def __init__(self, routes, **env):
        self.udp, self.admin = free_port(), free_port()
        env = {
            "PATH": os.environ["PATH"],
            "COAP_ROUTES": json.dumps(routes),
            "COAPS_LISTEN": f"127.0.0.1:{self.udp}",
            "COAP_ADMIN_LISTEN": f"127.0.0.1:{self.admin}",
            **{k: str(v) for k, v in env.items()},
        }
        command = [ROOT / "target/debug/coap-gateway"]
        if IMAGE:
            # As in a cloud: no rights, and no place to write. This user can read the files of the test.
            names = [part for name in env if name != "PATH" for part in ("--env", name)]
            files = f"{tempfile.gettempdir()}:{tempfile.gettempdir()}:ro"
            command = ["docker", "run", "--rm", "--network", "host", "--read-only", "--cap-drop", "ALL"]
            command += ["--user", str(os.getuid()), "--volume", files, *names, IMAGE]
        self.process = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        wait_until("gateway is ready", lambda: http_get(self.admin, "/readyz")[0] == 200)

    def metric(self, name):
        lines = http_get(self.admin, "/metrics")[1].splitlines()
        return float(next(v for k, _, v in (x.rpartition(" ") for x in lines) if k == name))

    def command(self, path, *args, wait=10):
        return [CLIENT, "-B", str(wait), "-v", "3", *args, f"coaps://127.0.0.1:{self.udp}/{path}"]

    def ask(self, path, *args, name="sensor-1", key=KEY, wait=10):
        psk = ("-u", name, "-k", letters(key)) if name else ()
        command = self.command(path, *psk, *args, wait=wait)
        # Error responses go to stderr, for example "5.02 function error".
        done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=70)
        return done.stdout.strip()

    def stop(self):
        self.process.send_signal(signal.SIGTERM)
        output = self.process.communicate(timeout=40)[0]
        if sys.exc_info()[0]:
            print(output)  # A check failed, and the log of the gateway can say why.
        return output, self.process.returncode


def check(name, ok, detail=""):
    print(f"{'ok  ' if ok else 'FAIL'} {name}{'' if ok else f': {detail!r}'}", flush=True)
    assert ok, name


def refused(output, name):
    """The function answers each request that reaches it with a name or "unknown"."""
    check(name, not any(word in output for word in ("sensor", "unknown", "x y")), output)


def certificates(folder):
    """Two CAs. Each signs one device. The first also signs the server."""

    def run(*args):
        subprocess.run(["openssl", *args], cwd=folder, check=True, capture_output=True)

    def key(name):
        run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{name}.key")

    for ca in ("ca", "other-ca"):
        key(ca)
        run("req", "-x509", "-new", "-key", f"{ca}.key", "-subj", f"/CN={ca}", "-days", "2", "-out", f"{ca}.pem")
    for name, cn, ca in (
        ("server", "localhost", "ca"),
        ("device", "sensor-9", "ca"),
        ("bad-name", "x y", "ca"),
        ("stranger", "sensor-9", "other-ca"),
    ):
        key(name)
        run("req", "-new", "-key", f"{name}.key", "-subj", f"/CN={cn}", "-out", f"{name}.csr")
        run("x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.pem", "-CAkey", f"{ca}.key", "-CAcreateserial", "-days", "2", "-out", f"{name}.pem")


def keys(url, folder):
    devices = folder / "devices.json"
    devices.write_text(json.dumps({"sensor-1": KEY, "sensor-2": OTHER}))
    routes = [
        {"path": "/", "url": url, "token": "interop"},
        {"path": "/me", "url": url, "token": "interop"},
        {"path": "/large", "url": "http://127.0.0.1:9/"},
        {"path": "/temperature", "url": url, "token": "wrong"},
    ]
    g = Gateway(routes, COAP_DEVICES_FILE=devices)
    try:
        check("the function gets the device name", g.ask("me") == "sensor-1")
        check("another device has another name", g.ask("me", name="sensor-2", key=OTHER) == "sensor-2")
        r = g.ask("echo", "-m", "post", "-e", BIG)
        check("block-wise transfer both ways", r == BIG, r[:80])
        # The client drops datagrams, and sometimes ends its own handshake with an error.
        with ThreadPoolExecutor(20) as pool:
            jobs = [pool.submit(g.ask, "echo", "-m", "post", "-e", "lossy", "-l", "20%", wait=40) for _ in range(20)]
            answers = [job.result() for job in jobs]
        count = answers.count("lossy")
        check(f"20% packet loss: {count} of 20 clients get the answer", count >= 14, answers)
        # It did not run, so the device can send its data again.
        check("routes: an unreachable function gives 5.03", g.ask("large").startswith("5.03"), g.ask("large"))
        check("routes: a refused token gives 5.02", g.ask("temperature") == "5.02 function error")
        before = g.metric("coap_handshake_failures_total")
        refused(g.ask("me", key=OTHER, wait=3), "wrong key")
        refused(g.ask("me", name="sensor-3", wait=3), "unknown device")
        check("failures are counted", g.metric("coap_handshake_failures_total") > before)

        devices.write_text("{broken")
        time.sleep(11)
        check("a damaged device list changes nothing", g.ask("me") == "sensor-1")
        devices.write_text(json.dumps({"sensor-2": OTHER}))
        wait_until("removed device is refused", lambda: "sensor-1" not in g.ask("me", wait=2), 20)
        check("a removed device is refused without a restart", True)
        check("the others continue", g.ask("me", name="sensor-2", key=OTHER) == "sensor-2")
        check("unknown admin path", http_get(g.admin, "/x")[0] == 404)
    finally:
        output, code = g.stop()
    check("clean stop", code == 0 and "stopped" in output, output)
    hidden = (KEY, OTHER, letters(KEY), letters(OTHER), "interop")
    check("no key in the log", not any(word in output for word in hidden))


def limits(url):
    routes = [{"path": "/", "url": url, "token": "interop"}]
    devices = json.dumps({"sensor-1": KEY})
    g = Gateway(routes, COAP_DEVICES=devices, COAP_RATE=20, COAP_DRAIN=10)
    try:
        with socket.socket(type=socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.connect(("127.0.0.1", g.udp))
            s.send(hello())
            question = s.recv(2000)
            # Nobody pays for a datagram without this proof of the address: it can be false.
            proven = hello(cookie=question[28 : 28 + question[27]])

            def flood():
                # A busy computer loses datagrams if there are too many at once.
                for _ in range(50):
                    s.send(proven)
                return g.metric("coap_rate_limited_total") > 300

            wait_until("rate limit", flood)
        check("a flood is limited", True)
        time.sleep(1.1)
        check("service continues after the flood", g.ask("me") == "sensor-1")
        psk = ("-u", "sensor-1", "-k", letters(KEY))
        slow = subprocess.Popen(g.command("slow", *psk), stdout=subprocess.PIPE, text=True)
        wait_until("request runs", lambda: g.metric("coap_in_flight") == 1)
    finally:
        output, code = g.stop()
    answer = slow.communicate(timeout=30)[0].strip()
    check("SIGTERM waits for the running request", answer == "done" and code == 0, (answer, output))


def pki(url, folder):
    certificates(folder)
    revoked = folder / "revoked.json"
    revoked.write_text("[]")
    g = Gateway(
        [{"path": "/", "url": url, "token": "interop"}],
        COAP_TLS_CERT=folder / "server.pem",
        COAP_TLS_KEY=folder / "server.key",
        COAP_TLS_CLIENT_CA=folder / "ca.pem",
        COAP_DEVICES=json.dumps({"sensor-1": KEY}),
        COAP_REVOKED_FILE=revoked,
    )

    def ask(name, wait=3):
        files = ("-c", folder / f"{name}.pem", "-j", folder / f"{name}.key", "-C", folder / "ca.pem")
        return g.ask("me", *map(str, files), name=None, wait=wait)

    try:
        r = ask("device", wait=10)
        check("certificate: the name comes from the CN", r == "sensor-9", r)
        refused(ask("stranger"), "certificate: another CA is refused")
        refused(ask("bad-name"), "certificate: a CN with bad characters is refused")
        r = g.ask("me", "-C", str(folder / "ca.pem"), name=None, wait=3)
        refused(r, "certificate: a client without one is refused")
        check("keys and certificates work together", g.ask("me") == "sensor-1")
        revoked.write_text('["sensor-9"]')
        time.sleep(3.5)
        refused(ask("device"), "certificate: a revoked name is refused without a restart")
        check("other devices continue", g.ask("me") == "sensor-1")
        revoked.write_text("not json")
        time.sleep(3.5)
        refused(ask("device"), "a damaged list of revoked names changes nothing")
    finally:
        g.stop()


def main():
    if not CLIENT:
        raise SystemExit("coap-client is not installed")
    port = free_port()
    env = {**os.environ, "COAP_TOKEN": "interop", "PORT": str(port)}
    command, folder = ["node", "server.mjs"], "examples/typescript"
    if LANGUAGE == "python":
        command, folder = [sys.executable, "-m", "uvicorn", "main:app", "--port", str(port)], "examples/python"
    function = subprocess.Popen(command, cwd=ROOT / folder, env=env)
    try:
        wait_until("function is ready", lambda: socket.create_connection(("127.0.0.1", port), 1).close() is None)
        url = f"http://127.0.0.1:{port}/"
        with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor() as pool:
            path = pathlib.Path(folder)
            groups = [pool.submit(keys, url, path), pool.submit(limits, url), pool.submit(pki, url, path)]
            for group in groups:
                group.result()
    finally:
        function.terminate()
        function.wait(10)
    print("all passed")


if __name__ == "__main__":
    main()
