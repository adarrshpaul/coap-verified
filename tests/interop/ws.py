"""CoAP over WebSockets (coap+ws:// and coaps+ws://, RFC 8323) against libcoap `coap-server -w`.

Needs coap-server with WebSockets and TLS (libcoap 4.3.5b), openssl, Node >= 22, and Python with
`coap_verified[ws]`. Set `OURS=typescript` or `OURS=python` to run one language (default: both).
"""

import contextlib
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from programs import ROOT, free_port

LARGE = bytes(i * 7 % 251 for i in range(20_000))
TMP = pathlib.Path(tempfile.mkdtemp(prefix="coap-ws-"))
checks = 0


def check(name, ok, detail=""):
    global checks
    print("PASS" if ok else "FAIL", name, "" if ok else repr(detail)[-600:], flush=True)
    if not ok:
        raise SystemExit(1)
    checks += 1


def tool(name):
    for full in (name, f"{name}-openssl", f"{name}-gnutls"):
        if path := shutil.which(full) or shutil.which(full, path="/opt/homebrew/opt/libcoap/bin"):
            return path
    raise SystemExit(f"{name} is missing")


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


def authority(name):
    openssl(
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-days", "2", "-subj", f"/CN={name}", "-addext", "keyUsage=critical,keyCertSign",
        "-keyout", TMP / f"{name}.key", "-out", TMP / f"{name}.pem",
    )


def certificate(name, ca, usage):
    openssl(
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-subj", f"/CN={name}", "-keyout", TMP / f"{name}.key", "-out", TMP / f"{name}.csr",
    )
    (TMP / "ext").write_text(
        f"subjectAltName=IP:127.0.0.1,DNS:coap.example\nextendedKeyUsage={usage}\n"
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nauthorityKeyIdentifier=keyid\n"
    )
    openssl(
        "x509", "-req", "-days", "2", "-in", TMP / f"{name}.csr", "-CA", TMP / f"{ca}.pem",
        "-CAkey", TMP / f"{ca}.key", "-CAcreateserial", "-extfile", TMP / "ext", "-out", TMP / f"{name}.pem",
    )


@contextlib.contextmanager
def running(ws_port, wss_port, *command):
    p = subprocess.Popen([str(c) for c in command], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for port in (ws_port, wss_port):
            for _ in range(100):
                if p.poll() is not None:
                    raise SystemExit(f"coap-server exited early: {p.stderr.read().decode(errors='replace')}")
                try:
                    with socket.create_connection(("127.0.0.1", port), 0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise SystemExit(f"coap-server did not listen on {port}")
        yield
    finally:
        p.terminate()
        p.wait(10)


def client_cmd(lang):
    if lang == "typescript":
        return [shutil.which("node") or "node", str(ROOT / "tests/interop/ours.mjs"), "ws"]
    if lang == "python":
        py = os.environ.get("OURS_PYTHON", sys.executable)
        return [py, str(ROOT / "tests/interop/ours.py"), "ws"]
    raise SystemExit(f"unsupported language {lang}")


def run(cmd, *args, payload=b"", timeout=20):
    p = subprocess.run([*cmd, *map(str, args)], input=payload, capture_output=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr.decode(errors="replace")


def verify_language(lang, ws_port, wss_port):
    cmd = client_cmd(lang)
    ws_uri = f"coap+ws://127.0.0.1:{ws_port}"
    wss_uri = f"coaps+ws://127.0.0.1:{wss_port}"
    ca = str(TMP / "ca.pem")
    stranger = str(TMP / "stranger-ca.pem")

    code, out, err = run(cmd, "get", ws_uri, "/.well-known/core")
    check(f"{lang} ws: GET /.well-known/core", code == 0 and b"</time>" in out, (code, out, err))

    code, _, err = run(cmd, "put", ws_uri, f"/large-{lang}", payload=LARGE)
    check(f"{lang} ws: large PUT", code == 0 and "2.0" in err, (code, err))
    code, out, err = run(cmd, "get", ws_uri, f"/large-{lang}")
    check(f"{lang} ws: large GET", code == 0 and out == LARGE, (code, len(out), err))

    code, out, err = run(cmd, "observe", ws_uri, "/time", "2")
    lines = [line for line in out.decode(errors="replace").splitlines() if line]
    check(f"{lang} ws: observe /time", code == 0 and len(lines) >= 2 and lines[0] != lines[1], (code, lines, err))

    code, out, err = run(cmd, "get", wss_uri, "/.well-known/core", ca)
    check(f"{lang} wss: GET /.well-known/core", code == 0 and b"</time>" in out, (code, out, err))

    code, out, err = run(cmd, "get", wss_uri, "/.well-known/core", ca, "coap.example")
    check(f"{lang} wss: GET with SNI server name", code == 0 and b"</time>" in out, (code, out, err))

    code, out, err = run(cmd, "observe", wss_uri, "/time", "2", ca)
    lines = [line for line in out.decode(errors="replace").splitlines() if line]
    check(f"{lang} wss: observe /time", code == 0 and len(lines) >= 2 and lines[0] != lines[1], (code, lines, err))

    code, out, err = run(cmd, "get", wss_uri, "/.well-known/core")
    check(
        f"{lang} wss: refuses missing CA",
        code != 0 and b"</time>" not in out and "CoAP request failed: handshake" in err,
        (code, out, err),
    )

    code, out, err = run(cmd, "get", wss_uri, "/.well-known/core", stranger)
    check(
        f"{lang} wss: refuses untrusted CA",
        code != 0 and b"</time>" not in out and "CoAP request failed: handshake" in err,
        (code, out, err),
    )

    code, out, err = run(cmd, "get", wss_uri, "/.well-known/core", ca, "wrong.example")
    check(
        f"{lang} wss: refuses wrong server name",
        code != 0 and b"</time>" not in out and "CoAP request failed: handshake" in err,
        (code, out, err),
    )


try:
    authority("ca")
    authority("stranger-ca")
    certificate("server", "ca", "serverAuth")
    port = free_port()
    ws_port, wss_port = port + 3000, port + 3001
    langs = [os.environ["OURS"]] if os.environ.get("OURS") else ["typescript", "python"]
    with running(
        ws_port, wss_port, tool("coap-server"),
        "-A", "127.0.0.1", "-p", str(port), "-w", f"{ws_port},{wss_port}",
        "-c", str(TMP / "server.pem"), "-j", str(TMP / "server.key"), "-n", "-d", "10",
    ):
        for lang in langs:
            verify_language(lang, ws_port, wss_port)
finally:
    shutil.rmtree(TMP, ignore_errors=True)
print(f"{checks} checks passed")
