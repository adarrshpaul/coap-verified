"""New OSCORE keys after a restart (RFC 8613 Appendix B.2), with libcoap as the other side.

Needs coap-client and coap-server (libcoap with OSCORE), and
`cargo build --example renew --features oscore`.
"""

import contextlib
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time

from programs import LANGUAGE, ours

OURS = ours("renew")
checks = 0


def check(name, ok, detail=""):
    global checks
    print("PASS" if ok else "FAIL", name, "" if ok else str(detail)[-1500:], flush=True)
    if not ok:
        raise SystemExit(1)
    checks += 1


def tool(name):
    for full in (f"{name}-openssl", f"{name}-gnutls", name):
        path = shutil.which(full) or shutil.which(full, path="/opt/homebrew/opt/libcoap/bin")
        if path:
            return path
    raise SystemExit(f"{name} is missing")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def running(*cmd):
    p = subprocess.Popen([str(c) for c in cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.5)
        assert p.poll() is None, f"{cmd[0]} stopped"
        yield
    finally:
        p.terminate()
        p.wait()


def run(*cmd):
    p = subprocess.run([str(c) for c in cmd], capture_output=True, timeout=30)
    return p.stdout.decode() + p.stderr.decode(errors="replace")


def conf(folder, sender, recipient):
    path = folder / f"{sender or 'client'}.conf"
    path.write_text(
        'master_secret,hex,"0102030405060708090a0b0c0d0e0f10"\nmaster_salt,hex,"9e7ca92223786340"\n'
        f'sender_id,hex,"{sender}"\nrecipient_id,hex,"{recipient}"\nrfc8613_b_2,bool,true\n'
    )
    return path


with tempfile.TemporaryDirectory() as tmp:
    tmp = pathlib.Path(tmp)
    at = f"127.0.0.1:{free_port()}"
    client = [tool("coap-client"), "-B", "5", "-E", conf(tmp, "", "01"), f"coap://{at}/time"]
    with running(*OURS, "serve", at):
        out = run(*client)
        check("libcoap client, our server", "request 1" in out, out)
        out = run(*client)
        check("the libcoap client starts again", "request 2" in out, out)
    with running(*OURS, "serve", at):
        out = run(*client)
        check("our server started again", "request 1" in out, out)
        out = run(*OURS, "get", at, "time", 2).splitlines()
        check("our client, our server", len(out) == 2 and all("request" in line for line in out), out)
        if LANGUAGE == "rust":
            check("one more exchange for the first request only", "after 2" in out[0] and "after 1" in out[1], out)

    port = free_port()
    at = f"127.0.0.1:{port}"
    server = [tool("coap-server"), "-A", "127.0.0.1", "-p", port, "-E", conf(tmp, "01", "")]
    with running(*server):
        out = run(*OURS, "get", at, "time", 3)
        check("our client, libcoap server", out.count("2.05") == 3, out)
        out = run(*OURS, "get", at, "time")
        check("our client starts again", "2.05" in out, out)
print(f"{checks} checks passed")
