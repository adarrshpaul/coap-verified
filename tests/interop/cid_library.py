"""DTLS connection IDs (RFC 9146) of the library's server with an independent client: Mbed TLS.

python3 cid_library.py PATH_OF_CID_CLIENT   (see cid_client.c)
Needs `cargo build --example dtls --features dtls`.
"""

import contextlib
import re
import socket
import subprocess
import sys

from programs import ours, wait_for

KEY = b"public test key!".hex()
SUITES = "TLS-PSK-WITH-AES-128-CCM-8", "TLS-ECDHE-PSK-WITH-CHACHA20-POLY1305-SHA256"
with contextlib.closing(socket.socket(type=socket.SOCK_DGRAM)) as s:
    s.bind(("127.0.0.1", 0))
    port = str(s.getsockname()[1])
server = subprocess.Popen([*ours("dtls"), "serve", f"127.0.0.1:{port}"], stdout=subprocess.PIPE, text=True)


def client(cid, suite, *commands, key=KEY):
    command = [sys.argv[1], port, "lamp-7", key, cid, suite, *commands]
    return subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=20).stdout.splitlines()


def check(name, ok, detail):
    print("PASS" if ok else "FAIL", name, "" if ok else detail, flush=True)
    if not ok:
        raise SystemExit(1)


try:
    wait_for(int(port), server)
    good = re.compile(r"2\.05 cid=1 small \d+")
    for suite in SUITES:
        for cid in "", "aa", "0102030405060708090a0b0c0d0e0f10":
            r = client(cid, suite, "get", "clock", "move", "get", "clock")
            ok = r[:1] == [f"connected {suite} cid=1 length=8"] and len(r) == 3 and all(map(good.fullmatch, r[1:]))
            check(f"{suite}, client ID of {len(cid) // 2} bytes: the session survives a new address", ok, r)
    r = client("aa", SUITES[0], "get", "clock", "replay-moved", "damaged", "get", "clock")
    check("a copied record from another address gets nothing", r[2:4] == ["replay-moved silent", "damaged silent"], r)
    check("and the device keeps its session", len(r) == 5 and bool(good.fullmatch(r[4])), r)
    r = client("aa", SUITES[0], "get", "clock", key="00" * 16)
    check("a wrong key is refused", not any("2.05" in line for line in r), r)
finally:
    server.terminate()
    log = server.communicate(timeout=10)[0]
check("the server saw each new address", log.count("a device has a new address") == 6, log)
