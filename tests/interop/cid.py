"""Checks DTLS connection IDs (RFC 9146) in the gateway with an independent client: Mbed TLS.

python3 cid.py PATH_OF_CID_CLIENT   (see cid_client.c)
Needs node, target/debug/coap-gateway and the installed examples/typescript.
"""

import json
import os
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from secure import KEY, OTHER, ROOT, Gateway, check, free_port, wait_until

SUITES = [
    "TLS-PSK-WITH-AES-128-CCM-8",
    "TLS-PSK-WITH-AES-128-CCM",
    "TLS-PSK-WITH-AES-128-GCM-SHA256",
]


def client(gateway, *commands, name="sensor-1", key=KEY, cid="", suite=SUITES[0]):
    done = subprocess.run(
        [sys.argv[1], str(gateway.udp), name, key, cid, suite, *commands], capture_output=True, text=True, errors="replace", timeout=20
    )
    return done.stdout.splitlines()


def main():
    port = free_port(socket.SOCK_STREAM)
    env = {**os.environ, "COAP_TOKEN": "interop", "PORT": str(port)}
    function = subprocess.Popen(["node", "server.mjs"], cwd=ROOT / "examples/typescript", env=env)
    gateway = None
    try:
        wait_until("function is ready", lambda: socket.create_connection(("127.0.0.1", port), 1).close() is None)
        routes = [{"path": "/", "url": f"http://127.0.0.1:{port}/", "token": "interop"}]
        gateway = Gateway(routes, COAP_DEVICES=json.dumps({"sensor-1": KEY, "sensor-2": OTHER}))
        me = "2.05 cid=1 small sensor-1"

        for suite in SUITES:
            for cid in ("", "aa", "0102030405060708090a0b0c0d0e0f10"):
                r = client(gateway, "get", "me", "move", "get", "me", cid=cid, suite=suite)
                expected = [f"connected {suite} cid=1 length=8", me, me]
                check(f"{suite}, client ID of {len(cid) // 2} bytes: the session survives a new address", r == expected, r)
        check("the gateway counts the changes", gateway.metric("coap_address_changes_total") == 9)

        r = client(gateway, "get", "me", name="sensor-1", key=OTHER)
        check("a wrong key is refused", not any("2.05" in line for line in r), r)

        sizes = [x[11:16] for x in client(gateway, "get", "large", "move", *("get", "large") * 2)[1:]]
        check("a new address gets a small answer until it proves itself", sizes == ["large", "small", "large"], sizes)

        moves = gateway.metric("coap_address_changes_total")
        r = client(gateway, "get", "me", "replay-moved", "damaged", "get", "me", cid="aa")
        check("a copied record from another address gets nothing", r[2:4] == ["replay-moved silent", "damaged silent"], r)
        check("and the device keeps its session", r[4:] == [me], r)
        check("and its address did not change", gateway.metric("coap_address_changes_total") == moves)

        with ThreadPoolExecutor(20) as pool:
            jobs = []
            for i in range(60):
                name, key = (("sensor-1", KEY), ("sensor-2", OTHER))[i % 2]
                steps = ("get", "me", "move") * 4
                jobs.append((name, pool.submit(client, gateway, *steps, name=name, key=key, cid=f"{i:02x}")))
            ok = all(job.result()[1:] == [f"2.05 cid=1 small {name}"] * 4 for name, job in jobs)
        check("60 devices that move 4 times each keep their own identity", ok)
        check("a closed session is removed", gateway.metric("coap_sessions") <= 1, gateway.metric("coap_sessions"))
        r = gateway.ask("me")
        check("a client without connection IDs works as before", r == "sensor-1", r)
    finally:
        if gateway:
            gateway.stop()
        function.terminate()
        function.wait(10)
    print("all passed")


main()
