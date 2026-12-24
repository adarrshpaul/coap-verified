"""Three gateways behind a UDP load balancer that sends the packets of one device to any of them.

python3 cluster.py PATH_OF_CID_CLIENT   (see cid_client.c)
Needs node, target/debug/coap-gateway and the installed examples/typescript.

The balancer works like the one of a cloud: a gateway can answer only packets that it received. A
gateway that answers directly for a different one is not heard. This is one computer: it shows the
behaviour, not the speed.
"""

import itertools
import json
import os
import pathlib
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from secure import KEY, OTHER, ROOT, Gateway, check, free_port, wait_until

SUITE = "TLS-PSK-WITH-AES-128-CCM-8"


class Balancer(threading.Thread):
    """`per_packet`: after the handshake, each packet goes to the next gateway."""

    def __init__(self, ports):
        super().__init__(daemon=True)
        self.ports, self.per_packet = list(ports), False
        self.front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.front.bind(("127.0.0.1", 0))
        self.udp = self.front.getsockname()[1]
        self.turn, self.home, self.sockets, self.devices, self.last = itertools.count(), {}, {}, {}, {}

    def socket_of(self, device):
        """The gateways see one address for each device, at all gateways."""
        if device not in self.sockets:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", 0))
            self.sockets[device] = s
            self.devices[s] = device
        return self.sockets[device]

    def next_port(self):
        return self.ports[next(self.turn) % len(self.ports)]

    def run(self):
        while True:
            for s in select.select([self.front, *self.devices], [], [], 0.2)[0]:
                try:
                    data, sender = s.recvfrom(65536)
                    if s is not self.front:
                        device = self.devices[s]
                        # Only the gateway that got the last packet of the device can answer.
                        if sender[1] == self.last[device]:
                            self.front.sendto(data, device)
                        continue
                    if self.home.get(sender) not in self.ports:
                        self.home[sender] = self.next_port()
                    port = self.next_port() if self.per_packet and data[0] == 25 else self.home[sender]
                    self.last[sender] = port
                    self.socket_of(sender).sendto(data, ("127.0.0.1", port))
                except OSError:
                    pass  # The gateway has stopped.


def main():
    port = free_port(socket.SOCK_STREAM)
    env = {**os.environ, "COAP_TOKEN": "interop", "PORT": str(port)}
    function = subprocess.Popen(["node", "server.mjs"], cwd=ROOT / "examples/typescript", env=env)
    gateways, folder = [], tempfile.TemporaryDirectory()
    try:
        wait_until("function is ready", lambda: socket.create_connection(("127.0.0.1", port), 1).close() is None)
        devices = pathlib.Path(folder.name) / "devices.json"
        devices.write_text(json.dumps({"sensor-1": KEY, "sensor-2": OTHER}))
        inside = [free_port(socket.SOCK_DGRAM) for _ in range(3)]

        def start(i):
            return Gateway(
                [{"path": "/", "url": f"http://127.0.0.1:{port}/", "token": "interop"}],
                COAP_DEVICES_FILE=devices,
                COAP_CLUSTER_PEERS=",".join(f"localhost:{p}" for p in inside),
                COAP_CLUSTER_LISTEN=f"127.0.0.1:{inside[i]}",
                COAP_CLUSTER_KEY="ab" * 32,
            )

        gateways = [start(i) for i in range(3)]

        def total(name):
            return sum(g.metric(name) for g in gateways)

        wait_until("each gateway knows the others", lambda: all(g.metric("coap_cluster_peers") == 2 for g in gateways))
        balancer = Balancer([g.udp for g in gateways])
        balancer.start()

        def client(*commands, name="sensor-1", key=KEY, cid="aa"):
            command = [sys.argv[1], str(balancer.udp), name, key, cid, SUITE, *commands]
            done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=60)
            return done.stdout.splitlines()[1:]

        me = "2.05 cid=1 small sensor-1"
        r = client(*("get", "me", "move") * 9)
        check("9 new addresses at 3 gateways, one handshake", r == [me] * 9, r)
        check("misrouted packets went to the owner", total("coap_forwarded_total") >= 5, total("coap_forwarded_total"))

        r = client("upload", "get", "me")
        check("an upload with a new address for each block is complete", r == ["upload 2.04 ends with j", me], r)

        balancer.per_packet = True
        r = client(*("get", "me") * 12)
        check("each packet goes to a different gateway", r == [me] * 12, r)
        before = total("coap_address_changes_total")
        r = [x[11:16] for x in client(*("get", "large") * 6)]
        check("a different gateway is not a new address of the device", r == ["large"] * 6, r)
        check("and is not counted as one", total("coap_address_changes_total") == before)

        with ThreadPoolExecutor(20) as pool:
            jobs = []
            for i in range(60):
                name, key = (("sensor-1", KEY), ("sensor-2", OTHER))[i % 2]
                jobs.append((name, pool.submit(client, *("get", "me", "move") * 4, name=name, key=key, cid=f"{i:02x}")))
            bad = [job.result() for name, job in jobs if job.result() != [f"2.05 cid=1 small {name}"] * 4]
        check("60 devices keep their own identity", not bad, bad[:3])

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for frame in (b"", b"\x01" * 28, b"\x02" * 200, os.urandom(500)):
                for p in inside:
                    s.sendto(frame, ("127.0.0.1", p))
        time.sleep(0.3)
        check("frames without a signature change nothing", all(g.metric("coap_cluster_peers") == 2 for g in gateways))

        # The revocation race: the device continues, and each packet goes to a different gateway.
        with ThreadPoolExecutor() as pool:
            busy = pool.submit(client, *("get", "me", "sleep", "300") * 14)
            time.sleep(1.5)
            devices.write_text(json.dumps({"sensor-2": OTHER}))
            time.sleep(3.5)
            left = total("coap_sessions")
            r = busy.result()
        check("a removed device loses its session at all gateways in 4 seconds", left == 0, left)
        check("it had answers before that, and none after", 0 < r.count(me) < 14 and r[-1] != me, r)
        check("it cannot connect again", client("get", "me") == [], r)

        # One gateway is killed. Its sessions are lost, and all others continue.
        with ThreadPoolExecutor(12) as pool:
            jobs = [
                pool.submit(client, *("get", "me", "sleep", "300") * 8, name="sensor-2", key=OTHER, cid=f"{i:02x}")
                for i in range(12)
            ]
            time.sleep(1.5)
            victim = gateways.pop(0)
            lost = victim.metric("coap_sessions")
            victim.process.kill()
            victim.process.communicate()
            balancer.ports = [g.udp for g in gateways]
            results = [job.result() for job in jobs]
        # This client does not send a lost packet again, so one answer can be missing at the kill.
        good = sum(r[-1] == "2.05 cid=1 small sensor-2" and r.count("timeout") <= 1 for r in results)
        check("a killed gateway takes only its own sessions with it", 0 < lost < 12 and good == 12 - lost, (good, lost))
        r = client("get", "me", name="sensor-2", key=OTHER)
        check("its devices connect again to the others", r == ["2.05 cid=1 small sensor-2"], r)
        wait_until("the others forget it", lambda: all(g.metric("coap_cluster_peers") == 1 for g in gateways), 10)

        gateways.append(start(0))
        balancer.ports.append(gateways[-1].udp)
        wait_until("a new gateway joins without a restart", lambda: all(g.metric("coap_cluster_peers") == 2 for g in gateways), 10)
        r = client(*("get", "me", "move") * 6, name="sensor-2", key=OTHER)
        check("a new gateway joins without a restart", r == ["2.05 cid=1 small sensor-2"] * 6, r)
    finally:
        for g in gateways:
            g.stop()
        function.terminate()
        function.wait(10)
        folder.cleanup()
    print("all passed")


main()
