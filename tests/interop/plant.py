"""An industrial plant behind one address, and somebody who attacks it.

Real programs on this computer: the gateway with its default limits, a function, and one DTLS
session for each sensor. All of them have the same address, like sensors behind one router, and
the attacker sends with this address too. The checks:

- power cut: 1,500 sensors connect at the same moment, and each reading arrives;
- hellos from strangers do not stop new sensors, also if each datagram needs 150 ms;
- datagrams with the address of the plant do not stop the sensors that have a session;
- strangers that never end their handshakes cannot use the memory of the gateway;
- somebody with the key of one sensor cannot stop the uploads of the others.

python plant.py        needs `cargo build -p coap-gateway`, and uvicorn
"""

import asyncio
import collections
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time

from coap_verified import App, RequestError, SharedKey, connect, encode
from coap_verified._dtls import SecureLink
from programs import ROOT, free_port, wait_for

SENSORS, NEW, STEADY = 1500, 20, 20
TOTAL = SENSORS + NEW + STEADY + 10
KEYS = {f"sensor-{i}": f"{i + 1:032x}" for i in range(TOTAL)}
THIEF = TOTAL - 1
WAVEFORM = bytes(i % 251 for i in range(40_000))


def function(port):
    import uvicorn

    app, readings, uploads = App(token="plant"), collections.Counter(), collections.Counter()

    @app.post("/telemetry")
    def telemetry(request):
        readings[f"{request.identity} {request.text()}"] += 1

    @app.post("/waveform")
    def waveform(request):
        uploads[request.identity] += request.payload == WAVEFORM

    @app.get("/stats")
    def stats(_):
        return json.dumps({"readings": len(readings), "uploads": uploads})

    uvicorn.run(app, host="127.0.0.1", port=port, log_level="error", backlog=4096)


def check(name, ok, detail=""):
    print("ok  " if ok else "FAIL", name, detail, flush=True)
    if not ok:
        raise SystemExit(1)


def hello(parts=False, cookie=b""):
    """The first message of a handshake. `parts`: it says that more of it follows."""
    body = b"\xfe\xfd" + os.urandom(32) + bytes([0, len(cookie)]) + cookie + b"\0\2\xc0\xa8\1\0"
    size = struct.pack(">I", len(body))[1:]
    whole = struct.pack(">I", len(body) + parts)[1:]
    number = bool(cookie)
    message = b"\1" + whole + bytes([0, number, 0, 0, 0]) + size + body
    return b"\x16\xfe\xfd" + bytes(7) + bytes([number]) + struct.pack(">H", len(message)) + message


class Strangers:
    """Send from 1,000 ports as fast as the event loop permits, but not more than 5,000 each second."""

    def __init__(self, port, make):
        self.make, self.sent = make, 0
        self.sockets = [socket.socket(type=socket.SOCK_DGRAM) for _ in range(1000)]
        for s in self.sockets:
            s.setblocking(False)
            s.connect(("127.0.0.1", port))

    async def __aenter__(self):
        self.start, self.task = time.time(), asyncio.create_task(self.run())
        await asyncio.sleep(1)
        return self

    async def run(self):
        while True:
            for _ in range(50):
                try:
                    self.sockets[self.sent % 1000].send(self.make())
                except OSError:
                    pass
                self.sent += 1
            await asyncio.sleep(0.01)

    async def __aexit__(self, *_):
        self.task.cancel()
        self.rate = int(self.sent / (time.time() - self.start))
        for s in self.sockets:
            s.close()


async def main():
    udp, http = free_port(), free_port()
    environment = {
        "PATH": os.environ["PATH"],
        "COAP_TARGET": f"http://127.0.0.1:{http}/",
        "COAP_TOKEN": "plant",
        "COAPS_LISTEN": f"127.0.0.1:{udp}",
        "COAP_ADMIN_LISTEN": f"127.0.0.1:{free_port()}",
        "COAP_DEVICES": json.dumps(KEYS),
    }
    programs = [subprocess.Popen([sys.executable, __file__, str(http)])]
    try:
        gateway = os.environ.get("GATEWAY", ROOT / "target/debug/coap-gateway")
        programs.append(subprocess.Popen([gateway], env=environment, stderr=subprocess.DEVNULL))
        wait_for(udp, programs[1])
        # Many networks can send together, so the limit of one network does not count here.
        udp2 = free_port()
        environment |= {"COAPS_LISTEN": f"127.0.0.1:{udp2}", "COAP_ADMIN_LISTEN": f"127.0.0.1:{free_port()}", "COAP_RATE": "0"}
        programs.append(subprocess.Popen([gateway], env=environment, stderr=subprocess.DEVNULL))
        wait_for(udp2, programs[2])
        greedy(udp2, programs[2].pid)
        await attack(udp)
    finally:
        for p in programs:
            p.send_signal(signal.SIGKILL)
            p.wait()


def greedy(port, pid):
    """100 handshakes with a correct cookie. Each sends pieces of 10 messages of 100 KB."""

    def memory():
        return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)])) / 1024

    before, sockets = memory(), []
    for _ in range(100):
        s = socket.socket(type=socket.SOCK_DGRAM)
        s.settimeout(5)
        s.connect(("127.0.0.1", port))
        sockets.append(s)
        s.send(hello())
        question = s.recv(2000)
        s.send(hello(cookie=question[28 : 28 + question[27]]))
        s.recv(2000)
        for n in range(250):
            place = struct.pack(">I", n % 25 * 4000)[1:]
            message = b"\x0b\1\x86\xa0\0" + bytes([2 + n // 25]) + place + b"\0\0\1x"
            s.send(b"\x16\xfe\xfd" + bytes(6) + struct.pack(">HH", 2 + n, len(message)) + message)
        time.sleep(0.005)
    time.sleep(0.5)
    used = memory() - before
    for s in sockets:
        s.close()
    check("strangers cannot use the memory", used < 40, f"{used:.0f} MB for 100 handshakes")


async def attack(port):
    def key(i):
        return SharedKey(f"sensor-{i}", bytes.fromhex(KEYS[f"sensor-{i}"]))

    async def sensor(i):
        return await connect(f"coaps://127.0.0.1:{port}", dtls=key(i))

    async def report(client, path, body):
        """Like a real sensor: it keeps its data until the server has it."""
        for _ in range(8):
            code = (await client.post(path, body)).code
            if code == "2.04":
                return True
            await asyncio.sleep(1)
        return False

    async def start(i):
        try:
            return await asyncio.wait_for(report(await sensor(i), "/telemetry", f"{i}"), 60)
        except (RequestError, OSError, asyncio.TimeoutError):
            return False

    async def stats():
        return json.loads((await (await sensor(THIEF - 1)).get("/stats")).payload)

    for _ in range(100):
        if await start(THIEF - 1):
            break
    begin = time.time()
    done = await asyncio.gather(*(start(i) for i in range(SENSORS)))
    detail = f"{sum(done)} of {SENSORS} in {time.time() - begin:.0f} s"
    check("after a power cut, all sensors connect and report", all(done), detail)
    check("the function has each reading", (await stats())["readings"] == SENSORS + 1)

    # Like a mobile network: many strangers come between two datagrams of a sensor.
    arrives = SecureLink.datagram_received

    def late(self, data, address):
        asyncio.get_running_loop().call_later(0.15, arrives, self, data, address)

    SecureLink.datagram_received = late
    async with Strangers(port, hello) as strangers:
        done = await asyncio.gather(*(start(SENSORS + i) for i in range(NEW)))
    SecureLink.datagram_received = arrives
    detail = f"{sum(done)} of {NEW}, {strangers.rate} hellos each second"
    check("hellos from strangers do not stop new sensors", all(done), detail)

    steady = [await sensor(SENSORS + NEW + i) for i in range(STEADY)]
    await asyncio.gather(*(c.get("/stats") for c in steady))
    codes = collections.Counter()
    async with Strangers(port, lambda: hello(parts=True)) as strangers:
        before = time.time()
        for n in range(5):
            answers = await asyncio.gather(*(c.post("/telemetry", f"steady {n}") for c in steady))
            codes.update(a.code for a in answers)
        seconds = time.time() - before
    detail = f"{dict(codes)} in {seconds:.2f} s, {strangers.rate} false datagrams each second"
    # One lost datagram costs 3 seconds. A sensor without a place in the rate limit gives up after 45.
    check("false datagrams with the address of the plant stop no sensor", codes == {"2.04": 5 * STEADY} and seconds < 10, detail)

    for _ in range(5):
        link = SecureLink(asyncio.DatagramProtocol(), key(THIEF), "127.0.0.1")
        await asyncio.get_running_loop().create_datagram_endpoint(lambda: link, remote_addr=("127.0.0.1", port))
        for j in range(64):
            options = [(11, b"waveform"), (15, b"%d" % j), (27, b"\x0e")]
            link.sendto(encode(0, 2, j + 1, b"", options, bytes(1024)))
        await asyncio.sleep(0.5)
    codes = [(await c.post("/waveform", WAVEFORM)).code for c in steady[:6]]
    check("a stolen key does not stop the uploads of others", set(codes) == {"2.04"}, codes)
    check("each upload is complete", sorted((await stats())["uploads"].values()) == [1] * 6)


if len(sys.argv) > 1:
    function(int(sys.argv[1]))
else:
    asyncio.run(main())
    print("all passed")
