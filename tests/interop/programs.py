"""The program under test: our library in Rust, TypeScript or Python.

`OURS=typescript python tests/interop/rd.py` tests the npm package. Build it first with
`npm run build` in bindings/typescript. `OURS=python` tests the installed Python package.
"""

import asyncio
import os
import pathlib
import random
import shutil
import socket
import struct
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
LANGUAGE = os.environ.get("OURS", "rust")


def ours(name):
    """The start of the command for the example program `name`."""
    if LANGUAGE == "rust":
        return [str(ROOT / "target/debug/examples" / name)]
    if LANGUAGE == "typescript":
        return [shutil.which("node") or "node", str(ROOT / "tests/interop/ours.mjs"), name]
    if LANGUAGE == "python":
        # A different interpreter, if the package is not in the one that runs the test.
        return [os.environ.get("OURS_PYTHON", sys.executable), str(ROOT / "tests/interop/ours.py"), name]
    raise SystemExit(f"OURS must be rust, typescript or python, and not {LANGUAGE}")


_given = set()


def free_port():
    """A port that is free for UDP and TCP, and that no other call gets.

    It is below the numbers that a system gives to outgoing connections. Else one of those can take
    it before our server starts. libcoap uses the next port for DTLS, and aiocoap one that is 3000
    higher for WebSocket.
    """
    while True:
        port = random.randrange(10_000, 29_000)
        near = {port, port + 1, port + 3000, port + 3001}
        if near & _given:
            continue
        try:
            for p in near:
                for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                    with socket.socket(type=kind) as s:
                        s.bind(("127.0.0.1", p))
        except OSError:
            continue
        _given.update(near)
        return port


def wait_for(port, process, seconds=30):
    """Returns when `process` listens on this UDP port. Before that, the system refuses datagrams."""
    end = time.time() + seconds
    while time.time() < end and process.poll() is None:
        with socket.socket(type=socket.SOCK_DGRAM) as s:
            s.settimeout(0.2)
            s.connect(("127.0.0.1", port))
            try:
                s.send(b"?")
                s.recv(1)
            except socket.timeout:
                return
            except ConnectionRefusedError:
                time.sleep(0.05)
    raise SystemExit("our server did not start")


def hello(parts=False, cookie=b""):
    """The first message of a handshake. `parts`: it says that more of it follows."""
    body = b"\xfe\xfd" + os.urandom(32) + bytes([0, len(cookie)]) + cookie + b"\0\2\xc0\xa8\1\0"
    size = struct.pack(">I", len(body))[1:]
    whole = struct.pack(">I", len(body) + parts)[1:]
    number = bool(cookie)
    message = b"\1" + whole + bytes([0, number, 0, 0, 0]) + size + body
    return b"\x16\xfe\xfd" + bytes(7) + bytes([number]) + struct.pack(">H", len(message)) + message


class Relay(asyncio.DatagramProtocol):
    """A bad network before a server on this computer. It loses 15% of the packets, repeats 5%, and
    delays each one by 0 to 160 ms, which also changes their order. It has one socket for each
    client, so that the server sees different peers."""

    def __init__(self, port, rng, stats):
        self.server, self.rng, self.stats, self.up = ("127.0.0.1", port), rng, stats, {}

    def connection_made(self, transport):
        self.transport = transport

    def send(self, transport, data, address):
        self.stats["packets"] += 1
        if self.rng.random() < 0.15:
            self.stats["lost"] += 1
            return
        copies = 2 if self.rng.random() < 0.05 else 1
        self.stats["repeated"] += copies - 1
        for _ in range(copies):
            asyncio.get_running_loop().call_later(self.rng.random() * 0.16, transport.sendto, data, address)

    def datagram_received(self, data, client):
        asyncio.ensure_future(self.forward(data, client))

    async def forward(self, data, client):
        if client not in self.up:
            relay = self

            class Back(asyncio.DatagramProtocol):
                def datagram_received(self, answer, _):
                    relay.send(relay.transport, answer, client)

            loop = asyncio.get_running_loop()
            self.up[client] = loop.create_task(
                loop.create_datagram_endpoint(Back, local_addr=("127.0.0.1", 0))
            )
        transport, _ = await self.up[client]
        self.send(transport, data, self.server)
