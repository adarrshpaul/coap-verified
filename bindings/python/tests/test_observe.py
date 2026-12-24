import asyncio
from types import SimpleNamespace

from coap_verified import App
from coap_verified import _core
from coap_verified._core import encode

def decode(data):
    names = ("type", "code", "message_id", "token", "options", "payload")
    return SimpleNamespace(**dict(zip(names, _core.decode(data))))


state = {"value": 0}
app = App()


@app.get("/counter", obs=True, rt="count")
def counter(request):
    return str(state["value"])


@app.get("/plain")
def plain(request):
    return "x"


def get(path, mid, *options):
    return encode(0, 1, mid, bytes([mid]), [*options, (11, path.encode())], b"")


class Client(asyncio.DatagramProtocol):
    def __init__(self):
        self.inbox = asyncio.Queue()

    def datagram_received(self, data, addr):
        self.inbox.put_nowait(decode(data))


def observe_number(message):
    return next((int.from_bytes(v, "big") for n, v in message.options if n == 6), None)


def test_notify():
    async def run():
        server = await app.serve_udp(port=0)
        loop = asyncio.get_running_loop()
        t, client = await loop.create_datagram_endpoint(Client, remote_addr=("127.0.0.1", server.port))
        receive = lambda: asyncio.wait_for(client.inbox.get(), 5)

        t.sendto(get("plain", 1, (6, b"")))
        assert observe_number(await receive()) is None
        # An observation needs a proof of the address (RFC 9175).
        t.sendto(get("counter", 2, (6, b"")))
        challenge = await receive()
        assert observe_number(challenge) is None
        echo = dict(challenge.options)[252]
        t.sendto(get("counter", 3, (6, b""), (252, echo)))
        first = await receive()
        state["value"] = 7
        await server.notify("/counter")
        second = await receive()
        assert second.payload == b"7" and second.token == first.token
        assert observe_number(second) > observe_number(first)

        # A Reset ends the observation.
        t.sendto(encode(3, 0, second.message_id, b"", [], b""))
        await asyncio.sleep(0.1)
        await server.notify("/counter")
        await asyncio.sleep(0.1)
        assert client.inbox.empty()
        t.close()
        server.close()

    asyncio.run(run())


def test_discovery_and_stateless_calls():
    async def run():
        links = decode(await app.handle(encode(0, 1, 1, b"", [(11, b".well-known"), (11, b"core")], b"")))
        assert b'</counter>;obs;rt="count"' in links.payload
        # Without a UDP server nobody can send notifications, so none are promised.
        reply = decode(await app.handle(get("counter", 1, (6, b""))))
        assert observe_number(reply) is None
        # No-Response (RFC 7967) for a Non-confirmable request.
        assert await app.handle(encode(1, 1, 1, b"", [(11, b"plain"), (258, b"\x02")], b"")) is None

    asyncio.run(run())
