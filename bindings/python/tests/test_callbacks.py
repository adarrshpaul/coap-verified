"""Handlers that call the server again, or that give an invalid answer."""

import asyncio
import socket

from coap_verified import App, Response


def ask(port, method, mid, path):
    """Sends one request. Returns the answer, or None after 0.7 s."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(0.7)
        head = bytes([0x40, method, 0, mid, 0xB0 + len(path)])
        s.sendto(head + path.encode(), ("127.0.0.1", port))
        try:
            return s.recv(2000)
        except TimeoutError:
            return None


def test_a_handler_can_call_notify_and_close():
    app = App()
    server = None

    @app.get("/x", obs=True)
    def get(request):
        return "v"

    @app.put("/x")
    async def put(request):
        await server.notify("/x")
        return "ok"

    @app.post("/x")
    async def post(request):
        server.close()
        return "bye"

    async def run():
        nonlocal server
        server = await app.serve_udp(port=0)
        port = server.port
        reply = await asyncio.to_thread(ask, port, 3, 1, "x")
        assert reply[1] == 0x44
        await asyncio.to_thread(ask, port, 2, 2, "x")
        server.close()
        await server.notify("/x")

    asyncio.run(run())


def test_an_invalid_answer_gives_an_error_not_silence():
    async def cancelled(request):
        # For example a pool of connections that somebody closes.
        raise asyncio.CancelledError

    bad = {
        "a": lambda r: Response(b"x", options=[(70000, b"")]),
        "b": lambda r: Response(b"x", options=[(-1, b"")]),
        "c": lambda r: Response(b"x", options=[(4, "text")]),
        "d": lambda r: Response(b"x", code="9.99"),
        "e": lambda r: Response(b"x", options=[(4, b"y" * 70000)]),
        "f": lambda r: 1.5,
        "g": lambda r: Response("text"),
        "h": lambda r: Response(b"x", content_format=-1),
        "i": cancelled,
    }
    app = App()
    for name, handler in bad.items():
        app.get(f"/{name}")(handler)

    async def run():
        server = await app.serve_udp(port=0)
        try:
            for i, name in enumerate(bad):
                reply = await asyncio.to_thread(ask, server.port, 1, i + 1, name)
                assert reply and reply[1] == 0xA0, (name, reply)
        finally:
            server.close()

    asyncio.run(run())
