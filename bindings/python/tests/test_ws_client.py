"""WebSocket client validation, attacks, OSCORE, large bodies, and Observe."""

import asyncio
import sys
from unittest.mock import patch

import pytest

websockets = pytest.importorskip("websockets")

from coap_verified import App, Certificates, ClientKeys, DeviceKeys, RequestError, SecureApp, connect
from coap_verified._app import Observed, Sender
from coap_verified._values import Handle
from coap_verified.stores import MemoryStore


def run_async(coro):
    return asyncio.run(asyncio.wait_for(coro, 10))


def test_ws_connect_validates_schemes_and_options():
    async def main():
        with pytest.raises(ValueError):
            await connect("ftp://127.0.0.1")
        with pytest.raises(ValueError):
            await connect("coap+ws://127.0.0.1", tls=Certificates(ca="x"))
        with pytest.raises(ValueError):
            await connect("coap+ws://127.0.0.1", dtls=Certificates(ca="x"))
        with pytest.raises(ValueError):
            await connect("coaps+ws://127.0.0.1", dtls=Certificates(ca="x"))
        with pytest.raises(ValueError):
            await connect("coap://127.0.0.1", tls=Certificates(ca="x"))
        with pytest.raises(ValueError):
            await connect("coaps://127.0.0.1", dtls=Certificates(ca="x"), tls=Certificates(ca="x"))
        with pytest.raises(TypeError):
            await connect("coaps+ws://127.0.0.1", tls="not-certificates")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            await connect("coap+ws://127.0.0.1/extra")

    run_async(main())


def test_ws_optional_extra_missing_raises_helpful_error():
    async def main():
        blocked = {k: None for k in list(sys.modules) if k == "websockets" or k.startswith("websockets.")}
        blocked["websockets"] = None
        blocked["websockets.asyncio.client"] = None
        blocked["websockets.client"] = None
        with patch.dict(sys.modules, blocked):
            with pytest.raises(ImportError, match=r"coap-verified\[ws\]"):
                await connect("coap+ws://127.0.0.1:9")

    run_async(main())


def test_ws_handshake_requires_coap_subprotocol():
    async def handler(ws):
        await ws.wait_closed()

    async def main():
        async with websockets.serve(handler, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            with pytest.raises(RequestError) as err:
                await connect(f"coap+ws://127.0.0.1:{port}")
            assert err.value.reason == "handshake"

        async with websockets.serve(handler, "127.0.0.1", 0, subprotocols=["chat"]) as server:
            port = server.sockets[0].getsockname()[1]
            with pytest.raises(RequestError) as err:
                await connect(f"coap+ws://127.0.0.1:{port}")
            assert err.value.reason == "handshake"

    run_async(main())


def test_ws_attacks_rejected_or_closed_cleanly():
    mode = ""
    aborted_reasons = []

    async def handler(ws):
        conn = Handle("connection.ws", None)
        if mode != "before-csm":
            init = conn.call("poll")
            for f in init["send"]:
                await ws.send(f)
        try:
            async for frame in ws:
                assert isinstance(frame, (bytes, bytearray))
                step = conn.call("receive", bytes(frame))
                for ev in step["events"]:
                    if ev["kind"] == "closed":
                        aborted_reasons.append(ev["reason"])
                        return
                    if ev["kind"] != "request":
                        continue
                    if mode == "wrong-len":
                        await ws.send(b"\x10\x01")
                    elif mode == "before-csm":
                        await ws.send(b"\x00\x45")
                    elif mode == "oversize":
                        await ws.send(b"\x00" * 8500)
                    elif mode == "text-frame":
                        await ws.send("not binary")
                    elif mode == "close-mid":
                        await ws.close()
                        return
        except websockets.exceptions.ConnectionClosed:
            pass

    async def main():
        nonlocal mode
        async with websockets.serve(handler, "127.0.0.1", 0, subprotocols=["coap"]) as server:
            port = server.sockets[0].getsockname()[1]
            for attack_mode, expected in (
                ("wrong-len", "invalid"),
                ("before-csm", "invalid"),
                ("oversize", "invalid"),
                ("text-frame", "invalid"),
                ("close-mid", "closed"),
            ):
                mode = attack_mode
                async with await connect(f"coap+ws://127.0.0.1:{port}") as client:
                    with pytest.raises(RequestError) as err:
                        await client.get("/test")
                    assert err.value.reason == expected, (attack_mode, err.value.reason)

        assert "text frame" in aborted_reasons

    run_async(main())


def test_ws_client_oscore_large_and_observe():
    secret = bytes(range(1, 17))
    client_id = b"\x01"
    app = App()
    state = "alpha"
    big = b"\x5a" * 5000

    app.get("/state", obs=True)(lambda _: state)
    app.get("/big")(lambda _: big)
    app.put("/echo")(lambda r: r.payload)

    def lookup(kid, _context=None):
        return DeviceKeys(name="c1", master_secret=secret) if kid == client_id else None

    secure = SecureApp(app, keys=lookup, store=MemoryStore())
    observers = []
    fake_sender = Sender("127.0.0.1", 1, b"\x01")

    async def handler(ws):
        conn = Handle("connection.ws", {"recognize": [9], "max_observers": 8})

        async def flush(step):
            for f in step["send"]:
                await ws.send(f)
            for ev in step["events"]:
                if ev["kind"] == "request":
                    ticket, req = ev["id"], ev["request"]
                    raw = (
                        req["method"],
                        list(req["path"]),
                        list(req["query"]),
                        [(o[0], bytes(o[1])) for o in req["options"]],
                        bytes(req["payload"]),
                    )
                    code, options, payload = await secure._dispatch(raw, None, True, None, fake_sender)
                    await flush(conn.call("respond", ticket, {"code": code, "options": options, "payload": payload}))
                    if any(n == 6 for n, _ in req["options"]):
                        observers.append((ws, conn, ticket, raw, flush))

        await flush(conn.call("poll"))
        try:
            async for frame in ws:
                await flush(conn.call("receive", bytes(frame)))
        except websockets.exceptions.ConnectionClosed:
            pass

    async def main():
        nonlocal state
        async with websockets.serve(handler, "127.0.0.1", 0, subprotocols=["coap"]) as server:
            port = server.sockets[0].getsockname()[1]
            stored = {"next": 0}

            class Store:
                def load(self):
                    return stored["next"]

                def save(self, nxt):
                    stored["next"] = nxt

            keys = ClientKeys(master_secret=secret, client_id=client_id, numbers=Store())
            async with await connect(f"coap+ws://127.0.0.1:{port}", keys=keys) as client:
                r1 = await client.get("/state")
                assert r1.text() == "alpha"
                payload = bytes(i & 255 for i in range(4000))
                r2 = await client.put("/echo", payload)
                assert r2.payload == payload
                r3 = await client.get("/big")
                assert r3.payload == big

                seen = []
                async for item in client.observe("/state"):
                    seen.append(item.response.text())
                    if len(seen) == 1:
                        state = "beta"
                        _, conn, ticket, raw, flush = observers[0]
                        note = await secure._changed(Observed(raw, fake_sender), ["state"])
                        assert note is not None
                        await flush(conn.call("notify", ticket, {"code": note[0], "options": note[1], "payload": note[2]}))
                    else:
                        break
                assert seen == ["alpha", "beta"]

    run_async(main())


def _ws_frame(payload: bytes, opcode: int = 2) -> bytes:
    n = len(payload)
    header = bytes([0x80 | opcode]) + (bytes([n]) if n < 126 else b"\x7e" + n.to_bytes(2, "big"))
    return header + payload


def test_ws_resp_release_and_observe_release():
    rel = Handle("connection.ws", None).call("release")["send"][1]
    assert rel[:2] == b"\x00\xe4"

    async def client_handler(reader, writer):
        import base64
        import hashlib

        try:
            req = (await reader.readuntil(b"\r\n\r\n")).decode()
            key = next(
                line.split(": ", 1)[1]
                for line in req.split("\r\n")
                if line.lower().startswith("sec-websocket-key:")
            )
            acc = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode()
            writer.write(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {acc}\r\nSec-WebSocket-Protocol: coap\r\n\r\n"
                ).encode()
                + _ws_frame(b"\x00\xe1")
            )
            await writer.drain()
            conn = Handle("connection.ws", {"max_observers": 4})
            buf = b""
            while True:
                h = await reader.readexactly(2)
                n = h[1] & 127
                if n == 126:
                    n = int.from_bytes(await reader.readexactly(2), "big")
                elif n == 127:
                    n = int.from_bytes(await reader.readexactly(8), "big")
                mask = await reader.readexactly(4) if h[1] & 0x80 else b"\0\0\0\0"
                raw = await reader.readexactly(n)
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(raw))
                if (h[0] & 15) == 8:
                    return
                if (h[0] & 15) != 2:
                    continue
                for ev in conn.call("receive", payload)["events"]:
                    if ev["kind"] != "request":
                        continue
                    if ev["request"]["path"] == ["x"]:
                        s = conn.call("respond", ev["id"], {"code": 0x45, "options": [], "payload": b"ok"})
                        # Write 2.05 response and 7.04 Release in one socket write.
                        writer.write(_ws_frame(s["send"][0]) + _ws_frame(rel))
                        await writer.drain()
                    else:
                        s1 = conn.call("respond", ev["id"], {"code": 0x45, "options": [(6, b"")], "payload": b"first"})
                        writer.write(_ws_frame(s1["send"][0]))
                        await writer.drain()
                        await asyncio.sleep(0.03)
                        s2 = conn.call("notify", ev["id"], {"code": 0x45, "options": [], "payload": b"last"})
                        writer.write(_ws_frame(s2["send"][0]) + _ws_frame(rel))
                        await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    async def main():
        server = await asyncio.start_server(client_handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            async with await connect(f"coap+ws://127.0.0.1:{port}") as client:
                r = await client.get("/x")
                assert r.code == "2.05"
                assert r.payload == b"ok"

            async with await connect(f"coap+ws://127.0.0.1:{port}") as client:
                seen = []
                with pytest.raises(RequestError) as err:
                    async for item in client.observe("/obs"):
                        seen.append(item.response.text())
                assert err.value.reason == "closed"
                assert seen == ["first", "last"]
        finally:
            server.close()
            await server.wait_closed()

    run_async(main())


def test_ws_silent_request_and_dead_observe_timeout():
    async def handler(ws):
        conn = Handle("connection.ws", {"max_observers": 4})
        for f in conn.call("poll")["send"]:
            await ws.send(f)
        try:
            async for frame in ws:
                step = conn.call("receive", bytes(frame))
                for ev in step["events"]:
                    if ev["kind"] == "request" and any(n == 6 for n, _ in ev["request"]["options"]):
                        s1 = conn.call("respond", ev["id"], {"code": 0x45, "options": [(6, b"")], "payload": b"v1"})
                        for f in s1["send"]:
                            await ws.send(f)
                # Silently ignore GET /silent and ignore all subsequent Pings.
        except websockets.exceptions.ConnectionClosed:
            pass

    async def check_silent_get(port):
        async with await connect(f"coap+ws://127.0.0.1:{port}", timeout=1) as client:
            with pytest.raises(RequestError) as err:
                await client.get("/silent")
            assert err.value.reason == "timeout"

    async def check_dead_observe(port):
        async with await connect(f"coap+ws://127.0.0.1:{port}", timeout=1) as client:
            seen = []
            with pytest.raises(RequestError) as err:
                async for item in client.observe("/obs"):
                    seen.append(item.response.text())
            assert err.value.reason == "timeout"
            assert seen == ["v1"]

    async def main():
        async with websockets.serve(handler, "127.0.0.1", 0, subprotocols=["coap"]) as server:
            port = server.sockets[0].getsockname()[1]
            await asyncio.wait_for(asyncio.gather(check_silent_get(port), check_dead_observe(port)), 12.0)

    asyncio.run(main())


def test_ws_busy_connection_does_not_keep_a_silent_request_alive():
    async def handler(ws):
        conn = Handle("connection.ws", None)
        for f in conn.call("poll")["send"]:
            await ws.send(f)
        try:
            async for frame in ws:
                step = conn.call("receive", bytes(frame))
                out = list(step["send"])
                for ev in step["events"]:
                    if ev["kind"] == "request" and ev["request"]["path"] == ["x"]:
                        out += conn.call("respond", ev["id"], {"code": 0x45, "options": [], "payload": b"ok"})["send"]
                for f in out:
                    await ws.send(f)
        except websockets.exceptions.ConnectionClosed:
            pass

    async def main():
        async with websockets.serve(handler, "127.0.0.1", 0, subprotocols=["coap"]) as server:
            port = server.sockets[0].getsockname()[1]
            async with await connect(f"coap+ws://127.0.0.1:{port}", timeout=0.8) as client:
                silent = asyncio.create_task(client.get("/silent"))
                started = asyncio.get_running_loop().time()
                while not silent.done() and asyncio.get_running_loop().time() - started < 3:
                    assert (await client.get("/x")).payload == b"ok"
                    await asyncio.sleep(0.1)
                assert silent.done(), "the other requests kept it alive"
                assert silent.exception().reason == "timeout"

    run_async(main())


def test_ws_slow_transfer_in_blocks_gets_more_time_with_each_block():
    body = bytes(40_000)

    async def handler(ws):
        conn = Handle("connection.ws", None)

        async def send(frames):
            for f in frames:
                if f[1] == 0x45:  # A response takes 0.3 s. A Pong does not wait.
                    await asyncio.sleep(0.3)
                await ws.send(f)

        await send(conn.call("poll")["send"])
        try:
            async for frame in ws:
                step = conn.call("receive", bytes(frame))
                out = list(step["send"])
                for ev in step["events"]:
                    if ev["kind"] == "request":
                        out += conn.call("respond", ev["id"], {"code": 0x45, "options": [], "payload": body})["send"]
                await send(out)
        except websockets.exceptions.ConnectionClosed:
            pass

    async def main():
        async with websockets.serve(handler, "127.0.0.1", 0, subprotocols=["coap"]) as server:
            port = server.sockets[0].getsockname()[1]
            async with await connect(f"coap+ws://127.0.0.1:{port}", timeout=0.8) as client:
                started = asyncio.get_running_loop().time()
                assert (await client.get("/big")).payload == body
                assert asyncio.get_running_loop().time() - started > 0.8

    run_async(main())
