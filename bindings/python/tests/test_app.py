import asyncio
import base64

import pytest

from coap_verified import App, Response, decode, encode

TOKEN = "test-token"
AUTH = f"Bearer {TOKEN}"
app = App(token=TOKEN)


@app.get("/sensors/{id}")
def sensor(r):
    return {"id": r.params["id"], "unit": r.query.get("unit")}


@app.get("/temperature", rt="temperature")
def temperature(r):
    return "22.3 C"


@app.delete("/temperature")
def delete(r):
    return None


@app.get("/large")
async def large(r):
    return b"\xff" * 5000


@app.post("/echo")
def echo(r):
    return r.payload


@app.post("/text")
def text(r):
    r.text()


@app.post("/json")
def json_(r):
    r.json()


@app.post("/broken")
def broken(r):
    raise RuntimeError("expected in this test")


@app.post("/bad-code")
def bad_code(r):
    return Response(code="0.01")


def request(code, path, payload=b"", options=()):
    parts = [(11, s.encode()) for s in path.split("/")]
    return encode(0, code, 7, b"tk", parts + list(options), payload)


def ask(*args, **kw):
    return decode(asyncio.run(app.handle(request(*args, **kw))))


def test_codec():
    m = decode(request(2, "a/b", b"\xff\x00"))
    assert m == (0, 2, 7, b"tk", [(11, b"a"), (11, b"b")], b"\xff\x00")
    with pytest.raises(ValueError, match="payload marker"):
        decode(b"\x40\x01\x00\x01\xff")
    with pytest.raises(OverflowError):
        encode(0, 1, 70000, b"", [], b"")


def test_routes():
    r = ask(1, "sensors/a", options=[(15, b"unit=c")])
    assert r[:4] == (2, 0x45, 7, b"tk") and r[5] == b'{"id":"a","unit":"c"}'
    assert ask(2, "echo", b"hi")[1] == 0x44
    assert ask(4, "temperature")[1] == 0x42
    assert ask(3, "temperature")[1] == 0x85
    assert ask(1, "nothing")[1] == 0x84


@pytest.mark.parametrize("path", ["broken", "bad-code"])
def test_handler_errors_do_not_reach_the_client(path):
    r = ask(2, path)
    assert (r[1], r[5]) == (0xA0, b"")


def test_a_bad_payload_is_the_fault_of_the_client(caplog):
    # The TypeScript package has the same table.
    for path, payload, code in [
        ("text", b"\xff", 0x80),
        ("text", "é".encode(), 0x44),
        ("json", b"\xff", 0x80),
        ("json", b"{", 0x80),
        ("json", b"NaN", 0x80),
        ("json", b"[-Infinity]", 0x80),
        ("json", b"[" * 200_000, 0x80),
        ("json", b"\xef\xbb\xbf{}", 0x44),
    ]:
        # With http=True, the core accepts a payload that is larger than one datagram.
        reply = asyncio.run(app.handle(request(2, path, payload), http=True))
        assert decode(reply)[1] == code, (path, payload[:10])
    assert not caplog.records


def test_core_rules():
    assert ask(1, "temperature", options=[(99, b"")])[1] == 0x82
    assert asyncio.run(app.handle(b"\x40\x00\x01\x02")) == b"\x70\x00\x01\x02"
    assert asyncio.run(app.handle(b"\x60\x00\x01\x02")) is None
    assert len(ask(1, "large")[5]) == 1024


def test_discovery():
    body = ask(1, ".well-known/core")[5]
    assert body == b'</temperature>;rt="temperature",</large>,</echo>,</text>,</json>,</broken>,</bad-code>'


def lambda_url(method, auth, body):
    r = app.lambda_handler(
        {
            "headers": {"authorization": auth} if auth else {},
            "requestContext": {"http": {"method": method}},
            "body": base64.b64encode(body).decode(),
            "isBase64Encoded": True,
        }
    )
    return r["statusCode"], base64.b64decode(r["body"])


def cloud_function(method, auth, body):
    class Flask:
        headers = {"Authorization": auth} if auth else {}

        def get_data(self):
            return body

    flask = Flask()
    flask.method = method
    reply, status, _ = app.cloud_function(flask)
    return status, reply


def asgi(method, auth, body):
    sent = []
    parts = [
        {"type": "http.request", "body": body[:3], "more_body": True},
        {"type": "http.request", "body": body[3:]},
    ]

    async def receive():
        return parts.pop(0)

    async def send(event):
        sent.append(event)

    headers = [(b"authorization", auth.encode())] if auth else []
    asyncio.run(app({"type": "http", "method": method, "headers": headers}, receive, send))
    return sent[0]["status"], sent[1]["body"]


@pytest.mark.parametrize("send", [lambda_url, cloud_function, asgi])
def test_platforms(send):
    status, body = send("POST", AUTH, request(1, "large"))
    assert status == 200 and len(decode(body)[5]) == 5000
    for wrong in (None, "Bearer ", "Bearer test-tokem", AUTH + "x", "Bearer \u00e9"):
        assert send("POST", wrong, request(1, "large"))[0] == 401
    assert send("GET", AUTH, b"")[0] == 405
    assert send("POST", AUTH, b"\x60\x00\x00\x01")[0] == 204


def test_empty_token_is_an_error():
    with pytest.raises(ValueError):
        App(token="")


def test_ipv6_udp():
    async def run():
        server = await app.serve_udp("::1", 0)
        loop = asyncio.get_running_loop()
        got = loop.create_future()

        class Client(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                got.set_result(data)

        t, _ = await loop.create_datagram_endpoint(Client, remote_addr=("::1", server.port))
        t.sendto(request(1, "temperature"))
        data = await asyncio.wait_for(got, 5)
        t.close()
        server.close()
        return decode(data)

    assert asyncio.run(run())[5] == b"22.3 C"


def _app_with_rules():
    # Only the device "admin" can write. Everybody can read, but not the list of resources.
    def rules(r):
        if r.path == "/crash":
            raise RuntimeError("rule failed")
        if r.path == "/none":
            return None
        return r.method == "GET" and r.path != "/.well-known/core" or r.identity == "admin"

    a = App(authorize=rules)
    calls = []
    for path in ("/lock", "/crash", "/none"):
        a.get(path)(lambda r: calls.append(r.method) or "ok")
        a.put(path)(lambda r: calls.append(r.method) or "ok")
    return a, calls


@pytest.mark.parametrize(
    "method,path,identity,code",
    [
        (1, "lock", None, 0x45),
        (3, "lock", None, 0x83),
        (3, "lock", "sensor", 0x83),
        (3, "lock", "admin", 0x44),
        (1, ".well-known/core", None, 0x83),
        (1, ".well-known/core", "admin", 0x45),
        (1, "unknown", "sensor", 0x84),
        (1, "crash", "admin", 0xA0),
        (1, "none", "admin", 0x83),
    ],
)
def test_authorize_runs_before_each_handler(method, path, identity, code):
    a, calls = _app_with_rules()
    data = encode(0, method, 1, b"", [(11, s.encode()) for s in path.split("/")], b"")
    reply = asyncio.run(a.handle(data, identity=identity))
    assert decode(reply)[1] == code
    assert len(calls) == (path == "lock" and code < 0x80)


def test_discovery_can_be_off():
    a = App(discovery=False)
    a.get("/secret")(lambda r: "x")
    data = encode(0, 1, 1, b"", [(11, b".well-known"), (11, b"core")], b"")
    assert decode(asyncio.run(a.handle(data)))[1] == 0x84


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.0.2.1", "example.com"])
def test_a_plain_server_on_the_network_needs_a_clear_choice(host):
    with pytest.raises(ValueError, match="insecure"):
        asyncio.run(app.serve_udp(host, 0))


def test_udp_does_not_amplify():
    """A request with a false sender address gets a small answer, and a real client the full one."""
    a = App()
    a.get("/large")(lambda r: b"x" * 1000)

    async def run():
        server = await a.serve_udp(port=0)
        loop = asyncio.get_running_loop()
        got = asyncio.Queue()

        class Client(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                got.put_nowait(data)

        t, _ = await loop.create_datagram_endpoint(Client, remote_addr=("127.0.0.1", server.port))
        t.sendto(encode(0, 1, 1, b"t", [(11, b"large")], b""))
        first = await asyncio.wait_for(got.get(), 5)
        echo = dict(decode(first)[4])[252]
        t.sendto(encode(0, 1, 2, b"t", [(11, b"large"), (252, echo)], b""))
        second = await asyncio.wait_for(got.get(), 5)
        t.close()
        server.close()
        return first, second

    first, second = asyncio.run(run())
    assert decode(first)[5] == b"x" * 64 and len(first) <= 136
    assert decode(second)[5] == b"x" * 1000
