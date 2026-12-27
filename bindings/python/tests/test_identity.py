import asyncio
import base64
import sys
import types

from coap_verified import App, decode, encode

BODY = encode(0, 1, 1, b"", [(11, b"me")], b"")


def make(token):
    app = App(token=token) if token else App()
    app.get("/me")(lambda r: r.identity or "nobody")
    return app


def who(app, auth, name):
    status, reply = asyncio.run(app.handle_http("POST", auth, BODY, name))
    return decode(reply)[5] if status == 200 else status


def test_the_device_name_needs_a_valid_token():
    app = make("s")
    assert who(app, "Bearer s", "sensor-1") == b"sensor-1"
    assert who(app, "Bearer s", None) == b"nobody"
    assert who(app, "Bearer x", "sensor-1") == 401
    # Without a token anyone can call the function, so the name proves nothing.
    assert who(make(None), None, "sensor-1") == b"nobody"


def test_lambda_and_asgi_read_the_header():
    app = make("s")
    event = {
        "headers": {"Coap-Identity": "sensor-1", "Authorization": "Bearer s"},
        "httpMethod": "POST",
        "body": base64.b64encode(BODY).decode(),
        "isBase64Encoded": True,
    }
    assert decode(base64.b64decode(app.lambda_handler(event)["body"]))[5] == b"sensor-1"
    sent = []

    async def receive():
        return {"type": "http.request", "body": BODY}

    async def send(event):
        sent.append(event)

    headers = [(b"authorization", b"Bearer s"), (b"coap-identity", b"sensor-1")]
    asyncio.run(app({"type": "http", "method": "POST", "headers": headers}, receive, send))
    assert decode(sent[1]["body"])[5] == b"sensor-1"


def test_azure_function(monkeypatch):
    class HttpResponse:
        def __init__(self, body, status_code, mimetype):
            self.body, self.status_code = body, status_code

    functions = types.ModuleType("azure.functions")
    functions.HttpResponse = HttpResponse
    azure = types.ModuleType("azure")
    azure.functions = functions
    monkeypatch.setitem(sys.modules, "azure", azure)
    monkeypatch.setitem(sys.modules, "azure.functions", functions)

    class Request:
        method = "POST"
        headers = {"Authorization": "Bearer s", "Coap-Identity": "sensor-1"}

        def get_body(self):
            return BODY

    reply = asyncio.run(make("s").azure_function(Request()))
    assert reply.status_code == 200 and decode(reply.body)[5] == b"sensor-1"
