"""The data formats, without a network."""

import asyncio
import json

import pytest

from coap_verified import App, ContentError, decode, encode
from coap_verified import cbor, dns, multipart, problem, senml
from coap_verified.stateless import Tokens

hex_ = bytes.fromhex


@pytest.mark.parametrize(
    "data, value",
    [
        ("00", 0),
        ("1903e8", 1000),
        ("1bffffffffffffffff", 2**64 - 1),
        ("3bffffffffffffffff", -(2**64)),
        ("fb3ff199999999999a", 1.1),
        ("f4", False),
        ("f6", None),
        ("4401020304", b"\1\2\3\4"),
        ("6449455446", "IETF"),
        ("8301820203820405", [1, [2, 3], [4, 5]]),
        ("a201020304", {1: 2, 3: 4}),
        ("a26161016162820203", {"a": 1, "b": [2, 3]}),
        ("c11a514b67b0", cbor.Tag(1, 1363896240)),
    ],
)
def test_cbor_examples_of_rfc_8949(data, value):
    assert cbor.decode(hex_(data)) == value
    assert cbor.encode(value) == hex_(data)


# The last three: 1 and 1.0 are two keys in CBOR and one in Python, a map as a key, and a simple value without a meaning.
@pytest.mark.parametrize("bad", ["", "18", "a201020103", "0000", "81" * 100 + "00", "a20101f93c0002", "a1a001", "f863"])
def test_bad_cbor(bad):
    with pytest.raises(ContentError) as e:
        cbor.decode(hex_(bad))
    assert e.value.code == "4.00"


def test_values_without_a_cbor_form():
    loop = []
    loop.append(loop)
    for bad in [loop, object(), 2**64, {1, 2}]:
        with pytest.raises((TypeError, ValueError)):
            cbor.encode(bad)
    assert cbor.decode(hex_("a1820102f5")) == {(1, 2): True}


def test_senml():
    records = [
        senml.Record("dev1/t", 21.5, "Cel", 1800000000),
        senml.Record("dev1/on", True),
        senml.Record("dev1/raw", b"\1\2", update_time=60),
    ]
    for content_format in (110, 112):
        assert senml.parse(senml.write(records, content_format), content_format) == records
    pack = b'[{"bn":"d/","bt":1800000000,"bu":"Cel","n":"a","v":1},{"n":"b","v":2,"t":5}]'
    assert senml.parse(pack, 110) == [
        senml.Record("d/a", 1, "Cel", 1800000000),
        senml.Record("d/b", 2, "Cel", 1800000005),
    ]
    wanted = senml.write_fetch([senml.Selector("dev1/on")], 322)
    assert senml.fetch(records, wanted, 322) == [records[1]]
    changes = [senml.Record("dev1/on", False), senml.Remove(senml.Selector("dev1/raw"))]
    assert senml.patch(records, senml.write_patch(changes, 320), 320) == [records[0], senml.Record("dev1/on", False)]


def test_multipart_and_problem():
    parts = [(0, b"on"), (60, None)]
    assert multipart.parse(multipart.write(parts)) == parts
    p = problem.Problem(
        "no such lamp",
        problem.Text("nicht da", "de"),
        response_code="4.04",
        unprocessed_options=[9],
        more=[("my-key", "x")],
    )
    assert problem.parse(problem.write(p)) == p
    r = problem.response("4.04", problem.Problem("no such lamp"))
    assert (r.code, problem.parse(r.payload).title) == ("4.04", "no such lamp")
    with pytest.raises(ValueError, match="at least one"):
        problem.write(problem.Problem())


def test_bad_content_in_a_handler_gives_the_code_for_the_client():
    app = App()
    app.route("PATCH", "/t")(lambda r: senml.write(senml.patch([], r.payload, r.content_format), 110))

    def ask(content_format, payload):
        options = [(11, b"t"), (12, content_format.to_bytes(2, "big"))]
        reply = asyncio.run(app.handle(encode(0, 6, 1, b"", options, payload)))
        return decode(reply)[1]

    assert ask(320, b"[") == 0x80
    assert ask(50, b"[]") == 0x8F
    assert ask(320, b'[{"n":"a","v":1}]') == 0x44


def test_dns_handler():
    query = dns.query("example.org")
    asked, fail = [], []

    async def resolver(q):
        asked.append(q)
        if fail:
            raise OSError("test: the DNS server is off")
        header = q[:2] + b"\x81\x80" + q[4:6] + b"\0\1" + q[8:]
        return header + hex_("c00c001c00010000012c0010000102030405060708090a0b0c0d0e0f")

    app = App()
    app.route("FETCH", "/")(dns.handler(resolver))

    def send(payload):
        options = [(12, b"\2\x29"), (17, b"\2\x29")]
        _, code, _, _, options, body = decode(asyncio.run(app.handle(encode(0, 5, 1, b"", options, payload))))
        return code, dict(options), body

    code, options, body = send(query)
    assert (code, options[14], asked) == (0x45, b"\1\x2c", [query])
    fail.append(True)
    assert send(query)[2][3] & 15 == 2  # SERVFAIL
    assert send(query[:9])[0] == 0x80
    with pytest.raises(ValueError):
        dns.https_resolver("file:///etc/passwd")


def test_state_in_a_token():
    tokens = Tokens(bytes(16), 60)
    token = tokens.seal(b"a", b"client 5", 100)
    assert tokens.open(b"a", token, 150) == b"client 5"
    assert tokens.open(b"b", token, 150) is None
    assert tokens.open(b"a", token, 1000) is None


def test_response_helpers():
    from coap_verified import Response

    r = Response._of((0x45, [(4, b"tag"), (12, b"\x32")], b'{"a": 1}'))
    assert (r.code, r.content_format, r.options, r.json()) == ("2.05", 50, [(4, b"tag")], {"a": 1})
    assert json.loads(r.text()) == {"a": 1}
