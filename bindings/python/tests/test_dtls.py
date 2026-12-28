"""CoAP over DTLS with real UDP sockets on this computer. Needs ``openssl`` for the certificates."""

import asyncio
import subprocess

import pytest

from coap_verified import (
    App,
    Certificate,
    Certificates,
    ClientKeys,
    DeviceKeys,
    RequestError,
    SecureApp,
    SharedKey,
    _core,
    connect,
    decode,
    encode,
)
from coap_verified.renew import RenewApp
from coap_verified.stores import MemoryStore

KEY = b"\7" * 16
LARGE = bytes(i * 7 % 251 for i in range(20_000))
EC = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    folder = tmp_path_factory.mktemp("pki")

    def openssl(*args):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)

    def pem(name):
        return Certificate((folder / f"{name}.pem").read_text(), (folder / f"{name}.key").read_text())

    def authority(name):
        openssl("req", "-x509", *EC, "-days", 2, "-subj", f"/CN={name}", "-addext", "keyUsage=critical,keyCertSign",
                "-keyout", folder / f"{name}.key", "-out", folder / f"{name}.pem")
        return pem(name).chain

    def certificate(name, ca, usage):
        openssl("req", *EC, "-subj", f"/CN={name}", "-keyout", folder / f"{name}.key", "-out", folder / f"{name}.csr")
        names = "subjectAltName=IP:127.0.0.1,DNS:coap.example\n" if usage == "serverAuth" else ""
        (folder / "ext").write_text(
            f"{names}extendedKeyUsage={usage}\nbasicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature\nauthorityKeyIdentifier=keyid\n"
        )
        openssl("x509", "-req", "-days", 2, "-in", folder / f"{name}.csr", "-CA", folder / f"{ca}.pem",
                "-CAkey", folder / f"{ca}.key", "-CAcreateserial", "-extfile", folder / "ext",
                "-out", folder / f"{name}.pem")
        return pem(name)

    class Pki:
        ca, other = authority("root"), authority("other")
        server = certificate("server", "root", "serverAuth")
        device = certificate("lamp-9", "root", "clientAuth")
        stranger = certificate("stranger", "other", "clientAuth")

    return Pki


class Lamp:
    def __init__(self):
        self.value, self.body, self.app = "off", b"", App()
        self.app.get("/lamp", obs=True)(lambda _: self.value)
        self.app.get("/who")(lambda r: r.identity or "nobody")
        self.app.get("/large")(lambda _: LARGE)

        @self.app.put("/large")
        async def body(r):
            self.body = r.payload


def scenario(test):
    """Runs an async test. ``use`` closes each thing at the end, also if the test fails."""

    def run(pki):
        async def main():
            things = []

            def use(thing):
                things.append(thing)
                return thing

            try:
                await asyncio.wait_for(test(use, pki), 40)
            finally:
                for thing in reversed(things):
                    thing.close()

        asyncio.run(main())

    run.__name__ = test.__name__
    return run


async def who(client):
    """The name, or None if there is no answer in this time."""
    try:
        return (await asyncio.wait_for(client.get("/who"), 1.5)).text()
    except (RequestError, asyncio.TimeoutError):
        return None


class Router:
    """Between the two sides. After ``move``, the server sees a new address of the client."""

    def __init__(self, port):
        self.server, self.outside, self.client = port, None, None

    async def open(self):
        self.inside = await self._socket(self._out)
        self.port = self.inside.get_extra_info("sockname")[1]
        await self.move()
        return self

    async def _socket(self, received):
        class Protocol(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                received(data, addr)

        make = asyncio.get_running_loop().create_datagram_endpoint
        return (await make(Protocol, local_addr=("127.0.0.1", 0)))[0]

    def _out(self, data, addr):
        self.client = addr
        self.outside.sendto(data, ("127.0.0.1", self.server))

    async def move(self):
        old, self.outside = self.outside, await self._socket(lambda d, _: self.inside.sendto(d, self.client))
        if old:
            old.close()

    def close(self):
        self.inside.close()
        self.outside.close()


@scenario
async def test_shared_key_with_large_bodies_and_observation(use, pki):
    lamp, seen = Lamp(), []
    server = use(await lamp.app.serve_dtls(port=0, devices={"lamp-7": KEY}, on_connect=seen.append))
    client = use(await connect(f"coaps://127.0.0.1:{server.port}", dtls=SharedKey("lamp-7", KEY)))
    assert await who(client) == "lamp-7"
    assert [(s.identity, s.version) for s in seen] == [("lamp-7", "1.2")]
    assert (await client.get("/large")).payload == LARGE
    assert (await client.put("/large", LARGE)).code == "2.04"
    assert lamp.body == LARGE
    values = client.observe("/lamp")
    assert (await values.__anext__()).response.text() == "off"
    lamp.value = "on"
    await server.notify("/lamp")
    assert (await values.__anext__()).response.text() == "on"
    await values.aclose()


@scenario
async def test_an_error_in_on_connect_does_not_stop_the_server(use, pki):
    seen, errors = [], []
    asyncio.get_running_loop().set_exception_handler(lambda _, context: errors.append(context))

    def connected(session):
        seen.append(session)
        raise RuntimeError("no place for the log")

    server = use(await Lamp().app.serve_dtls(port=0, devices={"lamp-7": KEY}, on_connect=connected))
    client = use(await connect(f"coaps://127.0.0.1:{server.port}", dtls=SharedKey("lamp-7", KEY)))
    assert await who(client) == "lamp-7"
    assert (len(seen), errors) == (1, [])


@scenario
async def test_certificates_of_both_sides(use, pki):
    seen = []
    server = use(await Lamp().app.serve_dtls(
        port=0, certificate=pki.server, client_ca=pki.ca, devices={"lamp-7": KEY}, on_connect=seen.append))
    uri = f"coaps://127.0.0.1:{server.port}"
    assert await who(use(await connect(uri, dtls=Certificates(pki.ca, pki.device)))) == "lamp-9"
    assert seen[0].version == "1.3"
    assert await who(use(await connect(uri, dtls=Certificates(pki.ca, pki.device, "coap.example")))) == "lamp-9"
    assert await who(use(await connect(uri, dtls=SharedKey("lamp-7", KEY)))) == "lamp-7"
    for wrong in Certificates(pki.other, pki.device), Certificates(pki.ca, pki.device, "example.com"):
        client = use(await connect(uri, dtls=wrong))
        with pytest.raises(RequestError) as e:
            await client.get("/who")
        assert e.value.reason == "handshake" and "ertificate" in str(e.value.__cause__)
    for refused in Certificates(pki.ca), Certificates(pki.ca, pki.stranger):
        assert await who(use(await connect(uri, dtls=refused))) is None


@scenario
async def test_without_client_ca_a_client_has_no_name(use, pki):
    server = use(await Lamp().app.serve_dtls(port=0, certificate=pki.server))
    assert await who(use(await connect(f"coaps://127.0.0.1:{server.port}", dtls=Certificates(pki.ca)))) == "nobody"


@scenario
async def test_a_session_and_an_observation_continue_after_a_new_address(use, pki):
    lamp = Lamp()
    server = use(await lamp.app.serve_dtls(port=0, certificate=pki.server, devices={"lamp-7": KEY}))
    for dtls in SharedKey("lamp-7", KEY), Certificates(pki.ca):
        lamp.value = "off"
        path = use(await Router(server.port).open())
        client = use(await connect(f"coaps://127.0.0.1:{path.port}", dtls=dtls))
        values = client.observe("/lamp")
        assert (await values.__anext__()).response.text() == "off"
        await path.move()
        # A new session would lose the observation. The device also proves its address with Echo here.
        assert (await client.get("/large")).payload == LARGE
        lamp.value = "on"
        await server.notify("/lamp")
        assert (await values.__anext__()).response.text() == "on"
        await values.aclose()


@scenario
async def test_add_change_and_remove_a_device(use, pki):
    server = use(await Lamp().app.serve_dtls(port=0))
    uri, new = f"coaps://127.0.0.1:{server.port}", b"\x08" * 16
    server.add_device("lamp-7", KEY)
    client = use(await connect(uri, dtls=SharedKey("lamp-7", KEY)))
    assert await who(client) == "lamp-7"
    # The same key changes nothing.
    server.add_device("lamp-7", KEY)
    assert await who(client) == "lamp-7"
    server.add_device("lamp-7", new)
    assert await who(client) is None
    client = use(await connect(uri, dtls=SharedKey("lamp-7", new)))
    assert await who(client) == "lamp-7"
    server.remove_device("lamp-7")
    assert await who(client) is None


@scenario
async def test_a_new_session_after_the_server_closed_the_old_one(use, pki):
    first = use(await Lamp().app.serve_dtls(port=0, devices={"lamp-7": KEY}))
    port = first.port
    client = use(await connect(f"coaps://127.0.0.1:{port}", dtls=SharedKey("lamp-7", KEY)))
    assert await who(client) == "lamp-7"
    first.close()
    for wait in [0.1] * 50 + [None]:  # The port is free a moment after `close`.
        try:
            use(await Lamp().app.serve_dtls(port=port, devices={"lamp-7": KEY}))
            break
        except OSError:
            if wait is None:
                raise
            await asyncio.sleep(wait)
    assert await who(client) == "lamp-7"


@scenario
async def test_wrong_settings_are_refused(use, pki):
    uri, app = "coaps://127.0.0.1:5", Lamp().app
    with pytest.raises(ValueError):
        await connect(uri)
    with pytest.raises(ValueError):
        await connect("coap://127.0.0.1:5", dtls=SharedKey("a", KEY))
    with pytest.raises(ValueError, match="16 bytes"):
        await connect(uri, dtls=SharedKey("a", KEY[1:]))
    with pytest.raises(ValueError, match="ertificate"):
        await connect(uri, dtls=Certificates("no certificate"))
    with pytest.raises(ValueError, match="does not belong"):
        await connect(uri, dtls=Certificates(pki.ca, Certificate(pki.server.chain, pki.device.key)))
    with pytest.raises(ValueError, match="16 bytes"):
        await app.serve_dtls(port=0, devices={"a": KEY[1:]})
    with pytest.raises(ValueError, match="own certificate"):
        await app.serve_dtls(port=0, client_ca=pki.ca)


def test_secrets_are_not_in_the_text(pki):
    for thing in SharedKey("a", KEY), pki.device:
        assert "PRIVATE" not in repr(thing) and "x07" not in repr(thing)


@scenario
async def test_encrypted_apps_an_observation_continues_after_a_new_address(use, pki):
    secret, last = b"\1" * 16, [0]

    class Numbers:
        def load(self):
            return last[0]

        def save(self, limit):
            last[0] = limit

    keys = lambda *_: DeviceKeys("c1", secret)  # noqa: E731
    for make, numbers in [
        (lambda app: RenewApp(app, keys=keys), "renew"),
        (lambda app: SecureApp(app, keys=keys, store=MemoryStore()), Numbers()),
    ]:
        lamp = Lamp()
        server = use(await make(lamp.app).serve_dtls(port=0, devices={"lamp-7": KEY}))
        path = use(await Router(server.port).open())
        mine = ClientKeys(secret, b"c1", numbers)
        client = use(await connect(f"coaps://127.0.0.1:{path.port}", dtls=SharedKey("lamp-7", KEY), keys=mine))
        values = client.observe("/lamp")
        assert (await values.__anext__()).response.text() == "off"
        await path.move()
        await client.get("/lamp")
        lamp.value = "on"
        await server.notify("/lamp")
        assert (await asyncio.wait_for(values.__anext__(), 3)).response.text() == "on"
        await values.aclose()


def test_one_stolen_key_cannot_stop_the_uploads_of_other_devices():
    """The name of the device is in the peer, so that all its sessions share one part of the memory."""

    def upload(peer, id, num, more):
        block = (27, bytes([num << 4 | (8 if more else 0) | 6]))
        kind, reply, *_ = endpoint.receive(peer, encode(0, 2, id, b"", [(11, b"x"), block], bytes(1024)), 0)
        return kind if reply is None else decode(reply)[1]

    for thief in (lambda i: (f"{i} lamp-7", 0), lambda i: ("192.0.2.7", i)):
        endpoint = _core.UdpEndpoint(1, [], 1 << 20, False)
        for i in range(1000):
            upload(thief(i), 1, 0, True)
        for peer in (("1 lamp-8", 0), ("192.0.2.8", 1)):
            assert upload(peer, 1, 0, True) == 0x5F
            for i in range(300):
                upload(thief(2000 + i), 1, 0, True)
            assert upload(peer, 2, 1, False) == "request"
