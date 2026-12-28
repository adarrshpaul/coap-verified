"""The client, the directory, the proxy and access tokens over real UDP sockets on this computer."""

import asyncio
import json
import re
import socket
import threading
import time
from unittest.mock import patch

import pytest

from coap_verified import App, ClientKeys, DeviceKeys, RequestError, Response, SecureApp, ace, connect, decode, dns, encode
from coap_verified.directory import Registration, ResourceDirectory
from coap_verified.proxy import serve_proxy
from coap_verified.renew import RenewApp
from coap_verified.stores import MemoryStore

LARGE = bytes(i * 7 % 251 for i in range(20_000))
SECRET = b"\1" * 16


class Lamp:
    def __init__(self):
        self.value, self.calls, self.body = "off", 0, b""
        self.app = App()

        @self.app.get("/lamp", obs=True, rt="light")
        async def get(_):
            self.calls += 1
            return self.value

        @self.app.put("/lamp")
        async def put(r):
            self.value = r.text()

        self.app.get("/who")(lambda r: r.identity or "nobody")
        self.app.get("/large")(lambda _: LARGE)
        self.app.route("FETCH", "/same")(lambda r: r.payload)

        @self.app.put("/large")
        async def body(r):
            self.body = r.payload


def scenario(test):
    """Runs an async test. ``use`` closes each thing at the end, also if the test fails."""

    def run():
        async def main():
            things = []

            def use(thing):
                things.append(thing)
                return thing

            try:
                await asyncio.wait_for(test(use), 20)
            finally:
                for thing in reversed(things):
                    thing.close()

        asyncio.run(main())

    run.__name__ = test.__name__
    return run


async def until(values, want):
    async def look():
        async for n in values:
            if n.response.text() == want:
                return n
        raise AssertionError(f"the end came before {want!r}")

    return await asyncio.wait_for(look(), 5)


async def fails(work, reason):
    with pytest.raises(RequestError) as e:
        await asyncio.wait_for(work, 6)
    assert e.value.reason == reason


@scenario
async def test_client(use):
    lamp = Lamp()
    server = use(await lamp.app.serve_udp(port=0))
    uri = f"coap://127.0.0.1:{server.port}"
    client = use(await connect(uri))
    r = await client.get("/lamp")
    assert (r.code, r.text(), r.content_format) == ("2.05", "off", 0)
    assert (await client.get("/none")).code == "4.04"
    assert (await client.get("/large")).payload == LARGE
    assert (await client.put("/large", LARGE)).code == "2.04"
    assert (await client.request("FETCH", "/same", payload=LARGE)).payload == LARGE
    assert lamp.body == LARGE
    many = await asyncio.gather(*(client.get("/lamp") for _ in range(50)))
    assert all(r.code == "2.05" for r in many)

    values = client.observe("/lamp")
    await until(values, "off")
    lamp.value = "on"
    await server.notify("/lamp")
    await until(values, "on")
    await values.aclose()
    with pytest.raises(ValueError):
        await client.get("no-slash")
    with pytest.raises(ValueError):
        await connect("coaps://127.0.0.1")
    open_ = asyncio.ensure_future(client.get("/lamp"))
    await asyncio.sleep(0)
    client.close()
    await fails(open_, "closed")


@scenario
async def test_a_datagram_from_another_address_is_not_an_answer(use):
    loop = asyncio.get_running_loop()
    got = loop.create_future()

    class Quiet(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            if not got.done():
                got.set_result((data, addr))

    quiet, _ = await loop.create_datagram_endpoint(Quiet, local_addr=("127.0.0.1", 0))
    other, _ = await loop.create_datagram_endpoint(asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0))
    use(quiet), use(other)
    client = use(await connect(f"coap://127.0.0.1:{quiet.get_extra_info('sockname')[1]}"))
    work = asyncio.ensure_future(client.get("/x"))
    data, addr = await got
    _, _, mid, token, _, _ = decode(data)
    other.sendto(encode(2, 0x45, mid, token, [], b"false"), addr)
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(work, 0.4)
    assert not client._listeners, "a cancelled request leaves nothing"


class Numbers:
    def __init__(self):
        self.kept, self.saves = 0, []

    def load(self):
        return self.kept

    async def save(self, n):
        await asyncio.sleep(0.02)
        self.kept = n
        self.saves.append(n)


@scenario
async def test_secure_app_and_a_client_that_keeps_its_numbers(use):
    lamp = Lamp()
    find = lambda kid, _: DeviceKeys("client-1", SECRET) if kid == b"c1" else None
    server = use(await SecureApp(lamp.app, keys=find, store=MemoryStore()).serve_udp(port=0))
    uri = f"coap://127.0.0.1:{server.port}"
    numbers = Numbers()
    keys = ClientKeys(SECRET, b"c1", numbers)
    assert "\\x01" not in repr(keys)
    first = use(await connect(uri, keys=keys))
    # The first request stops while the number is on its way to the memory.
    early = asyncio.ensure_future(first.get("/who"))
    await asyncio.sleep(0.005)
    early.cancel()
    assert (await first.get("/who")).text() == "client-1"
    await asyncio.gather(*(first.get("/lamp") for _ in range(5)))
    assert numbers.saves == [100]
    # The program starts again: it must not use a number two times.
    second = use(await connect(uri, keys=keys))
    assert (await second.get("/who")).code == "2.05"
    assert numbers.saves == [100, 200]

    wrong = use(await connect(uri, keys=ClientKeys(b"\2" * 16, b"c1", Numbers())))
    await fails(wrong.get("/who"), "unprotected")
    plain = use(await connect(uri))
    assert (await plain.get("/who")).code == "4.01"


async def encrypted(use, app):
    """Each app that encrypts by itself, and a client for it."""
    keys = lambda kid, _=None: DeviceKeys(kid.decode(), SECRET)  # noqa: E731
    for secure, numbers in [(SecureApp(app, keys=keys, store=MemoryStore()), Numbers()), (RenewApp(app, keys=keys), "renew")]:
        server = use(await secure.serve_udp(port=0))
        client = await connect(f"coap://127.0.0.1:{server.port}", keys=ClientKeys(SECRET, b"c1", numbers))
        yield type(secure).__name__, server, use(client)


# Around each limit: one block inside, one block outside, a kept answer, and many blocks.
SIZES = [0, 1, 511, 512, 513, 900, 1000, 1023, 1024, 1025, 1100, 7900, 8100, len(LARGE)]


@scenario
async def test_encrypted_bodies_of_each_size_and_each_command_runs_one_time(use):
    app, runs = App(), []

    async def down(r):
        runs.append(r.method)
        return LARGE[: int(r.query["n"])]

    async def up(r):
        runs.append(r.method)
        return r.payload

    methods = ("GET", "POST", "PUT", "DELETE", "FETCH", "PATCH", "IPATCH")
    for method in methods:
        app.route(method, "/down")(down)
    app.put("/up")(up)
    app.route("FETCH", "/up")(up)
    async for name, _, client in encrypted(use, app):
        for n in SIZES:
            for method in methods:
                runs.clear()
                r = await asyncio.wait_for(client.request(method, f"/down?n={n}"), 5)
                assert r.payload == LARGE[:n], (name, method, n)
                assert method == "GET" or len(runs) == 1, (name, method, n)
            r = await asyncio.wait_for(client.request("FETCH", "/up", payload=LARGE[:n]), 5)
            assert r.payload == LARGE[:n], (name, n)
            runs.clear()
            r = await asyncio.wait_for(client.put("/up", LARGE[:n]), 5)
            assert (r.payload, len(runs)) == (LARGE[:n], 1), (name, n)


@scenario
async def test_many_encrypted_commands_from_a_new_client(use):
    app, runs = App(), []

    @app.post("/cmd/{i}")
    async def cmd(r):
        runs.append(r.params["i"])
        return r.params["i"].ljust(1500, ".")

    async for name, _, client in encrypted(use, app):
        runs.clear()
        all_ = await asyncio.gather(*(client.post(f"/cmd/{i}") for i in range(8)))
        assert [r.text() for r in all_] == [str(i).ljust(1500, ".") for i in range(8)], name
        assert len(runs) == 8, name


@scenario
async def test_observation_through_each_app_that_encrypts(use):
    lamp = Lamp()
    async for _, server, client in encrypted(use, lamp.app):
        lamp.value = "off"
        values = client.observe("/lamp")
        await until(values, "off")
        for value in ("on", "dim"):
            lamp.value = value
            await server.notify("/lamp")
            await until(values, value)
        await values.aclose()


@scenario
async def test_large_answers_at_the_same_time_do_not_push_each_other_out(use):
    app, runs = App(), []

    @app.post("/r/{i}/{n}")
    async def cmd(r):
        runs.append(1)
        return r.params["i"].ljust(int(r.params["n"]), ".")

    async for name, _, client in encrypted(use, app):
        runs.clear()

        async def worker(w):
            for i in range(12):
                n = [1500, 10, 7900][i % 3]
                r = await client.post(f"/r/{w}-{i}/{n}")
                assert r.text() == f"{w}-{i}".ljust(n, "."), name

        await asyncio.gather(*(worker(w) for w in range(4)))
        assert len(runs) == 48, name


@scenario
async def test_observations_that_end_do_not_fill_the_store(use):
    records, state = [], ["0"]

    class Store(MemoryStore):
        def save(self, key, data, version):
            records.append(data)
            return super().save(key, data, version)

    app = App()
    app.get("/t", obs=True)(lambda _: state[0])
    secure = SecureApp(app, keys=lambda *_: DeviceKeys("c1", SECRET), store=Store())
    server = use(await secure.serve_udp(port=0))
    client = use(await connect(f"coap://127.0.0.1:{server.port}", keys=ClientKeys(SECRET, b"c1", Numbers())))
    for _ in range(3):
        old = client.observe("/t")
        await until(old, "0")
        await old.aclose()
    values = client.observe("/t")
    await until(values, "0")
    state[0] = "new"
    await server.notify("/t")
    await until(values, "new")
    # The first request of a new address stays: the server refused it, to see a proof of the address.
    assert len(json.loads(records[-1])["observers"]) == 2
    await values.aclose()
    await asyncio.sleep(0.2)
    assert len(json.loads(records[-1])["observers"]) == 1


@scenario
async def test_many_observations_of_one_path_do_not_end_the_one_of_another_path(use):
    state, app = ["old"], App()
    app.get("/busy", obs=True)(lambda _: state[0])
    app.get("/quiet", obs=True)(lambda _: "x")
    secure = SecureApp(app, keys=lambda *_: DeviceKeys("c1", SECRET), store=MemoryStore())
    server = use(await secure.serve_udp(port=0))
    client = use(await connect(f"coap://127.0.0.1:{server.port}", keys=ClientKeys(SECRET, b"c1", Numbers())))
    busy = client.observe("/busy")
    await until(busy, "old")
    others = [client.observe("/quiet") for _ in range(10)]
    for values in others:
        await until(values, "x")
    state[0] = "new"
    await server.notify("/busy")
    await until(busy, "new")
    for values in [busy, *others]:
        await values.aclose()


@scenario
async def test_a_state_that_is_stale_at_once_does_not_make_the_client_ask_all_the_time(use):
    for keys in (None, ClientKeys(SECRET, b"c1", Numbers())):
        runs, app = [], App()
        app.get("/t", obs=True)(lambda _, runs=runs: runs.append(1) or Response(b"x", options=[(14, b"")]))
        served = SecureApp(app, keys=lambda *_: DeviceKeys("c1", SECRET), store=MemoryStore()) if keys else app
        server = use(await served.serve_udp(port=0))
        values = use(await connect(f"coap://127.0.0.1:{server.port}", keys=keys)).observe("/t")
        await until(values, "x")
        assert (await values.__anext__()).stale
        more = asyncio.ensure_future(values.__anext__())
        await asyncio.sleep(0.3)
        assert len(runs) <= 2
        await server.notify("/t")
        assert (await more).response.text() == "x"
        await values.aclose()


@scenario
@patch("random.uniform", lambda *_: 0.1)  # and not 5 to 15 s
async def test_an_encrypted_observation_goes_on_after_the_server_starts_again(use):
    state, store = [""], MemoryStore()
    keys = lambda *_: DeviceKeys("c1", SECRET)  # noqa: E731

    def app():
        a = App()
        a.get("/t", obs=True)(lambda _: Response(state[0].encode(), options=[(14, b"\1")]))
        return a

    cases = [(lambda: SecureApp(app(), keys=keys, store=store), Numbers()), (lambda: RenewApp(app(), keys=keys), "renew")]
    for make, numbers in cases:
        state[0] = "before"
        old = await make().serve_udp(port=0)
        port = old.port
        client = use(await connect(f"coap://127.0.0.1:{port}", keys=ClientKeys(SECRET, b"c1", numbers)))
        values = client.observe("/t")
        await until(values, "before")
        old.close()
        await asyncio.sleep(0.1)
        state[0] = "after"
        server = use(await make().serve_udp(port=port))
        assert (await values.__anext__()).stale
        await until(values, "after")
        state[0] = "later"
        await server.notify("/t")
        await until(values, "later")
        await values.aclose()


@scenario
@patch("random.uniform", lambda *_: 0.1)  # and not 5 to 15 s
async def test_an_observation_goes_on_after_the_server_starts_again(use):
    state = ["before"]

    def make():
        app = App()
        app.get("/t", obs=True)(lambda _: Response(state[0].encode(), options=[(14, b"\1")]))
        return app

    old = await make().serve_udp(port=0)
    port = old.port
    values = use(await connect(f"coap://127.0.0.1:{port}")).observe("/t")
    await until(values, "before")
    old.close()
    await asyncio.sleep(0.1)
    state[0] = "after"
    server = use(await make().serve_udp(port=port))
    assert (await values.__anext__()).stale
    await until(values, "after")
    state[0] = "later"
    await server.notify("/t")
    await until(values, "later")
    await values.aclose()


def test_a_missing_secret_does_not_open_the_function():
    for token in (None, ""):
        with pytest.raises(ValueError):
            App(token=token)
    with pytest.raises(LookupError):
        asyncio.run(SecureApp(App(), keys=lambda *_: None, store=MemoryStore()).revoke(b"x"))


def test_bad_json_is_a_fault_of_the_client_and_each_link_attribute_comes_one_time():
    app = App()
    # A link has no spaces and only ASCII.
    app.get("/küche 1/<x>")(lambda _: "1")
    app.post("/a", rt="x", title="A")(lambda r: r.json())
    app.get("/a", rt="x y", title="B", obs=True)(lambda _: "1")
    ask = lambda method, path, payload=b"": asyncio.run(app._dispatch((method, path, [], [], payload)))  # noqa: E731
    assert ask(2, ["a"], b"{")[0] == 0x80
    assert ask(1, [".well-known", "core"])[2] == b'</k%C3%BCche%201/%3Cx%3E>,</a>;rt="x y";title="A";obs'


@scenario
async def test_each_algorithm_and_both_sides_must_have_the_same_one(use):
    app, device = Lamp().app, [None]
    find = lambda kid, context=None: device[0] if kid == b"\1" else None
    secure = use(await SecureApp(app, keys=find, store=MemoryStore()).serve_udp(port=0))
    renew = use(await RenewApp(app, keys=find).serve_udp(port=0))

    class Numbers:
        next = 0

        def load(self):
            return self.next

        def save(self, next):
            self.next = next

    store = Numbers()
    names = ["AES-CCM-16-64-128", "AES-CCM-16-64-256", "AES-CCM-16-128-128", "AES-CCM-16-128-256"]
    names += ["A128GCM", "A256GCM", "ChaCha20/Poly1305"]
    for name, other in zip(names, names[1:] + names[:1]):
        device[0] = DeviceKeys("client-1", SECRET, algorithm=name)
        for server, numbers in (secure, store), (renew, "renew"):
            uri = f"coap://127.0.0.1:{server.port}"
            client = use(await connect(uri, keys=ClientKeys(SECRET, b"\1", numbers, algorithm=name)))
            assert (await client.get("/who")).text() == "client-1", name
            wrong = use(await connect(uri, keys=ClientKeys(SECRET, b"\1", numbers, algorithm=other)))
            with pytest.raises(RequestError) as e:
                await wrong.get("/who")
            assert e.value.reason in ("unprotected", "rejected"), name
    with pytest.raises(ValueError, match="unknown algorithm"):
        await connect("coap://127.0.0.1:5", keys=ClientKeys(SECRET, b"\1", "renew", algorithm="AES"))


@scenario
async def test_renew_app(use):
    lamp = Lamp()
    device = [DeviceKeys("client-1", SECRET)]
    make = lambda: RenewApp(lamp.app, keys=lambda kid: device[0] if kid == b"\1" else None)
    renew = make()
    server = await renew.serve_udp(port=0)
    port = server.port
    keys = ClientKeys(SECRET, b"\1", "renew")
    client = use(await connect(f"coap://127.0.0.1:{port}", keys=keys))
    assert (await client.get("/who")).text() == "client-1"
    again = use(await connect(f"coap://127.0.0.1:{port}", keys=keys))
    assert (await again.get("/who")).code == "2.05"
    server.close()
    await asyncio.sleep(0.01)
    renew = make()
    server = use(await renew.serve_udp(port=port))
    assert (await client.get("/who")).code == "2.05", "the server started again"
    assert (await client.put("/large", LARGE)).code == "2.04"
    assert lamp.body == LARGE
    assert (await client.get("/large")).payload == LARGE

    values = client.observe("/lamp")
    await until(values, "off")
    lamp.value = "on"
    await server.notify("/lamp")
    await until(values, "on")
    device[0] = None
    await renew.forget(b"\1")
    await fails(until(values, "x"), "unprotected")
    await fails(client.get("/who"), "unprotected")


@scenario
async def test_access_tokens(use):
    lamp = Lamp()
    device_key = b"\x09" * 16
    app = ace.TokenApp(
        lamp.app, key=device_key, audience="lamp-7", public={"/who": ["GET"]}, token_address="coaps://as.example/token"
    )
    server = use(await app.serve_udp(port=0))
    uri = f"coap://127.0.0.1:{server.port}"
    now = int(time.time())
    key = ace.TokenSecret(b"k1", b"\3" * 16)
    claims = ace.Claims({"/lamp": ["GET"]}, now + 60, "lamp-7", key)
    token = ace.issue_token(device_key, claims)
    assert ace.read_token(device_key, token) == claims
    with pytest.raises(ValueError, match="not a valid token"):
        ace.read_token(b"\x08" * 16, token)

    client = use(await connect(uri))
    assert (await client.get("/lamp")).code == "4.01"
    await client.login(ace.grant_token(token, seconds=60, key=key).payload)
    assert (await client.get("/lamp")).text() == "off"
    assert re.match(r"login-\d+$", (await client.get("/who")).text())
    assert (await client.put("/lamp", "on")).code == "4.05"
    assert (await client.get("/large")).code == "4.03"
    more = ace.Claims({"/lamp": ["GET", "PUT"]}, now + 60, "lamp-7", known=key.id)
    await client.update(ace.issue_token(device_key, more))
    assert (await client.put("/lamp", "on")).code == "2.04"

    values = client.observe("/lamp")
    await until(values, "on")
    lamp.value = "dim"
    await server.notify("/lamp")
    await until(values, "dim")

    other = use(await connect(uri))
    short = ace.TokenSecret(b"k2", b"\4" * 16)
    last = ace.issue_token(device_key, ace.Claims({"/lamp": ["GET"]}, now + 2, "lamp-7", short))
    await other.login(ace.grant_token(last, key=short).payload)
    ends = other.observe("/lamp")
    await until(ends, "dim")
    # The end of the token ends the observation.
    await fails(until(ends, "x"), "unprotected")
    assert (await client.get("/lamp")).code == "2.05"

    third = use(await connect(uri))
    key3 = ace.TokenSecret(b"k3", b"\5" * 16)
    token3 = ace.issue_token(device_key, ace.Claims({"/lamp": ["GET"]}, now + 60, "lamp-7", key3))
    grant3 = ace.grant_token(token3, key=key3).payload
    await third.login(grant3)
    watched = third.observe("/lamp")
    await until(watched, "dim")
    await app.revoke(ace.read_revoked(ace.write_revoked([ace.token_hash(token3)])))
    await fails(until(watched, "x"), "unprotected")
    await fails(use(await connect(uri)).login(grant3), "rejected")

    for bad in [("door", now + 60), ("lamp-7", now - 1)]:
        grant = ace.grant_token(ace.issue_token(device_key, ace.Claims({}, bad[1], bad[0], key)), key=key)
        await fails(use(await connect(uri)).login(grant.payload), "rejected")


def test_messages_with_an_authorization_server():
    request = ace.TokenRequest("lamp-7", {"/lamp": ["GET", "PUT"], "/door": ["GET"]})
    read = ace.read_token_request(ace.write_token_request(request))
    assert read.audience == "lamp-7"
    assert ace.common_rights(read.rights, {"/lamp": ["GET"], "/x": ["GET"]}) == {"/lamp": ["GET"]}
    assert ace.refuse_token("invalid_scope").code == "4.00"
    with pytest.raises(ValueError):
        ace.refuse_token("nonsense")


@scenario
async def test_directory(use):
    directory = ResourceDirectory(fresh=False)
    server = use(await directory.serve_udp(port=0))
    uri = f"coap://127.0.0.1:{server.port}"
    device, viewer = use(await connect(uri)), use(await connect(uri))
    links = viewer.observe("/rd-lookup/res?rt=light")
    await until(links, "")
    entry = use(Registration(device, "lamp1", '</light>;rt="light"', lifetime=60, parameters=["base=coap://192.0.2.1"]))
    await entry.ready()
    assert directory.size == 1
    assert "<coap://192.0.2.1/light>" in (await links.__anext__()).response.text()
    entry.set_links('</light>;rt="heat"')
    await until(links, "")
    assert "core.rd" in (await viewer.get("/.well-known/core")).text()
    assert (await viewer.post("/.well-known/rd?ep=x")).code == "4.04", "closed by default"
    short = await device.post("/rd?ep=short&lt=3600&base=coap://192.0.2.2", '</s>;rt="light"', content_format=40)
    assert short.code == "2.01"
    assert (await links.__anext__()).response.payload
    # This changes no link, but its new end counts.
    place = "/".join(v.decode() for n, v in short.options if n == 8)
    assert (await device.post(f"/{place}?lt=1")).code == "2.04"
    # The end of a registration reaches the observer.
    await until(links, "")


@scenario
async def test_directory_behind_keys(use):
    directory = ResourceDirectory()
    find = lambda kid: DeviceKeys(f"device-{kid[0]}", kid * 16)
    server = use(await RenewApp(directory, keys=find).serve_udp(port=0))
    uri = f"coap://127.0.0.1:{server.port}"
    one, two = [use(await connect(uri, keys=ClientKeys(n * 16, n, "renew"))) for n in (b"\1", b"\2")]
    lookup = two.observe("/rd-lookup/ep")
    await until(lookup, "")
    await use(Registration(one, "lamp1", "</a>", parameters=["base=coap://192.0.2.1"])).ready()
    assert "lamp1" in (await asyncio.wait_for(lookup.__anext__(), 5)).response.text()
    taken = await two.post("/rd?ep=lamp1&base=coap://192.0.2.9", "</b>", content_format=40)
    assert taken.code.startswith("4.")


@scenario
async def test_simple_registration(use):
    directory = ResourceDirectory(fresh=False, simple=True)
    server = use(await directory.serve_udp(port=0))
    app, loop = Lamp().app, asyncio.get_running_loop()
    done = loop.create_future()

    # A device has one socket for both roles, so here the request goes out by hand.
    class Device(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            code = decode(data)[1]
            if 0 < code < 32:
                loop.create_task(self.answer(data, addr))
            elif code:
                done.set_result(code)

        async def answer(self, data, addr):
            self.transport.sendto(await app.handle(data), addr)

    transport, _ = await loop.create_datagram_endpoint(Device, local_addr=("127.0.0.1", 0))
    use(transport)
    options = [(11, b".well-known"), (11, b"rd"), (15, b"ep=simple")]
    transport.sendto(encode(0, 2, 1, b"t", options, b""), ("127.0.0.1", server.port))
    assert await done == 0x44
    viewer = use(await connect(f"coap://127.0.0.1:{server.port}"))
    port = transport.get_extra_info("sockname")[1]
    assert f"coap://127.0.0.1:{port}/lamp" in (await viewer.get("/rd-lookup/res?ep=simple&rt=light")).text()


@scenario
async def test_proxy(use):
    lamp = Lamp()
    server = use(await lamp.app.serve_udp(port=0))
    origin = f"coap://127.0.0.1:{server.port}"
    permit = lambda _, address, port: address == "127.0.0.1" and port == server.port
    open_ = use(await serve_proxy(port=0, allow_internal=True, permit=permit))
    strict = use(await serve_proxy(port=0))
    a, b, c = [use(await connect(f"coap://127.0.0.1:{p.port}", proxy=True)) for p in (open_, open_, strict)]
    assert (await a.get(f"{origin}/lamp")).text() == "off"
    assert (await b.get(f"{origin}/lamp")).text() == "off"
    assert lamp.calls == 1, "the second answer is from the cache"
    assert (await a.get(f"{origin}/large")).payload == LARGE
    assert (await a.put(f"{origin}/large", LARGE)).code == "2.04"
    assert lamp.body == LARGE
    assert (await a.put(f"{origin}/lamp", "on")).code == "2.04"
    values = [x.observe(f"{origin}/lamp") for x in (a, b)]
    await asyncio.gather(*(until(v, "on") for v in values))
    lamp.value = "dim"
    await server.notify("/lamp")
    await asyncio.gather(*(until(v, "dim") for v in values))
    assert (await c.get(f"{origin}/lamp")).code == "4.03"
    assert (await c.get("coap://localhost/x")).code == "4.03", "also by name"
    assert (await a.get("coap://127.0.0.1:9/x")).code == "4.03", "permit says no"
    assert (await a.get("/x")).code == "4.04"
    assert (await a.get("http://127.0.0.1/x")).code == "5.05"

    async def cancelled(*_):
        raise asyncio.CancelledError

    broken = use(await serve_proxy(port=0, allow_internal=True, permit=cancelled))
    d = use(await connect(f"coap://127.0.0.1:{broken.port}", proxy=True))
    assert (await asyncio.wait_for(d.get(f"{origin}/lamp"), 3)).code == "5.00"
    with pytest.raises(ValueError, match="insecure"):
        await serve_proxy("0.0.0.0", 0)


@scenario
async def test_slow_names_of_one_client_do_not_take_all_threads(use):
    server = use(await Lamp().app.serve_udp(port=0))
    names, running, most, lock = [], 0, 0, threading.Lock()

    def lookup(name, port, *_, **__):
        nonlocal running, most
        with lock:
            names.append(name)
            running += 1
            most = max(most, running)
        time.sleep(0.2)
        with lock:
            running -= 1
        if name == "gone.example":
            raise socket.gaierror
        return [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("127.0.0.1", port))]

    proxy = use(await serve_proxy("::", 0, insecure=True, verify_addresses=False, allow_internal=True, timeout=0.7))
    # One client sends one request at a time, so these are 13 clients with one address, and another.
    clients = [use(await connect(f"coap://127.0.0.1:{proxy.port}", proxy=True)) for _ in range(13)]
    clients.append(use(await connect(f"coap://[::1]:{proxy.port}", proxy=True)))

    async def get(i, host):
        return (await clients[i].get(f"coap://{host}:{server.port}/lamp")).code

    with patch.object(socket, "getaddrinfo", lookup):
        slow = asyncio.gather(*(get(i, f"slow{i}.example") for i in range(12)))
        await asyncio.sleep(0.05)
        assert await get(12, "127.0.0.1") == "2.05", "an address needs no lookup"
        assert most == 2
        assert await get(13, "other.example") == "2.05"
        codes = await slow
        assert most == 3, "a different client does not wait"
        assert "2.05" in codes and "5.04" in codes, f"the last ones waited too long: {codes}"
        assert len(names) < 12, "and need no lookup after that"

        names.clear()
        assert await asyncio.gather(get(0, "same.example"), get(1, "same.example")) == ["2.05", "2.05"]
        assert await get(2, "same.example") == "2.05"
        assert names == ["same.example"], "one lookup for all"
        for _ in range(2):
            assert await get(0, "gone.example") == "5.02"
        assert len(names) == 3, "a failure is not stored"


@scenario
async def test_reverse_proxy(use):
    server = use(await Lamp().app.serve_udp(port=0))
    reverse = lambda r: f"coap://127.0.0.1:{server.port}" if r.segments[0] == "lamp" else None
    proxy = use(await serve_proxy(port=0, reverse=reverse))
    client = use(await connect(f"coap://127.0.0.1:{proxy.port}"))
    assert (await client.get("/lamp")).text() == "off"
    assert (await client.get("/who")).code == "4.04"


@scenario
async def test_dns_server_over_udp_with_false_answers(use):
    ids = set()

    class Upstream(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, q, addr):
            ids.add(q[:2])
            record = bytes.fromhex("c00c001c00010000012c0010000102030405060708090a0b0c0d0e0f")
            answer = q[:2] + b"\x81\x80" + q[4:6] + b"\0\1" + q[8:] + record
            self.transport.sendto(bytes([answer[0] ^ 1]) + answer[1:-1] + b"\xff", addr)
            self.transport.sendto(answer, addr)

    upstream, _ = await asyncio.get_running_loop().create_datagram_endpoint(Upstream, local_addr=("127.0.0.1", 0))
    use(upstream)
    app = App()
    app.route("FETCH", "/")(dns.handler(dns.udp_resolver("127.0.0.1", upstream.get_extra_info("sockname")[1], 1)))
    server = use(await app.serve_udp(port=0))
    client = use(await connect(f"coap://127.0.0.1:{server.port}"))
    for name in ("example.org", "example.net"):
        assert (await dns.ask(client, dns.query(name)))[-1] == 15
    assert len(ids) == 2, "a new random ID each time"


@scenario
async def test_an_error_of_the_network_does_not_stop_the_client(use):
    gone = await App().serve_udp(port=0)
    port = gone.port
    gone.close()
    await asyncio.sleep(0.02)
    client = use(await connect(f"coap://127.0.0.1:{port}"))
    work = asyncio.ensure_future(client.get("/lamp"))
    await asyncio.sleep(0.3)
    use(await Lamp().app.serve_udp(port=port))
    assert (await work).code == "2.05", "the repetition arrives"


@scenario
async def test_an_address_open_to_the_network_needs_encryption(use):
    with pytest.raises(ValueError, match="insecure"):
        await App().serve_udp("0.0.0.0", 0)
    use(await RenewApp(App(), keys=lambda _: None).serve_udp("0.0.0.0", 0))


def test_a_directory_in_a_function_says_that_it_cannot_work():
    reply = asyncio.run(ResourceDirectory().handle(encode(0, 1, 1, b"", [(11, b"rd-lookup"), (11, b"ep")], b"")))
    assert decode(reply)[1] == 0xA1
    assert Response._of((0xA1, [], b"")).code == "5.01"


@scenario
async def test_an_encrypted_server_forgets_observations_that_ended(use):
    from types import SimpleNamespace

    from coap_verified import _sealed
    from coap_verified._app import Sender

    now, open_ = [0.0], [0]

    class Fake(_sealed.SealedApp):
        async def _open(self, raw):
            open_[0] += 1

            def forget():
                open_[0] -= 1

            return _sealed.Opened(raw, "c1", lambda r: r, forget), None

    inside = App()
    inside.get("/s", obs=True)(lambda _: "s")
    app = Fake(inside)
    # The server ended each observation at once, and nobody calls notify.
    class Server:
        def observers(self):
            return []

    app._attach(Server())
    with patch.object(_sealed, "time", SimpleNamespace(monotonic=lambda: now[0])):
        for i in range(1000):
            now[0] += 1
            await app._dispatch((1, ["s"], [], [(6, b"")], b""), None, True, None, Sender("a", 1, i.to_bytes(2, "big")))
    assert open_[0] < 80


@scenario
async def test_a_message_to_each_observer_does_not_search_through_all(use):
    from coap_verified import _sealed
    from coap_verified._app import Observed, Sender

    class Fake(_sealed.SealedApp):
        async def _open(self, raw):
            return _sealed.Opened(raw, "c1", lambda r: r, lambda: None), None

    class Server:
        looks, sent, all = 0, 0, []

        def observers(self):
            self.looks += 1
            return self.all

        def send(self, to, response):
            self.sent += 1

    inside, server = App(), Server()
    inside.get("/s", obs=True)(lambda _: "s")
    app = Fake(inside)
    app._attach(server)
    for port in range(50):
        raw, sender = (1, ["s"], [], [(6, b"")], b""), Sender("a", port, b"t")
        await app._dispatch(raw, None, True, None, sender)
        server.all.append(Observed(raw, sender, None))
    (inner,) = inside._hosts
    for to in inner.observers():
        inner.send(to, (69, [], b"new"))
    assert (server.sent, server.looks) == (50, 1)


@pytest.mark.parametrize("kind", ["plain", "renew", "secure"])
def test_with_slow_handlers_the_newest_state_arrives_last(kind):
    @scenario
    async def run(use):
        state, waits, seen = ["old"], [], []
        app = App()

        @app.get("/t", obs=True)
        async def t(_):
            value = state[0]
            await asyncio.sleep(waits.pop(0) if waits else 0)
            return value

        keys = lambda *_: DeviceKeys("c1", SECRET)  # noqa: E731
        served = {
            "plain": lambda: app,
            "renew": lambda: RenewApp(app, keys=keys),
            "secure": lambda: SecureApp(app, keys=keys, store=MemoryStore()),
        }[kind]()
        numbers = {"plain": None, "renew": "renew", "secure": Numbers()}[kind]
        server = use(await served.serve_udp(port=0, verify_addresses=False))
        mine = ClientKeys(SECRET, b"c1", numbers) if numbers else None
        client = use(await connect(f"coap://127.0.0.1:{server.port}", keys=mine))
        await client.get("/t")

        async def look():
            async for n in client.observe("/t"):
                seen.append(n.response.text())

        async def last(want):
            for _ in range(200):
                if seen and seen[-1] == want:
                    break
                await asyncio.sleep(0.02)
            await asyncio.sleep(0.1)
            assert seen[-1] == want, seen

        # A change while the first answer is on its way.
        waits.append(0.2)
        task = asyncio.ensure_future(look())
        await asyncio.sleep(0.1)
        state[0] = "new"
        await server.notify("/t")
        await last("new")
        # Two changes, and the handler for the first one is slower.
        waits.append(0.3)
        state[0] = "1"
        first = asyncio.ensure_future(server.notify("/t"))
        await asyncio.sleep(0.05)
        state[0] = "2"
        await server.notify("/t")
        await first
        await last("2")
        task.cancel()

    run()


@scenario
async def test_one_observer_does_not_stop_or_delay_the_others(use):
    state, slow, broken = ["old"], [0.0], set()

    class Store(MemoryStore):
        def load(self, key):
            if key in broken:
                raise RuntimeError("no store")
            return super().load(key)

    app, store = App(), Store()

    @app.get("/t", obs=True)
    async def t(_):
        value = state[0]
        await asyncio.sleep(slow[0])
        return value

    served = SecureApp(app, keys=lambda kid, _=None: DeviceKeys(kid.decode(), SECRET), store=store)
    server = use(await served.serve_udp(port=0, verify_addresses=False))
    all_ = []
    for i in range(8):
        keys = ClientKeys(SECRET, b"c%d" % i, Numbers())
        client = use(await connect(f"coap://127.0.0.1:{server.port}", keys=keys))
        values = client.observe("/t")
        await until(values, "old")
        if i == 0:
            broken.update(store._rows)
        all_.append(values)
    state[0], slow[0] = "new", 0.3
    begin = time.monotonic()
    with pytest.raises(RuntimeError, match="no store"):
        await server.notify("/t")
    assert time.monotonic() - begin < 1.5
    for values in all_[1:]:
        await until(values, "new")


@scenario
async def test_two_observations_of_one_encrypted_device_get_a_change_at_the_same_time(use):
    state = ["old"]
    app = App()
    app.get("/t", obs=True)(lambda _: state[0])
    served = SecureApp(app, keys=lambda *_: DeviceKeys("c1", SECRET), store=MemoryStore())
    server = use(await served.serve_udp(port=0, verify_addresses=False))
    client = use(await connect(f"coap://127.0.0.1:{server.port}", keys=ClientKeys(SECRET, b"c1", Numbers())))
    both = [client.observe("/t"), client.observe("/t")]
    for values in both:
        await until(values, "old")
    for value in ["new", "newer", "newest"]:
        state[0] = value
        await server.notify("/t")
        for values in both:
            await until(values, value)


@scenario
async def test_an_observation_that_is_replaced_while_its_handler_runs_sends_nothing_with_the_old_keys(use):
    from coap_verified import _sealed
    from coap_verified._app import Observed, Sender

    class Fake(_sealed.SealedApp):
        async def _open(self, raw):
            over = []

            def seal(r):
                assert not over, "this request is over"
                return r

            return _sealed.Opened(raw, "c1", seal, lambda: over.append(1)), None

    inside, waits = App(), []

    @inside.get("/s", obs=True)
    async def s(_):
        if waits:
            await waits.pop().wait()
        return "s"

    app = Fake(inside)
    raw, sender = (1, ["s"], [], [(6, b"")], b""), Sender("a", 1, b"t")
    await app._dispatch(raw, None, True, None, sender)
    go = asyncio.Event()
    waits.append(go)
    late = asyncio.create_task(app._changed(Observed(raw, sender, None), ["s"]))
    await asyncio.sleep(0.01)
    await app._dispatch(raw, None, True, None, sender)
    go.set()
    assert await late is None


@scenario
async def test_a_store_that_fails_gives_an_answer_and_the_device_can_go_on_after_that(use):
    down = []

    class Store(MemoryStore):
        def load(self, key):
            if down:
                raise RuntimeError("no store")
            return super().load(key)

    app = App()
    app.get("/t")(lambda _: "x")

    @app.get("/cancelled")
    async def cancelled(_):
        raise asyncio.CancelledError

    served = SecureApp(app, keys=lambda *_: DeviceKeys("c1", SECRET), store=Store())
    server = use(await served.serve_udp(port=0, verify_addresses=False))
    client = use(await connect(f"coap://127.0.0.1:{server.port}", keys=ClientKeys(SECRET, b"c1", Numbers())))
    await client.get("/t")
    for path in "/t", "/cancelled":
        down[:] = [1] if path == "/t" else []
        # More than one device can have open at the same time.
        for _ in range(80):
            with pytest.raises(RequestError, match=r"unprotected.*5\.00"):
                await client.get(path)
    assert (await client.get("/t")).text() == "x"
