"""OSCORE with several instances that share only a store."""

import asyncio
import json
import pathlib
import subprocess
import threading
from types import SimpleNamespace

import pytest

from coap_verified import App, DeviceKeys, SecureApp, _core, decode, encode
from coap_verified.stores import AzureTableStore, DynamoStore, FirestoreStore, MemoryStore

SECRET = bytes(range(1, 17))
KID = b"door"
OBSERVE, PATH, BLOCK2, BLOCK1 = 6, 11, 23, 27


class Device:
    def __init__(self, kid=KID, secret=SECRET):
        self.keys = _core.OscoreKeys(secret, b"", kid, b"\x53", None)
        self.id = 0

    def make(self, path, payload=b"", code=3, options=()):
        self.id += 1
        plain = encode(0, code, self.id, bytes([self.id % 256]), [(PATH, path.encode()), *options], payload)
        return self.keys.request(plain)

    def block(self, path, body, num, size=512):
        more = (num + 1) * size < len(body)
        value = num << 4 | more << 3 | size.bit_length() - 5
        option = (BLOCK1, value.to_bytes((value.bit_length() + 7) // 8, "big"))
        return self.make(path, body[num * size : (num + 1) * size], options=[option])

    def read(self, sent, reply):
        """Returns (code, options, payload)."""
        _, code, _, _, options, payload = decode(self.keys.response(sent[1], reply))
        return f"{code >> 5}.{code & 31:02}", options, payload


def find(kid, context):
    return DeviceKeys("front-door", SECRET) if kid == KID else None


def cluster(handler, store=None, count=3, **options):
    store = store or MemoryStore()

    def make(n):
        app = App()
        app.put("/lock")(lambda r: handler(r, n))
        app.get("/me")(lambda r: r.identity)
        return SecureApp(app, keys=find, store=store, **options)

    return [make(n) for n in range(count)]


class FakeDynamo:
    def __init__(self):
        self.rows = {}

    def get_item(self, TableName, Key, ConsistentRead):
        assert ConsistentRead is True
        row = self.rows.get(Key["id"]["S"])
        return {"Item": row} if row else {}

    def put_item(self, TableName, Item, ConditionExpression, ExpressionAttributeValues=None, **_):
        old = self.rows.get(Item["id"]["S"])
        first = ConditionExpression == "attribute_not_exists(id)"
        if (old is not None) if first else (not old or old["version"] != ExpressionAttributeValues[":old"]):
            error = RuntimeError("refused")
            error.response = {"Error": {"Code": "ConditionalCheckFailedException"}}
            raise error
        self.rows[Item["id"]["S"]] = Item


class BusyFirestore:
    """Refuses each second write as "aborted", as Firestore does if several clients write one document."""

    def __init__(self):
        self.rows, self.writes = {}, 0

    def collection(self, name):
        return _Doc(self, name)

    def write_option(self, last_update_time):
        return last_update_time


class _Doc:
    def __init__(self, db, name):
        self.db, self.name = db, name

    def document(self, key):
        return _Doc(self.db, key)

    def get(self):
        data, time = self.db.rows.get(self.name, (None, None))
        return SimpleNamespace(exists=data is not None, update_time=time, to_dict=lambda: data)

    def _write(self, data, time, error):
        self.db.writes += 1
        if self.db.writes % 2:
            raise exceptions().Aborted("Transaction lock timeout.")
        if self.db.rows.get(self.name, (None, None))[1] != time:
            raise error("refused")
        self.db.rows[self.name] = (data, self.db.writes)

    def create(self, data):
        self._write(data, None, exceptions().AlreadyExists)

    def update(self, data, option):
        self._write(data, option, exceptions().FailedPrecondition)


def exceptions():
    return pytest.importorskip("google.api_core.exceptions")


STORES = {
    "memory": MemoryStore,
    "dynamo": lambda: DynamoStore(FakeDynamo(), "t"),
    "firestore": lambda: exceptions() and FirestoreStore(BusyFirestore(), "t"),
}


@pytest.mark.parametrize("make", STORES.values(), ids=STORES)
def test_one_command_at_three_instances_runs_one_time(make):
    runs = []

    async def handler(r, n):
        await asyncio.sleep(0.01)
        runs.append((r.payload, r.id))
        return f"done {r.payload.decode()}"

    async def main():
        apps, door = cluster(handler, make()), Device()
        for i in range(5):
            sent = door.make("lock", b"%d" % i)
            replies = await asyncio.gather(*(apps[n].handle(sent[0]) for n in (0, 1, 2, 0)))
            replies.append(await apps[i % 3].handle(sent[0]))
            assert len(set(replies)) == 1
            assert door.read(sent, replies[0])[::2] == ("2.04", b"done %d" % i)

    asyncio.run(main())
    assert [p for p, _ in runs] == [b"0", b"1", b"2", b"3", b"4"]
    assert len({i for _, i in runs}) == 5


def test_a_lost_reply_of_the_store_does_not_lose_the_command():
    class Lossy(MemoryStore):
        writes = 0

        def save(self, *args):
            ok = super().save(*args)
            self.writes += 1
            if self.writes == 1:
                raise ConnectionError("reply lost")
            return ok

    runs = []

    async def main():
        app, door = cluster(lambda r, n: runs.append(1), Lossy(), 1)[0], Device()
        sent = door.make("lock")
        assert door.read(sent, await app.handle(sent[0]))[0] == "2.04"

    asyncio.run(main())
    assert runs == [1]


def test_unknown_removed_and_changed():
    runs = []

    async def main():
        apps, door = cluster(lambda r, n: runs.append(1)), Device()

        async def code(app, data):
            c = decode(await app.handle(data))[1]
            return f"{c >> 5}.{c & 31:02}"

        assert await code(apps[0], encode(0, 3, 1, b"", [(PATH, b"lock")], b"")) == "4.01"
        assert await code(apps[0], Device(b"other").make("lock")[0]) == "4.01"
        assert await code(apps[0], Device(secret=bytes(16)).make("lock")[0]) == "4.00"
        bad = bytearray(door.make("lock")[0])
        bad[-1] ^= 1
        assert await code(apps[0], bytes(bad)) == "4.00"
        me = door.make("me", code=1)
        assert door.read(me, await apps[1].handle(me[0]))[2] == b"front-door"
        await apps[0].revoke(KID)
        for app in apps:
            assert await code(app, door.make("lock")[0]) == "4.01"

    asyncio.run(main())
    assert runs == []
    assert "01020304" not in repr(find(KID, None)) and "\\x01" not in repr(find(KID, None))


def test_blocks_arrive_at_different_instances():
    got = []

    async def main():
        apps, door = cluster(lambda r, n: got.append(r.payload)), Device()
        body = bytes(i * 7 & 255 for i in range(5000))
        for i in range(10):
            sent = door.block("lock", body, i)
            a, b = await asyncio.gather(apps[i % 3].handle(sent[0]), apps[(i + 1) % 3].handle(sent[0]))
            assert a == b
            assert door.read(sent, a)[0] == ("2.31" if i < 9 else "2.04")
        assert got == [body]

    asyncio.run(main())


@pytest.mark.parametrize("held", [0, 1, 2])
@pytest.mark.parametrize("moment", [0, 1])
def test_a_held_block_of_an_old_upload_does_not_enter_the_next_one(held, moment):
    got = []

    async def main():
        apps, door = cluster(lambda r, n: got.append(r.payload)), Device()
        old, new = b"o" * 1500, b"n" * 1500

        async def send(sent, n):
            return door.read(sent, await apps[n % 3].handle(sent[0]))[0]

        for i in range(held):
            assert await send(door.block("lock", old, i), i) == "2.31"
        kept = door.block("lock", old, held)
        codes = []
        for i in range(3):
            codes.append(await send(door.block("lock", new, i), i))
            if i == moment:
                assert await send(kept, i + 1) == "4.08"
        assert codes == ["2.31", "2.31", "2.04"]
        assert got == [new]

    asyncio.run(main())


def test_large_answers_wait_in_the_store():
    runs = []

    async def main():
        store, door = MemoryStore(), Device()

        def make():
            app = App()
            app.post("/log")(lambda r: runs.append(1) or bytes(int(r.query["n"])))
            return SecureApp(app, keys=find, store=store)

        apps = [make(), make()]

        async def ask(size, num, i=0):
            options = [(15, b"n=%d" % size), (BLOCK2, (num << 4 | 5).to_bytes(1, "big"))]
            sent = door.make("log", code=2, options=options)
            return door.read(sent, await apps[i].handle(sent[0]))

        assert (await ask(1000, 1))[0] == "4.08" and not runs
        assert len((await ask(1000, 0))[2]) == 512
        assert len((await ask(1000, 1, 1))[2]) == 488 and len(runs) == 1
        # Requests for the next blocks do not use up the places.
        for num in range(8):
            await ask(7900, num)
        await ask(1000, 0)
        assert (await ask(7900, 8))[0] == "2.04" and len(runs) == 3

    asyncio.run(main())


def test_observe_from_any_instance():
    state = {"value": "off", "open": True}
    pushed = []

    def push(target, message):
        if state["open"]:
            pushed.append((target, message))
        return state["open"]

    async def main():
        store, door = MemoryStore(), Device()

        def make():
            app = App()
            app.get("/lamp", obs=True)(lambda r: state["value"])
            return SecureApp(app, keys=find, store=store, push=push)

        apps = [make() for _ in range(3)]
        sent = door.make("lamp", code=1, options=[(OBSERVE, b"")])
        _, code, _, _, options, payload = decode(sent[0])

        def read(message):
            return door.read(sent, encode(2, message[0], 1, b"", message[1], message[2]))

        first = read(await apps[0].answer((code, [], [], options, payload), "c1"))
        assert first[2] == b"off" and any(n == OBSERVE for n, _ in first[1])
        for i, value in enumerate(["on", "dim"]):
            state["value"] = value
            assert await apps[i + 1].notify(KID, "/lamp") == 1
            assert pushed[-1][0] == "c1" and read(pushed[-1][1])[2] == value.encode()
        await asyncio.gather(*(apps[i % 3].notify(KID, "/lamp") for i in range(9)))
        numbers = [next(v for n, v in m[1] if n == 9) for _, m in pushed]
        assert len(numbers) == len(set(numbers)) == 11
        state["open"] = False
        assert await apps[0].notify(KID, "/lamp") == 0
        state["open"] = True
        assert await apps[0].notify(KID, "/lamp") == 0

    asyncio.run(main())


def test_azure_never_writes_without_an_etag():
    pytest.importorskip("azure.core")
    for version in ("", "*", 1):
        with pytest.raises(ValueError):
            AzureTableStore(None).save("k", "{}", version)


NODE = pathlib.Path(__file__).with_name("other_language.mjs")


@pytest.mark.skipif(not (NODE.parents[2] / "typescript/dist/index.js").exists(), reason="build the TypeScript package first")
def test_typescript_and_python_share_a_device(tmp_path):
    """Each block goes to the other language, then each repetition, then a notification."""
    got, pushed = [], []
    node = subprocess.Popen(["node", str(NODE)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    lock = threading.Lock()

    def ask(**message):
        # The app reads the blocks in several threads.
        with lock:
            node.stdin.write(json.dumps(message) + "\n")
            node.stdin.flush()
            return json.loads(node.stdout.readline())

    class Bridge:
        """The store lives in the Node process."""

        def load(self, key):
            r = ask(op="load", key=key)["result"]
            return (r["data"], r["version"]) if r else None

        def save(self, key, data, version):
            return ask(op="save", key=key, data=data, version=version)["result"]

    async def main():
        app = App()
        app.put("/lock")(lambda r: got.append(r.payload))
        app.post("/log")(lambda r: "p" * 1000)
        app.get("/lamp é", obs=True)(lambda r: "from python")
        mine = SecureApp(app, keys=find, store=Bridge(), push=lambda t, m: pushed.append((t, m)) or True)
        door, body = Device(), bytes(i & 255 for i in range(2600))

        async def here(sent):
            return await mine.handle(sent[0])

        async def there(sent):
            return bytes.fromhex(ask(op="handle", data=sent[0].hex())["result"])

        for i in range(6):
            sent = door.block("lock", body, i)
            a, b = (here, there) if i % 2 else (there, here)
            reply = await a(sent)
            assert await b(sent) == reply, "a repetition at the other one gives the same bytes"
            assert door.read(sent, reply)[0] == ("2.31" if i < 5 else "2.04")
        assert got == [body]
        # One language runs the command, and the other one has the rest of the answer.
        for a, b, text in ((here, there, b"p"), (there, here, b"n")):
            first, second = (door.make("log", code=2, options=[(BLOCK2, bytes([n << 4 | 5]))]) for n in (0, 1))
            parts = [door.read(first, await a(first)), door.read(second, await b(second))]
            assert b"".join(p for _, _, p in parts) == text * 1000
        # TypeScript starts the observation, Python sends the notification.
        sent = door.make("lamp é", code=1, options=[(OBSERVE, b"")])
        ask(op="observe", data=sent[0].hex())
        assert await mine.notify(KID, "/lamp é") == 1
        target, m = pushed[0]
        assert target == "from-node"
        assert door.read(sent, encode(2, m[0], 1, b"", m[1], m[2]))[2] == b"from python"

    try:
        asyncio.run(main())
    finally:
        node.stdin.close()
        node.wait(10)
