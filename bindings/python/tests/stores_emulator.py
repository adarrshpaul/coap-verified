"""The stores with the real client library of a cloud, against its emulator.

python stores_emulator.py aws|azure|gcp      (ports 8000, 10002 and 8080)
"""

import asyncio
import os
import sys
import uuid

from coap_verified import App, SecureApp
from coap_verified.stores import AzureTableStore, DynamoStore, FirestoreStore
from test_secure import KID, Device, find


def open_store(cloud):
    name = "t" + uuid.uuid4().hex[:12]
    if cloud == "aws":
        import boto3

        # The emulator accepts any text here.
        client = boto3.client(
            "dynamodb",
            endpoint_url="http://127.0.0.1:8000",
            region_name="us-east-1",
            aws_access_key_id="emulator",
            aws_secret_access_key="emulator",
        )
        client.create_table(
            TableName=name,
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            BillingMode="PAY_PER_REQUEST",
        )
        client.get_waiter("table_exists").wait(TableName=name)
        return DynamoStore(client, name)
    if cloud == "azure":
        from azure.data.tables import TableServiceClient

        # Microsoft publishes this account and key for its emulator.
        service = TableServiceClient.from_connection_string("UseDevelopmentStorage=true")
        return AzureTableStore(service.create_table(name))
    os.environ["FIRESTORE_EMULATOR_HOST"] = "127.0.0.1:8080"
    from google.auth.credentials import AnonymousCredentials
    from google.cloud import firestore

    client = firestore.Client(project="demo-coap", credentials=AnonymousCredentials())
    return FirestoreStore(client, name)


async def main(cloud):
    store = open_store(cloud)
    assert store.load("a") is None
    assert store.save("a", "1", None) is True
    assert store.save("a", "x", None) is False
    data, version = store.load("a")
    assert data == "1"
    assert store.save("a", "2", version) is True
    assert store.save("a", "x", version) is False
    assert store.load("a")[0] == "2"
    print("ok  a write with an old version is refused")

    runs = []

    async def handler(r):
        await asyncio.sleep(0.05)
        runs.append(r.payload)

    app = App()
    app.put("/lock")(handler)
    apps = [SecureApp(app, keys=find, store=store) for _ in range(3)]
    door = Device()
    for i in range(5):
        sent = door.make("lock", b"%d" % i)
        replies = await asyncio.gather(*(apps[n % 3].handle(sent[0]) for n in range(4)))
        assert len(set(replies)) == 1 and door.read(sent, replies[0])[0] == "2.04"
    assert runs == [b"0", b"1", b"2", b"3", b"4"]
    print("ok  four copies of a command run one time")

    sent = [door.make("lock", b"many") for _ in range(8)]
    replies = await asyncio.gather(*(apps[i % 3].handle(s[0]) for i, s in enumerate(sent)))
    assert [door.read(s, r)[0] for s, r in zip(sent, replies)] == ["2.04"] * 8
    print("ok  eight commands at the same time")

    runs.clear()
    body = os.urandom(3000)
    for i in range(6):
        sent = door.block("lock", body, i)
        assert door.read(sent, await apps[i % 3].handle(sent[0]))[0] == ("2.31" if i < 5 else "2.04")
    assert runs == [body]
    print("ok  an upload in blocks")

    await apps[0].revoke(KID)
    assert (await apps[1].handle(door.make("lock")[0]))[1] == 0x81
    print("ok  a removed device is refused")


asyncio.run(main(sys.argv[1]))
