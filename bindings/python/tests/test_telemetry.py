import asyncio
import concurrent.futures
import json
import threading
from unittest.mock import patch

from coap_verified import App, decode, encode
from coap_verified.telemetry import IotCoreSink, KinesisSink, PubSubSink, Telemetry


def record(i, data="AA=="):
    return {"id": str(i), "device": f"d{i}", "path": "/t", "time": 1, "format": None, "data": data}


class Sink:
    max_records, max_bytes = 10, 1_000_000

    def __init__(self, result=None):
        self.calls, self.result, self.go = [], result, threading.Event()

    def send(self, records):
        self.calls.append(records)
        assert self.go.wait(5)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def test_measurements_share_calls_and_wait_for_the_service():
    async def main():
        sink = Sink()
        t = Telemetry(sink, wait=0.01)
        tasks = [asyncio.create_task(t.add(record(i))) for i in range(25)]
        await asyncio.sleep(0.1)
        assert [len(c) for c in sink.calls] == [10, 10, 5]
        assert not any(x.done() for x in tasks)
        sink.go.set()
        assert all(await asyncio.gather(*tasks))

    asyncio.run(main())


def test_failures_and_limits():
    async def main():
        sink = Sink(RuntimeError("down"))
        sink.go.set()
        assert await asyncio.gather(*(Telemetry(sink, wait=0).add(record(i)) for i in range(3))) == [False] * 3
        # For example if somebody closed the client of the service.
        sink.result = concurrent.futures.CancelledError()
        assert not await asyncio.wait_for(Telemetry(sink, wait=0).add(record(1)), 2)
        sink.result, sink.max_bytes = None, 1000
        t = Telemetry(sink, wait=0, max_pending=3000)
        assert not await t.add(record(1, "x" * 1000))
        results = await asyncio.gather(*(t.add(record(i, "x" * 400)) for i in range(10)))
        assert 5 <= sum(results) < 10
        assert all(len(json.dumps(c)) < 1100 for c in sink.calls)
        assert await t.add(record(1))

    asyncio.run(main())


def test_the_sinks():
    class Kinesis:
        def put_records(self, StreamName, Records):
            return {"Records": [{"SequenceNumber": "1"} if i != 1 else {"ErrorCode": "x"} for i in range(len(Records))]}

    assert KinesisSink(Kinesis(), "s").send([record(i) for i in range(3)]) == [True, False, True]
    topics = []

    class Iot:
        def publish(self, topic, qos, payload):
            topics.append(topic)

    IotCoreSink(Iot(), "coap").send([{**record(1), "device": "../lamp/#", "path": "/a%2F/+/b"}])
    assert topics == ["coap/..%2Flamp%2F%23/a%252F/%2B/b"]

    class Publisher:
        def publish(self, topic, data, **attributes):
            class Future:
                def result(self, timeout):
                    if attributes["id"] == "1":
                        raise RuntimeError("no")

            return Future()

    assert PubSubSink(Publisher(), "t").send([record(0), record(1)]) == [True, False]


def test_one_large_measurement_does_not_make_the_call_for_all_others_fail():
    class Kinesis:
        def put_records(self, StreamName, Records):
            # As the documentation of AWS describes it: one record has no error of its own for its size.
            if any(len(r["Data"]) + len(r["PartitionKey"]) > 1024 * 1024 for r in Records):
                raise RuntimeError("InvalidArgumentException")
            return {"Records": [{"SequenceNumber": "1"} for _ in Records]}

    async def main():
        t = Telemetry(KinesisSink(Kinesis(), "s"), wait=0.001)
        assert await asyncio.gather(t.add(record(0)), t.add(record(1, "A" * 1024 * 1024))) == [True, False]
        # The device must not send it again and again.
        app = App()
        app.post("/t")(Telemetry(KinesisSink(Kinesis(), "s"), wait=0, anonymous=True).handler)
        assert decode(await app.handle(encode(0, 2, 1, b"", [(11, b"t")], bytes(900_000))))[1] == 0x8D

    asyncio.run(main())


def test_pubsub_waits_30_seconds_for_all_and_not_for_each():
    clock = [0.0]

    class Publisher:
        def publish(self, topic, data, **attributes):
            class Future:
                def result(self, timeout):
                    clock[0] += timeout
                    raise TimeoutError

            return Future()

    with patch("coap_verified.telemetry.time.monotonic", lambda: clock[0]):
        assert PubSubSink(Publisher(), "t").send([record(i) for i in range(5)]) == [False] * 5
    assert clock[0] <= 30


def test_the_handler():
    sink = Sink()
    sink.go.set()

    async def main():
        for options, code in (({}, "4.01"), ({"anonymous": True}, "2.04")):
            app = App()
            app.post("/t")(Telemetry(sink, wait=0, **options).handler)
            reply = await app.handle(encode(0, 2, 1, b"", [(11, b"t"), (12, b"\x32")], b"{}"))
            c = decode(reply)[1]
            assert f"{c >> 5}.{c & 31:02}" == code

    asyncio.run(main())
    sink.result = [False]
    app = App()
    app.post("/t")(Telemetry(sink, wait=0, anonymous=True).handler)
    _, c, _, _, options, _ = decode(asyncio.run(app.handle(encode(0, 2, 1, b"", [(11, b"t"), (12, b"\x32")], b"{}"))))
    assert c == 0xA3 and 5 <= dict(options)[14][0] <= 30
    sink.calls.pop()
    assert [(r["format"], r["data"]) for c in sink.calls for r in c] == [(50, "e30=")]
