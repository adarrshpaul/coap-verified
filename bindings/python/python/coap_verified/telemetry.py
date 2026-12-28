"""Sends measurements to a cloud service in large calls. The records are the same as in the
TypeScript package."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import random
import time
import uuid
from typing import Any, Dict, List, Optional, Protocol, Sequence, Tuple
from urllib.parse import quote

from ._app import Request, Response

log = logging.getLogger("coap_verified")
Record = Dict[str, Any]


class TelemetrySink(Protocol):
    max_records: int
    max_bytes: int

    def send(self, records: List[Record]) -> Optional[Sequence[bool]]:
        """Runs in a thread. Raises if nothing was stored. Returns False for each lost record."""


class Telemetry:
    """Joins the measurements of many devices into large calls.

    ``app.post("/telemetry")(Telemetry(sink).handler)``. A device gets 2.04 only after the service
    stored its measurement, and 5.03 if that failed. ``id`` in a record is the same for each copy
    of a request with ``SecureApp``: use it to remove duplicates.

    It joins requests of one process: UDP or Cloud Run. A Lambda instance runs one at a time.
    """

    def __init__(
        self, sink: TelemetrySink, *, wait: float = 0.05, max_pending: int = 16 * 1024 * 1024, anonymous: bool = False
    ) -> None:
        self._sink = sink
        self._wait = wait
        self._max_pending = max_pending
        self._anonymous = anonymous
        self._waiting: List[Tuple[Record, int, "asyncio.Future[bool]"]] = []
        self._size = 0
        self._pending = 0
        self._timer: Optional[asyncio.TimerHandle] = None
        self._tasks: "set[asyncio.Task[None]]" = set()

    async def handler(self, request: Request) -> Response:
        if not request.identity and not self._anonymous:
            return Response(code="4.01")
        format = next((v for n, v in request.options if n == 12), None)
        record = {
            "id": request.id or str(uuid.uuid4()),
            "device": request.identity or "",
            "path": request.path,
            "time": int(time.time() * 1000),
            "format": None if format is None else int.from_bytes(format, "big"),
            "data": base64.b64encode(request.payload).decode(),
        }
        if await self.add(record):
            return Response(code="2.04")
        if len(json.dumps(record).encode()) > self._sink.max_bytes:
            # It never has a place, so the device must not send it again.
            return Response(code="4.13")
        # Different times, so that the devices do not all come back together.
        return Response(b"not stored", code="5.03", options=[(14, bytes([random.randint(5, 30)]))])

    async def add(self, record: Record) -> bool:
        """True if the service stored the record. Never raises."""
        size = len(json.dumps(record).encode())
        if size > self._sink.max_bytes or self._pending + size > self._max_pending:
            return False
        if self._size + size > self._sink.max_bytes:
            self._send()
        loop = asyncio.get_running_loop()
        done: "asyncio.Future[bool]" = loop.create_future()
        self._waiting.append((record, size, done))
        self._size += size
        self._pending += size
        if len(self._waiting) >= self._sink.max_records:
            self._send()
        elif self._timer is None:
            self._timer = loop.call_later(self._wait, self._send)
        return await done

    def _send(self) -> None:
        if self._timer:
            self._timer.cancel()
        self._timer = None
        batch, self._waiting, self._size = self._waiting, [], 0
        if batch:
            # The loop keeps only a weak reference to a task.
            task = asyncio.ensure_future(self._deliver(batch))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _deliver(self, batch: List[Tuple[Record, int, "asyncio.Future[bool]"]]) -> None:
        stored: Optional[Sequence[bool]]
        try:
            stored = await asyncio.to_thread(self._sink.send, [r for r, _, _ in batch])
        except (Exception, asyncio.CancelledError):
            # Nobody cancels this task: the error is from the service, and the devices wait for the answer.
            log.exception("telemetry not stored")
            stored = [False] * len(batch)
        for i, (_, size, done) in enumerate(batch):
            self._pending -= size
            if not done.done():
                done.set_result(stored is None or (i < len(stored) and stored[i] is True))


def _encode(record: Record) -> bytes:
    return json.dumps(record, separators=(",", ":")).encode()


class KinesisSink:
    """AWS Kinesis Data Streams: pass ``boto3.client("kinesis")``."""

    # The default limit of a stream for one record is 1 MiB. AWS describes no error of one record for that,
    # only one of the whole call. For a stream with a higher limit, you can set more.
    max_records, max_bytes = 500, 1_000_000

    def __init__(self, client: Any, stream_name: str) -> None:
        self._client, self._stream = client, stream_name

    def send(self, records: List[Record]) -> List[bool]:
        rows = [
            {"Data": _encode(r), "PartitionKey": quote(r["device"], safe="")[:256] or "unknown"} for r in records
        ]
        # Kinesis can store a part of a call and still answer 200.
        results = self._client.put_records(StreamName=self._stream, Records=rows)["Records"]
        return ["SequenceNumber" in r for r in results]


class IotCoreSink:
    """AWS IoT Core: one message for each measurement on ``<prefix>/<device>/<path>``. Pass
    ``boto3.client("iot-data")``."""

    max_records, max_bytes = 1, 128 * 1024

    def __init__(self, client: Any, prefix: str) -> None:
        self._client, self._prefix = client, prefix

    def send(self, records: List[Record]) -> None:
        for r in records:
            # A device must not write to the topics of others: "/", "+" and "#" are not in a name.
            parts = [quote(p, safe="") for p in [r["device"], *filter(None, r["path"].split("/"))]]
            self._client.publish(topic="/".join([self._prefix, *parts]), qos=1, payload=_encode(r))


class EventHubsSink:
    """Azure Event Hubs: pass an ``azure.eventhub.EventHubProducerClient``. All or nothing."""

    max_records, max_bytes = 1000, 500_000

    def __init__(self, producer: Any) -> None:
        self._producer = producer

    def send(self, records: List[Record]) -> None:
        from azure.eventhub import EventData

        self._producer.send_batch([EventData(_encode(r)) for r in records])


class PubSubSink:
    """Google Cloud Pub/Sub: pass a ``PublisherClient`` and the full name of the topic. Its library
    makes the batches. A BigQuery subscription writes the records into a table without code."""

    max_records, max_bytes = 1000, 5_000_000

    def __init__(self, publisher: Any, topic: str) -> None:
        self._publisher, self._topic = publisher, topic

    def send(self, records: List[Record]) -> List[bool]:
        futures = [self._publisher.publish(self._topic, _encode(r), device=r["device"], id=r["id"]) for r in records]
        stored, end = [], time.monotonic() + 30
        for f in futures:
            try:
                f.result(timeout=max(0, end - time.monotonic()))
                stored.append(True)
            except Exception:
                log.exception("Pub/Sub refused a message")
                stored.append(False)
        return stored
