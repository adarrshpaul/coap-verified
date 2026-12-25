"""Measurements (SenML, RFC 8428), and FETCH and PATCH for them (RFC 8790).

``content_format`` is that of the request, for example ``ContentFormat.SENML_CBOR``. In a handler,
a ``ContentError`` from here becomes the correct response: 4.00, 4.15 or 4.22.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Union

from ._values import call, fields

__all__ = ["Record", "Remove", "Selector", "fetch", "parse", "patch", "write", "write_fetch", "write_patch"]


@dataclass
class Record:
    """One measurement, with the full name and the full time."""

    name: str
    value: Union[float, str, bool, bytes, None] = None
    unit: Optional[str] = None
    time: Optional[float] = None
    """Seconds since 1970, or relative to now if it is below 2**28."""
    sum: Optional[float] = None
    update_time: Optional[float] = None
    more: Optional[Dict[str, Any]] = None
    """Fields that this library does not know."""


@dataclass
class Selector:
    """Which records a client wants."""

    name: str
    time: Optional[float] = None
    unit: Optional[str] = None


@dataclass
class Remove:
    """A change that removes the records of the selector."""

    selector: Selector


def _format(number: Optional[int]) -> int:
    return -1 if number is None else number


def _records(found: List[Dict[str, Any]]) -> List[Record]:
    return [Record(**r) for r in found]


def parse(data: bytes, content_format: Optional[int]) -> List[Record]:
    return _records(call("senml.parse", data, _format(content_format)))


def write(records: Sequence[Record], content_format: int) -> bytes:
    return call("senml.write", [fields(r) for r in records], content_format)


def fetch(records: Sequence[Record], body: bytes, content_format: Optional[int]) -> List[Record]:
    """The records that a FETCH request asks for. ``body`` is that of the request."""
    return _records(call("senml.fetch", [fields(r) for r in records], body, _format(content_format)))


def patch(records: Sequence[Record], body: bytes, content_format: Optional[int]) -> List[Record]:
    """The records after a PATCH or iPATCH request. It applies all changes, or raises."""
    return _records(call("senml.patch", [fields(r) for r in records], body, _format(content_format)))


def write_fetch(wanted: Sequence[Selector], content_format: int) -> bytes:
    """The body of a FETCH request. ``content_format``: 320 for JSON, 322 for CBOR."""
    return call("senml.write_fetch", [fields(s) for s in wanted], content_format)


def write_patch(changes: Sequence[Union[Record, Remove]], content_format: int) -> bytes:
    """The body of a PATCH or iPATCH request. ``content_format``: 320 for JSON, 322 for CBOR."""
    all_ = [{"remove": fields(c.selector)} if isinstance(c, Remove) else fields(c) for c in changes]
    return call("senml.write_patch", all_, content_format)
