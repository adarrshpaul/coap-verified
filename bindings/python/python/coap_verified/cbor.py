"""CBOR (RFC 8949), with the strict rules of the Rust core: no key two times and no value of
endless length."""

from __future__ import annotations

from typing import Any

from ._core import Tag
from ._values import call

__all__ = ["Tag", "decode", "encode"]


def encode(value: Any) -> bytes:
    """``value``: None, bool, int, float, str, bytes, list, tuple, dict or :class:`Tag`."""
    return call("cbor.encode", value)


def decode(data: bytes) -> Any:
    """Raises ``ContentError`` if the data is not valid. A list as a key of a map is a tuple."""
    return call("cbor.decode", data)
