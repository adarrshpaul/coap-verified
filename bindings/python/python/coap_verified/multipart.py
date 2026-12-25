"""One body with many parts (RFC 8710)."""

from __future__ import annotations

from typing import List, Optional, Sequence, Tuple

from ._values import call

MULTIPART = 62
"""The Content-Format."""

Part = Tuple[int, Optional[bytes]]
"""(Content-Format, body). None says that there is no such part, for example because the resource
has no value now."""


def parse(data: bytes) -> List[Part]:
    return [(n, body) for n, body in call("multipart.parse", data)]


def write(parts: Sequence[Part]) -> bytes:
    return call("multipart.write", list(parts))
