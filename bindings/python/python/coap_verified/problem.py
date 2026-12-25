"""Says what is wrong in a form that programs can read (RFC 9290)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Optional, Tuple, Union

from ._app import Response, _code
from ._values import call, fields

PROBLEM = 257
"""The Content-Format."""


@dataclass
class Text:
    text: str
    language: Optional[str] = None
    right_to_left: Optional[bool] = None


@dataclass
class Problem:
    title: Union[str, Text, None] = None
    detail: Union[str, Text, None] = None
    instance: Optional[str] = None
    """The address of this one occurrence."""
    response_code: Optional[str] = None
    """For example ``4.04``."""
    base_uri: Optional[str] = None
    base_language: Optional[str] = None
    base_right_to_left: Optional[bool] = None
    unprocessed_options: Optional[List[int]] = None
    """Numbers of critical options that the server does not know."""
    more: Optional[List[Tuple[Any, Any]]] = None
    """Your own entries."""


def parse(data: bytes) -> Problem:
    p = call("problem.parse", data)
    for key in ("title", "detail"):
        if isinstance(p.get(key), dict):
            p[key] = Text(**p[key])
    if "response_code" in p:
        p["response_code"] = f"{p['response_code'] >> 5}.{p['response_code'] & 31:02}"
    if "more" in p:
        p["more"] = [(k, v) for k, v in p["more"]]
    return Problem(**p)


def write(problem: Problem) -> bytes:
    plain = fields(problem)
    if problem.response_code is not None:
        plain["response_code"] = _code(problem.response_code)
    return call("problem.write", plain)


def response(code: str, problem: Problem) -> Response:
    """An error response with this problem."""
    return Response(write(problem), code, PROBLEM)
