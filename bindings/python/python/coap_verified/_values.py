"""Calls of the Rust core with plain values."""

from __future__ import annotations

import dataclasses
from typing import Any, Dict, List

from . import _core


class ContentError(ValueError):
    """Content from the network that is not valid. If a handler does not catch it, the client gets
    ``code``, for example 4.00 or 4.15, and not 5.00."""

    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.code = code


def _better(error: ValueError) -> ValueError:
    code = getattr(error, "code", None)
    return ContentError(str(error), code) if code else error


def call(name: str, *args: Any) -> Any:
    try:
        return _core.call(name, *args)
    except ValueError as e:
        raise _better(e) from None


class Handle:
    """One object of the Rust core."""

    def __init__(self, kind: str, *args: Any) -> None:
        try:
            self._handle = _core.Handle(kind, *args)
        except ValueError as e:
            raise _better(e) from None

    def call(self, name: str, *args: Any) -> Any:
        try:
            return self._handle.call(name, *args)
        except ValueError as e:
            raise _better(e) from None


def fields(o: Any) -> Dict[str, Any]:
    """The fields of a dataclass that have a value."""
    pairs = ((f.name, getattr(o, f.name)) for f in dataclasses.fields(o))
    return {k: fields(v) if dataclasses.is_dataclass(v) else v for k, v in pairs if v is not None}


def settings(**values: Any) -> Dict[str, Any]:
    return {k: v for k, v in values.items() if v is not None}


def request_of(raw: Any) -> Dict[str, Any]:
    """The form that the core wants for (method, path, query, options, payload)."""
    return {"method": raw[0], "options": raw[3], "payload": raw[4]}


def raw_request(r: Dict[str, Any]) -> Any:
    return r["method"], r["path"], r["query"], pairs(r["options"]), r["payload"]


def plain_of(raw: Any) -> Dict[str, Any]:
    """The form that the core wants for (code, options, payload)."""
    return {"code": raw[0], "options": raw[1], "payload": raw[2]}


def raw_response(r: Dict[str, Any]) -> Any:
    return r["code"], pairs(r["options"]), r["payload"]


def pairs(options: Any) -> List[Any]:
    return [(n, v) for n, v in options]
