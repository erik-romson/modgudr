"""Checks for the JSON bodies of requests, by a table of the keys a client may send.

Keys match by exact spelling, a key given twice is refused, and so is a key without a check. The
daemon gets a body built from the checked values, never the client's bytes: it matches keys
case-insensitively and takes the last of two equal keys, so the same bytes could mean something
else to it.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any, cast


class BodyError(Exception):
    """What is wrong with a value, with its path. Never holds the value of an `Env` entry."""


#: Checks a value that is not null, given its path and the context its table is used with. Returns
#: what is forwarded, None for nothing.
Check = Callable[[object, str, Any], object]


def empty(value: object, path: str, context: object) -> None:
    """Only `false`, `0`, `""`, `[]` or `{}`, which are the same as no value."""
    if value:
        raise BodyError(f"{path} is not allowed")


def string(value: object, path: str, context: object) -> str:
    if not isinstance(value, str):
        raise BodyError(f"{path}: expected a string")
    return value


def boolean(value: object, path: str, context: object) -> bool:
    if not isinstance(value, bool):
        raise BodyError(f"{path}: expected true or false")
    return value


def integer(value: object, path: str, context: object) -> int:
    if type(value) is not int:
        raise BodyError(f"{path}: expected an integer")
    return value


def natural(value: object, path: str, context: object) -> int:
    number = integer(value, path, context)
    if number < 0:
        raise BodyError(f"{path}: expected 0 or more")
    return number


def list_of(item: Check) -> Check:
    def check(value: object, path: str, context: object) -> list[object]:
        if not isinstance(value, list):
            raise BodyError(f"{path}: expected a list")
        items = cast("list[object]", value)
        return [item(entry, f"{path}[{index}]", context) for index, entry in enumerate(items)]

    return check


strings = list_of(string)


def one_of(*allowed: str) -> Check:
    def check(value: object, path: str, context: object) -> str:
        if value not in allowed:
            names = ", ".join(json.dumps(name) for name in allowed)
            raise BodyError(f"{path}: expected one of {names}")
        return cast("str", value)

    return check


def mapping(value: object, path: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise BodyError(f"{path}: expected an object")
    return cast("dict[str, object]", value)


def object_of(fields: Mapping[str, Check]) -> Check:
    """An object with only these keys. Every problem in it is reported."""

    def check(value: object, path: str, context: object) -> dict[str, object]:
        kept: dict[str, object] = {}
        problems: list[str] = []
        for key, entry in mapping(value, path).items():
            where = f"{path}.{key}" if path else key
            field = fields.get(key)
            if field is None:
                problems.append(f"{where} is not a known key")
            elif entry is not None:
                try:
                    checked = field(entry, where, context)
                except BodyError as exc:
                    problems.append(str(exc))
                else:
                    if checked is not None:
                        kept[key] = checked
        if problems:
            raise BodyError("; ".join(problems))
        return kept

    return check


def console_size(value: object, path: str, context: object) -> object:
    size = cast("list[object]", list_of(natural)(value, path, context))
    if len(size) != 2:
        raise BodyError(f"{path}: expected a height and a width")
    return size


def parse_object(body: bytes) -> dict[str, object]:
    """The body as an object. Raises ValueError, and RecursionError when it is nested too deeply."""
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        # The exception's own text shows bytes of the body.
        raise ValueError("it is not UTF-8") from None
    value: object = json.loads(
        text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant
    )
    if not isinstance(value, dict):
        raise ValueError("expected an object")
    return cast("dict[str, object]", value)


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _reject_constant(name: str) -> object:
    raise ValueError(f"{name} is not valid JSON")
