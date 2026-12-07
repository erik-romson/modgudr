"""The endpoints of a session's containers: what a client may ask, and what the daemon gets.

A client's reference is resolved to the full id of an owned container, and the list holds only
owned containers. None of these endpoints takes a body, so the daemon gets none.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial

from pydantic import TypeAdapter, ValidationError

from . import labels
from .daemon import Daemon, DaemonError
from .identity import AgentSession
from .ownership import owned_id, owns
from .refusal import Refusal

RULE = "query"
LIST = "/containers/json"

Query = tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class _Endpoint:
    #: The query keys a client may send.
    keys: frozenset[str]
    #: The answer can last as long as the container runs.
    streams: bool = False


_LIST = _Endpoint(frozenset({"all", "limit", "size", "filters"}))

#: By method and what follows the reference in the path.
_ENDPOINTS = {
    ("POST", "start"): _Endpoint(frozenset()),
    ("POST", "stop"): _Endpoint(frozenset({"signal", "t"})),
    ("POST", "kill"): _Endpoint(frozenset({"signal"})),
    ("POST", "wait"): _Endpoint(frozenset({"condition"}), streams=True),
    ("POST", "resize"): _Endpoint(frozenset({"h", "w"})),
    ("DELETE", ""): _Endpoint(frozenset({"force", "v"})),
    ("GET", "json"): _Endpoint(frozenset({"size"})),
    ("GET", "logs"): _Endpoint(
        frozenset(
            {"follow", "stdout", "stderr", "since", "until", "timestamps", "tail", "details"}
        ),
        streams=True,
    ),
}

_PATH = re.compile(r"/containers/([a-zA-Z0-9][a-zA-Z0-9_.-]*)(?:/([a-z]+))?")

_SIGNALS = {
    "SIGHUP": 1,
    "SIGINT": 2,
    "SIGQUIT": 3,
    "SIGKILL": 9,
    "SIGTERM": 15,
    "SIGUSR1": 10,
    "SIGUSR2": 12,
}

#: The only values these query keys may have, by action.
_VALUES = {
    ("kill", "signal"): frozenset(_SIGNALS) | {str(number) for number in _SIGNALS.values()},
    ("wait", "condition"): frozenset({"not-running", "next-exit", "removed"}),
}

#: These make the daemon look up any container by name, and so tell whether it exists.
_REFUSED_FILTERS = ("before", "since")

#: Both forms of the daemon's `filters`: names to a list of values, or to the values as keys.
_FILTERS = TypeAdapter(dict[str, list[str] | dict[str, bool]])
_ITEMS = TypeAdapter(list[dict[str, object]])
_LABELS = TypeAdapter(dict[str, object] | None)


@dataclass(frozen=True)
class Route:
    method: str
    action: str
    #: The client's reference to a container. None for the list.
    ref: str | None
    endpoint: _Endpoint


@dataclass(frozen=True)
class Allowed:
    """What the daemon gets for an allowed request."""

    path: str
    query: Query
    streams: bool = False
    #: Makes the client's answer from the body of the daemon's 200.
    rewrite: Callable[[bytes], bytes] | None = None


def route(method: str, path: str) -> Route | None:
    """The endpoint of this module that a request is for, if any."""
    if (method, path) == ("GET", LIST):
        return Route(method, "", None, _LIST)
    match = _PATH.fullmatch(path)
    if match is None:
        return None
    action = match[2] or ""
    endpoint = _ENDPOINTS.get((method, action))
    return None if endpoint is None else Route(method, action, match[1], endpoint)


async def allow(
    found: Route, query: Query, *, daemon: Daemon, install_id: str, session: AgentSession
) -> Allowed:
    """Check a request of a route. Raises Refusal and DaemonError."""
    _check_query(found, query)
    if found.ref is None:
        rewrite = partial(_only_owned, install_id=install_id, session=session)
        return Allowed(LIST, _owned_filters(query, install_id, session), rewrite=rewrite)
    container = await owned_id(daemon, install_id, session, found.ref)
    path = f"/containers/{container}"
    if found.action:
        path += f"/{found.action}"
    if found.method == "DELETE":
        # The anonymous volumes go with the container.
        query = (*(pair for pair in query if pair[0] != "v"), ("v", "1"))
    return Allowed(path, query, found.endpoint.streams)


def _check_query(found: Route, query: Query) -> None:
    seen: set[str] = set()
    for key, value in query:
        if key not in found.endpoint.keys:
            raise Refusal(403, RULE, f"modgudr: the query key {key!r} is not allowed")
        if key in seen:
            raise Refusal(400, RULE, f"modgudr: the query key {key!r} is given twice")
        seen.add(key)
        values = _VALUES.get((found.action, key))
        if values is not None and value not in values:
            allowed = ", ".join(sorted(values))
            raise Refusal(400, RULE, f"modgudr: {key}: expected one of {allowed}")


def _owned_filters(query: Query, install_id: str, session: AgentSession) -> Query:
    """The list's query, with filters that also ask for the session's labels. The daemon returns
    what has every label of the filter."""
    given = dict(query).get("filters", "{}")
    try:
        parsed = _FILTERS.validate_json(given, strict=True)
    except ValidationError:
        message = "modgudr: filters: expected a JSON object of names and their values"
        raise Refusal(400, RULE, message) from None
    for name in _REFUSED_FILTERS:
        if name in parsed:
            raise Refusal(403, RULE, f"modgudr: the filter {name!r} is not allowed")
    filters = {name: dict.fromkeys(values, True) for name, values in parsed.items()}
    wanted = labels.workload_labels(install_id, session)
    filters.setdefault("label", {}).update({f"{k}={v}": True for k, v in wanted.items()})
    others = (pair for pair in query if pair[0] != "filters")
    return (*others, ("filters", json.dumps(filters)))


def _only_owned(content: bytes, *, install_id: str, session: AgentSession) -> bytes:
    """The daemon's list without what is not the session's."""
    try:
        owned = [
            item
            for item in _ITEMS.validate_json(content)
            if owns(install_id, session, _LABELS.validate_python(item.get("Labels")))
        ]
    except ValidationError as exc:
        raise DaemonError("the Docker daemon's answer is not usable") from exc
    return json.dumps(owned, separators=(",", ":")).encode("ascii")
