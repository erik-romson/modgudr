"""The endpoints of a session's containers and their exec instances: what a client may ask, and
what the daemon gets.

A client's reference is resolved to the full id of an owned container, and the list holds only
owned containers. An exec id has to be one that the session created. The daemon gets a body only
for an exec create and an exec start, built from the checked values.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import partial
from typing import Literal

from pydantic import TypeAdapter, ValidationError

from . import execs, labels, rewrite
from .daemon import Daemon, DaemonError
from .http import Request
from .identity import AgentSession
from .model import Profile
from .ownership import Listed, OwnedContainer, ingress_forwarders, owned_container, owns
from .refusal import Refusal

RULE = "query"
LIST = "/containers/json"

Query = tuple[tuple[str, str], ...]
Family = Literal["containers", "exec"]


@dataclass(frozen=True)
class _Endpoint:
    #: The query keys a client may send.
    keys: frozenset[str]
    #: The answer can last as long as the container runs.
    streams: bool = False
    #: The connection can become a raw stream, so what follows the request is never read as one.
    hijacks: bool = False


_LIST = _Endpoint(frozenset({"all", "limit", "size", "filters"}))

#: By method and what follows the reference in the path.
_CONTAINER = {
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
    ("POST", "attach"): _Endpoint(
        frozenset({"stream", "stdin", "stdout", "stderr", "logs", "detachKeys"}), hijacks=True
    ),
    ("POST", "exec"): _Endpoint(frozenset()),
}

#: The same for an exec id.
_EXEC = {
    ("POST", "start"): _Endpoint(frozenset(), hijacks=True),
    ("GET", "json"): _Endpoint(frozenset()),
    ("POST", "resize"): _Endpoint(frozenset({"h", "w"})),
}

_PATH = re.compile(r"/(containers|exec)/([a-zA-Z0-9][a-zA-Z0-9_.-]*)(?:/([a-z]+))?")

#: The values of a query flag that surely mean "off" to the daemon.
_OFF = frozenset({"", "0", "false"})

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
    family: Family
    action: str
    #: The client's reference to a container, or an exec id. None for the list.
    ref: str | None
    endpoint: _Endpoint


@dataclass(frozen=True)
class Allowed:
    """What the daemon gets for an allowed request."""

    path: str
    query: Query
    streams: bool = False
    #: A `101` turns the connection into a raw stream.
    hijacks: bool = False
    #: Sent as JSON. None for no body.
    body: Mapping[str, object] | None = None
    #: What the decision record says besides the request.
    audit: Mapping[str, object] = field(default_factory=dict[str, object])
    #: Makes the client's answer from the body of the daemon's 200 or 201.
    rewrite: Callable[[bytes], bytes] | None = None
    #: The broker's own headers. They can hold a credential.
    headers: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    #: The workload that a start is for: its forwarders have to run first.
    starts: OwnedContainer | None = None
    #: The workload that a 204 removes: its ingress forwarder goes with it.
    removes: OwnedContainer | None = None
    #: The ids of the images that an image removal takes, oldest first. The answer is that of the
    #: first that the daemon does not remove, or of the last, which is `path`.
    images: tuple[str, ...] = ()

    @property
    def last(self) -> bool:
        """Whether the connection closes after the answer."""
        return self.streams or self.hijacks


def route(method: str, path: str) -> Route | None:
    """The endpoint of this module that a request is for, if any."""
    if (method, path) == ("GET", LIST):
        return Route(method, "containers", "", None, _LIST)
    match = _PATH.fullmatch(path)
    if match is None:
        return None
    family: Family = "exec" if match[1] == "exec" else "containers"
    action = match[3] or ""
    endpoint = (_EXEC if family == "exec" else _CONTAINER).get((method, action))
    return None if endpoint is None else Route(method, family, action, match[2], endpoint)


async def allow(
    found: Route,
    request: Request,
    body: bytes,
    *,
    daemon: Daemon,
    known: execs.Execs,
    install_id: str,
    session: AgentSession,
    profiles: Mapping[str, Profile],
) -> Allowed:
    """Check a request of a route. Raises Refusal and DaemonError."""
    query = request.query
    _check_query(found, query)
    if found.ref is None:
        filters = _owned_filters(query, install_id, session)
        forwarders = await ingress_forwarders(daemon, install_id, session)
        only_owned = partial(
            _only_owned, install_id=install_id, session=session, forwarders=forwarders
        )
        return Allowed(LIST, filters, rewrite=only_owned)
    if found.family == "exec":
        known.check(session, found.ref)
        path = f"/exec/{found.ref}/{found.action}"
        start = found.action == "start"
        return _exec_start(path, request, body) if start else Allowed(path, query)
    container = await owned_container(daemon, install_id, session, found.ref)
    path = f"/containers/{container.id}"
    if found.action:
        path += f"/{found.action}"
    if found.method == "DELETE":
        # The anonymous volumes go with the container.
        query = (*(pair for pair in query if pair[0] != "v"), ("v", "1"))
        return Allowed(path, query, removes=container)
    if found.action == "start":
        return Allowed(path, query, starts=container)
    if found.action == "json":
        forwarder = (await ingress_forwarders(daemon, install_id, session)).get(container.alias)
        if forwarder is None:
            return Allowed(path, query)
        return Allowed(path, query, rewrite=partial(rewrite.inspect_answer, forwarder=forwarder))
    if found.action == "exec":
        _check_unsealed(container, profiles, "exec")
        checked = execs.check_create(body)
        return Allowed(
            path,
            query,
            body=checked,
            audit=execs.audit_fields(checked),
            rewrite=partial(known.remember, session=session, container=container.id),
        )
    if found.action == "attach":
        if dict(query).get("stdin", "") not in _OFF:
            _check_unsealed(container, profiles, "attach with stdin")
        _check_upgrade(request)
    return Allowed(path, query, found.endpoint.streams, found.endpoint.hijacks)


def _exec_start(path: str, request: Request, body: bytes) -> Allowed:
    """An exec start. Detached, it is a request like any other."""
    checked = execs.check_start(body)
    attached = not checked.get("Detach")
    if attached:
        _check_upgrade(request)
    return Allowed(path, (), hijacks=attached, body=checked)


def _check_upgrade(request: Request) -> None:
    if not request.upgrades:
        message = "modgudr: this needs the headers `Connection: Upgrade` and `Upgrade: tcp`"
        raise Refusal(400, "upgrade", message)


def _check_unsealed(container: OwnedContainer, profiles: Mapping[str, Profile], what: str) -> None:
    """Nothing but the image's own process gets into a sealed container. The profile counts as it
    is now; without it nothing says that the container is not sealed."""
    profile = profiles.get(container.profile)
    if profile is None:
        reason = f"the container's profile {container.profile!r} no longer applies"
        raise Refusal(403, "sealed", f"modgudr: {what} is not allowed: {reason}")
    if profile.sealed:
        raise Refusal(403, "sealed", f"modgudr: {what} is not allowed in a sealed profile")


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


def _only_owned(
    content: bytes, *, install_id: str, session: AgentSession, forwarders: Mapping[str, Listed]
) -> bytes:
    """The daemon's list without what is not the session's, and with the ports of `forwarders`."""
    owned: list[dict[str, object]] = []
    try:
        for item in _ITEMS.validate_json(content):
            item_labels = _LABELS.validate_python(item.get("Labels")) or {}
            if not owns(install_id, session, item_labels):
                continue
            forwarder = forwarders.get(str(item_labels.get(labels.ALIAS)))
            if forwarder is not None:
                item["Ports"] = rewrite.list_ports(item.get("Ports"), forwarder)
            owned.append(item)
    except ValidationError as exc:
        raise DaemonError("the Docker daemon's answer is not usable") from exc
    return json.dumps(owned, separators=(",", ":")).encode("ascii")
