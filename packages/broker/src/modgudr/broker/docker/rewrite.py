"""The ports in the answers about a session's containers.

A workload publishes nothing itself: its ingress forwarder does. The client still has to find the
ports on its own container, so they are copied there: the actual bindings from the daemon's list
entry of the forwarder, the requested ones from the forwarder's `modgudr.ports` label.
"""

from __future__ import annotations

import json

from pydantic import TypeAdapter

from . import labels
from .daemon import DaemonError
from .ownership import Listed, Port

_PORTS = TypeAdapter(list[Port] | None)


def _published(forwarder: Listed) -> list[Port]:
    """Empty while the forwarder does not run."""
    return [port for port in forwarder.Ports or () if port.PublicPort is not None]


def inspect_answer(content: bytes, forwarder: Listed) -> bytes:
    """The daemon's inspect answer with the ports of the container's forwarder. Raises
    DaemonError."""
    bindings: dict[str, list[dict[str, str]]] = {}
    for port in _published(forwarder):
        binding = {"HostIp": port.IP, "HostPort": str(port.PublicPort)}
        bindings.setdefault(f"{port.PrivatePort}/{port.Type}", []).append(binding)
    try:
        answer = json.loads(content)
        network = answer["NetworkSettings"]
        network["Ports"] = {**(network["Ports"] or {}), **bindings}
        answer["HostConfig"]["PortBindings"] = json.loads(forwarder.label(labels.PORTS) or "")
    except (ValueError, TypeError, KeyError, RecursionError) as exc:
        raise DaemonError("the Docker daemon's answer is not usable") from exc
    return json.dumps(answer, separators=(",", ":")).encode("ascii")


def list_ports(given: object, forwarder: Listed) -> list[dict[str, object]]:
    """The `Ports` of a container in the list, from the daemon's `given` and its forwarder. Raises
    ValidationError."""
    published = _published(forwarder)
    bound = {(port.PrivatePort, port.Type) for port in published}
    exposed = [
        port
        for port in _PORTS.validate_python(given) or ()
        if (port.PrivatePort, port.Type) not in bound
    ]
    return [port.model_dump(exclude_unset=True) for port in (*exposed, *published)]
