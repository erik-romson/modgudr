"""The containers that carry a profile's traffic: what the daemon gets to create each.

Egress: a profile has one exit, on its outside network only, and one door for each egress host.
The door holds the host's name on the profile network and relays to the exit, which looks the name
up and checks the address. One container cannot do both: Docker's DNS answers a name from the
aliases on the asking container's own networks first, so a door would find itself.

Ingress: a workload that publishes ports has one forwarder, on both networks. It publishes the
ports and relays to the workload.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from . import labels
from .create import CreatePlan
from .daemon import DaemonError, error_answer
from .forwarder import relay_command
from .model import Egress, Profile

#: The exit's first listen port. Each egress entry has one.
FIRST_LISTEN = 20000
MEMORY = 64 * 1024**2

#: The daemon's texts for a host port it cannot have: another container's, or another program's.
_IN_USE = re.compile(
    r"port is already allocated|address already in use|ports are not available", re.IGNORECASE
)
_BOUND = re.compile(r"\b(127\.0\.0\.1|0\.0\.0\.0):([1-9][0-9]*)")


class PortInUse(DaemonError):
    status = 409


@dataclass(frozen=True)
class Place:
    """The session's profile that forwarders belong to."""

    #: The image of every forwarder, by digest.
    image: str
    #: What everything of the profile carries.
    labels: Mapping[str, str]
    #: The names of the profile network and the outside network.
    inside: str
    outside: str


def _body(
    place: Place,
    command: Sequence[str],
    role: str,
    endpoints: Mapping[str, object],
    more_labels: Mapping[str, str] | None = None,
    **host_config: object,
) -> dict[str, object]:
    return {
        "Image": place.image,
        # The image's own would run in front of the command.
        "Entrypoint": [],
        "Cmd": command,
        "User": "65534",
        "Labels": {**place.labels, labels.ROLE: role, **(more_labels or {})},
        "HostConfig": {
            "NetworkMode": place.outside,
            "ReadonlyRootfs": True,
            "CapDrop": ["ALL"],
            "Memory": MEMORY,
            "MemorySwap": MEMORY,
            # A container on both networks would otherwise route packets a workload crafts (its
            # default capabilities include NET_RAW) out of the internal network.
            "Sysctls": {"net.ipv4.ip_forward": "0"},
            **host_config,
        },
        "NetworkingConfig": {"EndpointsConfig": endpoints},
    }


def egress_routes(profile: Profile) -> dict[int, Egress]:
    """The exit's listen ports, in the profile's order."""
    return dict(enumerate(profile.egress, FIRST_LISTEN))


def door_ports(routes: Mapping[int, Egress]) -> dict[str, dict[int, int]]:
    """The doors by host: each port of the host to the exit's listen port for it."""
    doors: dict[str, dict[int, int]] = {}
    for listen, entry in routes.items():
        doors.setdefault(entry.host, {})[entry.port] = listen
    return doors


def exit_body(place: Place, alias: str, command: Sequence[str]) -> dict[str, object]:
    """`alias` is the exit's name for the doors."""
    return _body(place, command, labels.EXIT, {place.outside: {"Aliases": [alias]}})


def door_body(
    place: Place, host: str, exit_alias: str, ports: Mapping[int, int]
) -> dict[str, object]:
    endpoints = {place.inside: {"Aliases": [host]}, place.outside: {}}
    return _body(place, relay_command(exit_alias, ports), labels.DOOR, endpoints)


def ingress_body(place: Place, plan: CreatePlan) -> dict[str, object]:
    """The forwarder that publishes the bindings of `plan`. An address the client names is one the
    profile allows; without one the profile's `publish` decides."""
    address = "0.0.0.0" if plan.profile.publish == "lan" else "127.0.0.1"
    ports = [int(key.removesuffix("/tcp")) for key in plan.ports]
    body = _body(
        place,
        relay_command(plan.alias, {port: port for port in ports}),
        labels.INGRESS,
        {place.inside: {}, place.outside: {}},
        {labels.ALIAS: plan.alias, labels.PORTS: json.dumps(plan.ports)},
        PortBindings={
            key: [{**binding, "HostIp": binding["HostIp"] or address} for binding in bindings]
            for key, bindings in plan.ports.items()
        },
    )
    return {**body, "ExposedPorts": {key: {} for key in plan.ports}}


def start_error(status: int, content: bytes) -> DaemonError:
    """The error for the daemon's refusal to start a forwarder. Only the start takes the ports."""
    error = error_answer(status, content)
    bound = _BOUND.search(str(error))
    if bound is None or not _IN_USE.search(str(error)):
        return error
    return PortInUse(f"port {bound[2]} is in use on {bound[1]}")
