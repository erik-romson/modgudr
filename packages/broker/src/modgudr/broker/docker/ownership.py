"""Which containers are a session's own, and the containers the broker finds by their labels.

A container is owned when its labels hold this broker's install id, the session's key and the
workload role. To the session, every other container does not exist.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass

from pydantic import BaseModel, TypeAdapter

from . import labels
from .daemon import Daemon, error_answer, parse_answer
from .identity import AgentSession
from .profiles import PROFILE_LABEL
from .refusal import Refusal


class _Config(BaseModel):
    Labels: dict[str, str] | None


class _Inspected(BaseModel):
    Id: str
    Config: _Config


class Port(BaseModel):
    """An entry of `Ports` in the daemon's list. Without `PublicPort` it is only exposed."""

    IP: str = ""
    PrivatePort: int
    PublicPort: int | None = None
    Type: str


class _ListedHostConfig(BaseModel):
    NetworkMode: str = ""


class Listed(BaseModel):
    """A container in the daemon's list, or a network or an image, which have no state, no ports
    and no network mode."""

    Id: str
    #: A network's name; a container's list entry has none.
    Name: str = ""
    Labels: dict[str, str] | None = None
    State: str = ""
    Ports: list[Port] | None = None
    HostConfig: _ListedHostConfig | None = None

    def label(self, key: str) -> str | None:
        return (self.Labels or {}).get(key)

    @property
    def network_mode(self) -> str:
        """A container's network mode: the name of the network a build's container runs on."""
        return "" if self.HostConfig is None else self.HostConfig.NetworkMode


_INSPECTED = TypeAdapter(_Inspected)
_LISTED = TypeAdapter(list[Listed])


@dataclass(frozen=True)
class OwnedContainer:
    id: str
    #: The name of the profile it was created with. "", which names none, without the label.
    profile: str
    #: Its name on the profile network, "" without the label.
    alias: str


def _carries(container_labels: Mapping[str, object] | None, wanted: Mapping[str, str]) -> bool:
    return container_labels is not None and all(
        container_labels.get(key) == value for key, value in wanted.items()
    )


def owns(
    install_id: str, session: AgentSession, container_labels: Mapping[str, object] | None
) -> bool:
    """Whether a container with these labels is one of the session's workloads."""
    return _carries(container_labels, labels.workload_labels(install_id, session))


async def owned_container(
    daemon: Daemon, install_id: str, session: AgentSession, ref: str
) -> OwnedContainer:
    """The session's container that `ref` (a name, an id or the start of one) means. Raises
    Refusal (404) when it means none of them, and DaemonError."""
    status, content = await daemon.ask("GET", f"/containers/{ref}/json")
    # 400 is the daemon's answer to the start of more than one id.
    if status not in (200, 400, 404):
        raise error_answer(status, content)
    if status == 200:
        found = parse_answer(_INSPECTED, content)
        found_labels = found.Config.Labels or {}
        if owns(install_id, session, found_labels):
            return OwnedContainer(
                found.Id, found_labels.get(PROFILE_LABEL, ""), found_labels.get(labels.ALIAS, "")
            )
    # The daemon's own text, so that another's container looks like no container.
    raise Refusal(404, "ownership", f"No such container: {ref}")


def label_filter(wanted: Mapping[str, str]) -> tuple[str, str]:
    """The query pair that makes the daemon list what carries all of these labels."""
    entries = [f"{key}={value}" for key, value in wanted.items()]
    return "filters", json.dumps({"label": entries})


async def labelled_containers(daemon: Daemon, wanted: Mapping[str, str]) -> list[Listed]:
    """The containers, in any state, that carry all of these labels. Raises DaemonError."""
    query = [("all", "1"), label_filter(wanted)]
    found = parse_answer(_LISTED, await daemon.call("GET", "/containers/json", query))
    return [container for container in found if _carries(container.Labels, wanted)]


async def labelled_networks(daemon: Daemon, wanted: Mapping[str, str]) -> list[Listed]:
    """The networks that carry all of these labels, with their ids and labels. Raises
    DaemonError."""
    content = await daemon.call("GET", "/networks", [label_filter(wanted)])
    found = parse_answer(_LISTED, content)
    return [network for network in found if _carries(network.Labels, wanted)]


async def labelled_images(daemon: Daemon, wanted: Mapping[str, str]) -> list[Listed]:
    """The images, the stages of a build too, that carry all of these labels. Raises
    DaemonError."""
    query = [("all", "1"), label_filter(wanted)]
    found = parse_answer(_LISTED, await daemon.call("GET", "/images/json", query))
    return [image for image in found if _carries(image.Labels, wanted)]


async def ingress_forwarders(
    daemon: Daemon, install_id: str, session: AgentSession
) -> dict[str, Listed]:
    """The session's ingress forwarders, by the alias of their workload. Raises DaemonError."""
    found = await labelled_containers(daemon, labels.ingress_labels(install_id, session))
    return {container.label(labels.ALIAS) or "": container for container in found}
