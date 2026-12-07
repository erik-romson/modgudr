"""What the broker keeps on the daemon for each agent session: its containers and networks."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from dataclasses import dataclass, field

from pydantic import BaseModel, TypeAdapter, ValidationError

from ..audit import AuditWriter
from . import labels
from .create import CreatePlan
from .daemon import Daemon, DaemonError
from .identity import AgentSession
from .profiles import PROFILE_LABEL
from .refusal import Refusal

#: The bridge gets no address on the daemon's host, so containers cannot reach the host through it.
ISOLATED = {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"}


class _Created(BaseModel):
    Id: str


class _Container(BaseModel):
    Id: str
    Labels: dict[str, str]


class _Network(BaseModel):
    Name: str


_CREATED = TypeAdapter(_Created)
_CONTAINERS = TypeAdapter(list[_Container])
_NETWORKS = TypeAdapter(list[_Network])


@dataclass
class _SessionState:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    #: The aliases of creates the daemon has not answered yet.
    in_flight: set[str] = field(default_factory=set[str])
    #: The ids of the containers created here.
    owned: set[str] = field(default_factory=set[str])


@dataclass(frozen=True)
class Slot:
    """An allowed create. It counts as one of the session's containers until it is released."""

    session: AgentSession
    plan: CreatePlan
    _state: _SessionState

    def release(self) -> None:
        self._state.in_flight.discard(self.plan.alias)

    def answered(self, status: int, content: bytes) -> None:
        """Take the daemon's answer to the create. Raises DaemonError when it is not usable."""
        self.release()
        if status == 201:
            self._state.owned.add(_parse(_CREATED, content).Id)


class Resources:
    def __init__(
        self, *, daemon: Daemon, audit: AuditWriter, install_id: str, max_containers: int
    ) -> None:
        self._daemon = daemon
        self._audit = audit
        self._install_id = install_id
        self._max_containers = max_containers
        #: By session key.
        self._sessions: dict[str, _SessionState] = {}

    def _state(self, session: AgentSession) -> _SessionState:
        return self._sessions.setdefault(session.key, _SessionState())

    async def reserve(self, session: AgentSession, plan: CreatePlan) -> Slot:
        """A slot for one more container. Raises Refusal when the session has its maximum, and
        DaemonError."""
        state = self._state(session)
        async with state.lock:
            # Taken before the daemon is asked: a create it answers meanwhile is in one of the two.
            taken = set(state.in_flight)
            owner = {
                labels.BROKER: self._install_id,
                labels.OWNER: session.key,
                labels.ROLE: labels.WORKLOAD,
            }
            query = [("all", "1"), _label_filter(owner)]
            content = await self._daemon.call("GET", "/containers/json", query)
            for container in _parse(_CONTAINERS, content):
                taken.add(container.Labels.get(labels.ALIAS, container.Id))
            if len(taken) >= self._max_containers:
                message = f"this session already has {len(taken)} containers; remove one first"
                raise Refusal(403, "max-containers", f"modgudr: {message}")
            state.in_flight.add(plan.alias)
            return Slot(session, plan, state)

    async def ensure_network(self, slot: Slot, audit_id: str) -> None:
        """Create the profile network unless it is there. Raises DaemonError."""
        session, profile = slot.session, slot.plan.profile_name
        name = labels.network_name(session, profile)
        async with self._state(session).lock:
            owner = {
                labels.BROKER: self._install_id,
                labels.OWNER: session.key,
                PROFILE_LABEL: profile,
            }
            content = await self._daemon.call("GET", "/networks", [_label_filter(owner)])
            if any(network.Name == name for network in _parse(_NETWORKS, content)):
                return
            body = {
                "Name": name,
                "Driver": "bridge",
                "Internal": True,
                "Options": ISOLATED,
                "Labels": labels.profile_labels(self._install_id, session, profile),
            }
            network_id: str | None = None
            try:
                content = await self._daemon.call("POST", "/networks/create", body=body, status=201)
                network_id = _parse(_CREATED, content).Id
            finally:
                await self._audit.event(
                    "docker.resource",
                    audit_id,
                    action="create",
                    kind="network",
                    id=network_id,
                    result="failed" if network_id is None else "ok",
                )


def _label_filter(wanted: Mapping[str, str]) -> tuple[str, str]:
    entries = [f"{key}={value}" for key, value in wanted.items()]
    return "filters", json.dumps({"label": entries})


def _parse[T](expected: TypeAdapter[T], content: bytes) -> T:
    try:
        return expected.validate_json(content)
    except ValidationError as exc:
        raise DaemonError("the Docker daemon's answer is not usable") from exc
