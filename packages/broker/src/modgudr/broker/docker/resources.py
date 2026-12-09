"""What the broker keeps on the daemon for each agent session: its containers, its networks and the
forwarders between them."""

from __future__ import annotations

import asyncio
import contextlib
import secrets
from collections.abc import AsyncGenerator, Collection, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from enum import Enum
from ipaddress import IPv4Network, IPv6Network

from pydantic import BaseModel, TypeAdapter

from ..audit import AuditWriter
from . import labels
from .addresses import exit_lists
from .create import CreatePlan
from .credentials import RegistryCredentials
from .daemon import Daemon, DaemonError, error_answer, parse_answer
from .forwarder import exit_command
from .forwarders import (
    Place,
    door_body,
    door_ports,
    egress_routes,
    exit_body,
    ingress_body,
    start_error,
)
from .identity import AgentSession
from .model import DockerCeiling, Profile
from .ownership import (
    Listed,
    OwnedContainer,
    ingress_forwarders,
    label_filter,
    labelled_containers,
)
from .pulls import ensure_image
from .refusal import Refusal

#: The bridge gets no address on the daemon's host, so containers cannot reach the host through it.
ISOLATED = {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"}
#: The kind of a network in the audit. A container's kind is its role.
NETWORK = "network"
#: The kind of a built image in the audit.
IMAGE = "image"
#: The kind of a container that a broken build left: it has no role.
BUILD = "build"


class ImageRemoval(Enum):
    """What came of the removal of an image."""

    REMOVED = "removed"
    #: The daemon keeps it (409): a container or a child image uses it. That is no failure.
    USED = "used"
    FAILED = "failed"


class _Created(BaseModel):
    Id: str


class _Subnet(BaseModel):
    Subnet: IPv4Network | IPv6Network


class _Ipam(BaseModel):
    Config: list[_Subnet] | None


class _Network(BaseModel):
    Name: str
    IPAM: _Ipam


class _ExitConfig(BaseModel):
    Image: str
    Cmd: list[str] | None


class _Exit(BaseModel):
    Config: _ExitConfig


_CREATED = TypeAdapter(_Created)
_NETWORKS = TypeAdapter(list[_Network])
_EXIT = TypeAdapter(_Exit)


@dataclass
class _SessionState:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    #: The aliases of creates the daemon has not answered yet.
    in_flight: set[str] = field(default_factory=set[str])
    #: The ids of the containers created here.
    owned: set[str] = field(default_factory=set[str])


@dataclass(frozen=True)
class Resource:
    """A container or network the broker made."""

    #: A forwarder's role, or NETWORK.
    kind: str
    id: str


@dataclass
class Slot:
    """An allowed create. It counts as one of the session's containers until it is released."""

    session: AgentSession
    plan: CreatePlan
    _state: _SessionState
    #: The ingress forwarder, until the daemon has the container it is for.
    ingress: Resource | None = None

    def release(self) -> None:
        self._state.in_flight.discard(self.plan.alias)

    def created(self, container_id: str) -> None:
        """The daemon has the container."""
        self.ingress = None
        self._state.owned.add(container_id)
        self.release()


@dataclass(frozen=True)
class _Work:
    """What one create or build does on the daemon."""

    session: AgentSession
    #: The profile's name.
    name: str
    profile: Profile
    #: Whether the container publishes ports. A build does not.
    ports: bool
    place: Place
    audit_id: str
    #: What it made so far, in order.
    made: list[Resource] = field(default_factory=list[Resource])


class Resources:
    def __init__(
        self,
        *,
        daemon: Daemon,
        audit: AuditWriter,
        install_id: str,
        ceiling: DockerCeiling,
        target_hosts: Collection[str],
        credentials: RegistryCredentials,
        exit_hosts: Mapping[str, Sequence[str]] | None,
    ) -> None:
        """`exit_hosts` is for tests: the `hosts` of every exit."""
        self._daemon = daemon
        self._audit = audit
        self._install_id = install_id
        self._ceiling = ceiling
        self._target_hosts = target_hosts
        self._credentials = credentials
        self._exit_hosts = exit_hosts
        #: By session key.
        self._sessions: dict[str, _SessionState] = {}

    def _state(self, key: str) -> _SessionState:
        return self._sessions.setdefault(key, _SessionState())

    # --- for the cleanup --------------------------------------------------------------------

    @asynccontextmanager
    async def held(self, key: str) -> AsyncGenerator[set[str]]:
        """Keep the creates of the session with this key from making anything. Yields the aliases
        of those the daemon has not answered yet."""
        state = self._state(key)
        async with state.lock:
            # A create answered from here on is in this set or in the daemon's list.
            yield set(state.in_flight)

    async def remove(self, resource: Resource, audit_id: str) -> bool:
        """Remove a container or a network. False when it is still there."""
        try:
            await self._remove(resource, audit_id)
        except DaemonError:
            return False
        return True

    async def remove_image(self, image_id: str, audit_id: str) -> ImageRemoval:
        """Remove an image by its id, never by force. Its parents stay, as they are the cache of
        the session's next builds."""
        status: int | None = None
        with contextlib.suppress(DaemonError):
            status, _ = await self._daemon.ask("DELETE", f"/images/{image_id}", [("noprune", "1")])
        if status == 409:
            return ImageRemoval.USED
        # 404: it is gone already.
        removed = status in (200, 404)
        await self._record("remove", IMAGE, image_id, audit_id, ok=removed)
        return ImageRemoval.REMOVED if removed else ImageRemoval.FAILED

    def forget(self, key: str) -> None:
        """The session with this key has ended and nothing of it is left."""
        self._sessions.pop(key, None)

    # --- the slots --------------------------------------------------------------------------

    async def reserve(self, session: AgentSession, plan: CreatePlan) -> Slot:
        """A slot for one more container. Raises Refusal when the session has its maximum, and
        DaemonError."""
        state = self._state(session.key)
        async with state.lock:
            # Taken before the daemon is asked: a create it answers meanwhile is in one of the two.
            taken = set(state.in_flight)
            owner = labels.workload_labels(self._install_id, session)
            for container in await labelled_containers(self._daemon, owner):
                taken.add(container.label(labels.ALIAS) or container.Id)
            if len(taken) >= self._ceiling.maxContainers:
                message = f"this session already has {len(taken)} containers; remove one first"
                raise Refusal(403, "max-containers", f"modgudr: {message}")
            state.in_flight.add(plan.alias)
            return Slot(session, plan, state)

    async def answered(self, slot: Slot, status: int, content: bytes, audit_id: str) -> None:
        """Take the daemon's answer to the create. Raises DaemonError when it is not usable."""
        if status == 201:
            slot.created(parse_answer(_CREATED, content).Id)
        else:
            await self.give_up(slot, audit_id)

    async def give_up(self, slot: Slot, audit_id: str) -> None:
        """The create failed: it no longer counts, and its ingress forwarder goes."""
        slot.release()
        ingress, slot.ingress = slot.ingress, None
        if ingress is not None:
            await self._discard(ingress, audit_id)

    # --- what a container needs -------------------------------------------------------------

    async def prepare(self, slot: Slot, audit_id: str) -> None:
        """Make what the slot's container needs and is not there: the networks, the profile's exit
        and doors, and the container's ingress forwarder. Raises DaemonError, and has then removed
        what it made."""
        session, plan = slot.session, slot.plan
        work = self._work(session, plan.profile_name, plan.profile, bool(plan.ports), audit_id)
        # Until the lock is free, no other create can use what a failure removes.
        async with self._state(session.key).lock:
            try:
                await self._ensure_profile(work)
                if plan.ports:
                    await self._ensure_image()
                    body = ingress_body(work.place, plan)
                    slot.ingress = await self._create_forwarder(work, labels.INGRESS, body)
            except BaseException:
                slot.ingress = None
                await self._undo(work)
                raise

    async def prepare_profile(
        self, session: AgentSession, name: str, profile: Profile, audit_id: str
    ) -> None:
        """Make the profile's networks, exit and doors where they are not, for a build. It takes
        no slot. Raises DaemonError, and has then removed what it made."""
        work = self._work(session, name, profile, False, audit_id)
        async with self._state(session.key).lock:
            try:
                await self._ensure_profile(work)
            except BaseException:
                await self._undo(work)
                raise

    def _work(
        self, session: AgentSession, name: str, profile: Profile, ports: bool, audit_id: str
    ) -> _Work:
        place = Place(
            self._ceiling.forwarderImage.pinned,
            labels.profile_labels(self._install_id, session, name),
            labels.network_name(session, name),
            labels.outside_name(session, name),
        )
        return _Work(session, name, profile, ports, place, audit_id)

    async def _ensure_profile(self, work: _Work) -> None:
        """The part of a prepare that the session's lock covers. It leaves what it made in
        `work.made`."""
        await self._ensure_networks(work)
        await self._ensure_egress(work)

    async def _undo(self, work: _Work) -> None:
        for resource in reversed(work.made):
            await self._discard(resource, work.audit_id)

    async def start_forwarders(self, session: AgentSession, workload: OwnedContainer) -> None:
        """Start the forwarders of a workload that do not run, as after a restart of Docker.
        Raises DaemonError."""
        async with self._state(session.key).lock:
            found = await self._of_profile(session, workload.profile)
            for role in (labels.EXIT, labels.DOOR, labels.INGRESS):
                for container in found:
                    if container.label(labels.ROLE) != role or container.State == "running":
                        continue
                    if role != labels.INGRESS or container.label(labels.ALIAS) == workload.alias:
                        await self._start(container.Id)

    async def remove_ingress(
        self, session: AgentSession, workload: OwnedContainer, audit_id: str
    ) -> None:
        """Remove the ingress forwarder of a workload that is gone."""
        with contextlib.suppress(DaemonError):
            found = await ingress_forwarders(self._daemon, self._install_id, session)
            if workload.alias in found:
                await self._remove(Resource(labels.INGRESS, found[workload.alias].Id), audit_id)

    async def _of_profile(self, session: AgentSession, profile: str) -> list[Listed]:
        owner = labels.profile_owner(self._install_id, session, profile)
        return await labelled_containers(self._daemon, owner)

    async def _networks(self, work: _Work) -> dict[str, _Network]:
        """The profile's networks by name."""
        owner = labels.profile_owner(self._install_id, work.session, work.name)
        content = await self._daemon.call("GET", "/networks", [label_filter(owner)])
        return {network.Name: network for network in parse_answer(_NETWORKS, content)}

    async def _ensure_networks(self, work: _Work) -> None:
        """The profile network, and the outside network when the profile has egress or the
        container publishes ports."""
        place = work.place
        found = await self._networks(work)
        if place.inside not in found:
            body = {
                "Name": place.inside,
                "Driver": "bridge",
                "Internal": True,
                "Options": ISOLATED,
                "Labels": place.labels,
            }
            await self._create(work, NETWORK, body)
        if (work.profile.egress or work.ports) and place.outside not in found:
            body = {
                "Name": place.outside,
                "Driver": "bridge",
                "Labels": {**place.labels, labels.NETWORK: labels.OUTSIDE},
            }
            await self._create(work, NETWORK, body)

    async def _ensure_egress(self, work: _Work) -> None:
        """The exit and the doors. Those that are there stay only when they are complete and the
        exit does what the profile and the ceiling say now."""
        place = work.place
        found = [
            container
            for container in await self._of_profile(work.session, work.name)
            if container.label(labels.ROLE) in (labels.EXIT, labels.DOOR)
        ]
        routes = egress_routes(work.profile)
        doors = door_ports(routes)
        command: list[str] = []
        if routes:
            lists = exit_lists(self._ceiling, await self._subnets(work), self._target_hosts)
            command = exit_command(routes, lists, self._exit_hosts)
            if await self._is_current(found, command, len(doors)):
                return
        for container in found:
            role = container.label(labels.ROLE) or ""
            await self._remove(Resource(role, container.Id), work.audit_id)
        if not routes:
            return
        await self._ensure_image()
        # Random, so that it is no egress host and no name a workload can take.
        alias = f"x-{secrets.token_hex(6)}"
        await self._create_forwarder(work, labels.EXIT, exit_body(place, alias, command))
        for host, ports in doors.items():
            body = door_body(place, host, alias, ports)
            await self._create_forwarder(work, labels.DOOR, body)

    async def _subnets(self, work: _Work) -> list[IPv4Network]:
        """The IPv4 subnets of the profile's two networks. An exit refuses IPv6 as a whole."""
        networks = await self._networks(work)
        subnets: list[IPv4Network] = []
        for name in (work.place.inside, work.place.outside):
            config = networks[name].IPAM.Config if name in networks else None
            found = [c.Subnet for c in config or () if isinstance(c.Subnet, IPv4Network)]
            if not found:
                raise DaemonError(f"the Docker daemon reports no IPv4 subnet of the network {name}")
            subnets += found
        return subnets

    async def _is_current(self, found: Sequence[Listed], command: list[str], doors: int) -> bool:
        exits = [c.Id for c in found if c.label(labels.ROLE) == labels.EXIT]
        if len(exits) != 1 or len(found) != 1 + doors:
            return False
        content = await self._daemon.call("GET", f"/containers/{exits[0]}/json")
        config = parse_answer(_EXIT, content).Config
        digest = f"@{self._ceiling.forwarderImage.digest}"
        return config.Image.endswith(digest) and config.Cmd == command

    async def _ensure_image(self) -> None:
        await ensure_image(self._daemon, self._ceiling.forwarderImage, self._credentials)

    # --- one container or network -----------------------------------------------------------

    async def _create_forwarder(
        self, work: _Work, role: str, body: Mapping[str, object]
    ) -> Resource:
        forwarder = await self._create(work, role, body)
        await self._start(forwarder.id)
        return forwarder

    async def _create(self, work: _Work, kind: str, body: Mapping[str, object]) -> Resource:
        resource: Resource | None = None
        try:
            path = f"/{_collection(kind)}/create"
            content = await self._daemon.call("POST", path, body=body, status=201)
            resource = Resource(kind, parse_answer(_CREATED, content).Id)
            work.made.append(resource)
            return resource
        finally:
            created = None if resource is None else resource.id
            await self._record("create", kind, created, work.audit_id, ok=resource is not None)

    async def _start(self, container_id: str) -> None:
        status, content = await self._daemon.ask("POST", f"/containers/{container_id}/start")
        # 304: it runs already.
        if status not in (204, 304):
            raise start_error(status, content)

    async def _remove(self, resource: Resource, audit_id: str) -> None:
        """Raises DaemonError."""
        query = () if resource.kind == NETWORK else (("force", "1"), ("v", "1"))
        path = f"/{_collection(resource.kind)}/{resource.id}"
        removed = False
        try:
            status, content = await self._daemon.ask("DELETE", path, query)
            # 404: it is gone already.
            if status not in (204, 404):
                raise error_answer(status, content)
            removed = True
        finally:
            await self._record("remove", resource.kind, resource.id, audit_id, ok=removed)

    async def _discard(self, resource: Resource, audit_id: str) -> None:
        """Remove what a failed create leaves behind. The client hears of that failure only."""
        with contextlib.suppress(DaemonError):
            await self._remove(resource, audit_id)

    async def _record(
        self, action: str, kind: str, resource_id: str | None, audit_id: str, *, ok: bool
    ) -> None:
        await self._audit.event(
            "docker.resource",
            audit_id,
            action=action,
            kind=kind,
            id=resource_id,
            result="ok" if ok else "failed",
        )


def _collection(kind: str) -> str:
    return "networks" if kind == NETWORK else "containers"
