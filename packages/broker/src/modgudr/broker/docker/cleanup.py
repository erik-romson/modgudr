"""Removing what an agent session left on the daemon: everything of a session that has ended, the
ingress forwarders of workloads that are gone, and the images that newer builds superseded.

The daemon's list says what there is, so a pass needs no memory of the creates: the first one that
the daemon answers after a broker start sweeps the leftovers of sessions that ended meanwhile, and
what could not be removed is found again by the next. Only what carries this broker's install id is
ever listed here.

Images are listed less often: in that first pass, when a session that built ends, and now and then
for a session whose images a container still holds.
"""

from __future__ import annotations

import contextlib
import time
from collections import Counter
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field

from ..audit import AuditWriter, new_audit_id
from . import labels
from .builds import LastNumbers, remove_all, remove_superseded, session_builds
from .daemon import Daemon
from .identity import SessionSource
from .ownership import Listed, labelled_containers, labelled_images, labelled_networks
from .refusal import Refusal
from .resources import BUILD, IMAGE, NETWORK, Resource, Resources

#: The order in which the containers of an ended session go. Its networks go after them.
ROLES = (labels.WORKLOAD, labels.INGRESS, labels.DOOR, labels.EXIT)
#: How long a session's images are left alone after a container held one of them.
IMAGE_INTERVAL = 600.0


@dataclass
class _Ended:
    """An ended session that something is left of."""

    audit_id: str = field(default_factory=new_audit_id)
    #: How many were removed, by kind.
    removed: Counter[str] = field(default_factory=Counter[str])
    #: Whether its images go too.
    images: bool = False


class Cleanup:
    def __init__(
        self,
        *,
        daemon: Daemon,
        audit: AuditWriter,
        resources: Resources,
        sessions: SessionSource,
        install_id: str,
        numbers: LastNumbers,
        disconnect: Callable[[str], Awaitable[None]],
    ) -> None:
        """`disconnect` closes the connections of the session with a key."""
        self._daemon = daemon
        self._audit = audit
        self._resources = resources
        self._sessions = sessions
        self._install_id = install_id
        self._numbers = numbers
        self._disconnect = disconnect
        #: By session key.
        self._ended: dict[str, _Ended] = {}
        #: Whether a pass has listed the images of every session since the broker started.
        self._swept = False
        #: The sessions that have built, as far as this broker knows, while they run.
        self._built: set[str] = set()
        #: When the images of a session are to be listed, by session key, on the monotonic clock.
        self._due: dict[str, float] = {}

    def built(self, key: str, *, kept: bool) -> None:
        """The session with this key has built: its images go when it ends. `kept` says that a
        superseded image of it stays, as a container uses it."""
        self._built.add(key)
        if kept:
            later = time.monotonic() + IMAGE_INTERVAL
            self._due[key] = min(self._due.get(key, later), later)

    async def run(self) -> None:
        """One pass over every session that has something. Raises DaemonError."""
        self._drop_numbers()
        ours = {labels.BROKER: self._install_id}
        found = [
            *await labelled_containers(self._daemon, ours),
            *await labelled_networks(self._daemon, ours),
        ]
        keys = {key for item in found if (key := item.label(labels.OWNER))}
        now = time.monotonic()
        if not self._swept:
            # What sessions built before this start: of those that ended, everything goes.
            images = await labelled_images(self._daemon, {labels.IMAGE_BROKER: self._install_id})
            owners = {key for image in images if (key := image.label(labels.IMAGE_OWNER))}
            self._built |= owners
            self._due.update(dict.fromkeys(owners, now))
            self._swept = True
        for key in sorted(self._built):
            if not self._sessions.alive(key):
                self._built.discard(key)
                self._due[key] = now
        due = {key for key, at in self._due.items() if at <= now}
        for key in sorted(keys | self._ended.keys() | due):
            if self._sessions.alive(key):
                if key in keys or key in self._ended:
                    await self._remove_orphans(key)
                if key in due:
                    await self._supersede(key)
            else:
                await self._end(key, images=key in due)

    def _drop_numbers(self) -> None:
        """Forget the last numbers of the sessions that have ended."""
        # Each request that needs the file says that it is broken; nothing else here needs it.
        with contextlib.suppress(Refusal):
            self._numbers.keep_only(self._sessions.alive)

    async def _remove_orphans(self, key: str) -> None:
        """Remove the ingress forwarders whose workload is gone, as after `AutoRemove`."""
        owner = {labels.BROKER: self._install_id, labels.OWNER: key}
        async with self._resources.held(key) as unanswered:
            found = await labelled_containers(self._daemon, owner)
            workloads = {
                container.label(labels.ALIAS)
                for container in found
                if container.label(labels.ROLE) == labels.WORKLOAD
            }
            for container in found:
                alias = container.label(labels.ALIAS)
                if container.label(labels.ROLE) != labels.INGRESS:
                    continue
                if alias not in workloads and alias not in unanswered:
                    resource = Resource(labels.INGRESS, container.Id)
                    await self._resources.remove(resource, new_audit_id())

    async def _supersede(self, key: str) -> None:
        """Remove the superseded images of a session that runs."""
        try:
            builds = await session_builds(self._daemon, self._numbers, self._install_id, key)
        except Refusal:
            # Without the last numbers no image is known to be superseded.
            self._due[key] = time.monotonic() + IMAGE_INTERVAL
            return
        if await remove_superseded(builds, self._resources, new_audit_id()):
            self._due[key] = time.monotonic() + IMAGE_INTERVAL
        else:
            self._due.pop(key, None)

    async def _end(self, key: str, *, images: bool) -> None:
        """Remove what an ended session has. Its record waits until nothing is left but images
        that a container uses."""
        await self._disconnect(key)
        ended = self._ended.setdefault(key, _Ended())
        ended.images = ended.images or images
        owner = {labels.BROKER: self._install_id, labels.OWNER: key}
        complete = True
        used = False
        async with self._resources.held(key):
            containers = await labelled_containers(self._daemon, owner)
            networks = await labelled_networks(self._daemon, owner)
            doomed: list[Resource] = []
            if ended.images:
                # First: they hold the network.
                broken = await self._broken_builds(key, networks)
                doomed += [Resource(BUILD, container.Id) for container in broken]
            doomed += [
                Resource(role, container.Id)
                for role in ROLES
                for container in containers
                if container.label(labels.ROLE) == role
            ]
            doomed += [Resource(NETWORK, network.Id) for network in networks]
            for resource in doomed:
                if await self._resources.remove(resource, ended.audit_id):
                    ended.removed[resource.kind] += 1
                else:
                    complete = False
            if ended.images:
                removed = await remove_all(
                    self._daemon, self._resources, self._install_id, key, ended.audit_id
                )
                if removed.count:
                    ended.removed[IMAGE] += removed.count
                complete = complete and not removed.failed
                used = removed.used
        if not complete:
            return
        del self._ended[key]
        self._resources.forget(key)
        if ended.images:
            if used:
                self._due[key] = time.monotonic() + IMAGE_INTERVAL
            else:
                self._due.pop(key, None)
        if ended.removed:
            await self._audit.event(
                "docker.session", ended.audit_id, sessionKey=key, removed=dict(ended.removed)
            )

    async def _broken_builds(self, key: str, networks: Sequence[Listed]) -> list[Listed]:
        """The containers that a broken build left on the session's networks. Elsewhere such a
        container is one that the developer started by hand from a stage, and it stays."""
        marks = {**labels.image_owner(self._install_id, key), labels.IMAGE_STATE: labels.BUILDING}
        names = {network.Name for network in networks if network.Name}
        return [
            container
            for container in await labelled_containers(self._daemon, marks)
            if container.label(labels.ROLE) is None and container.network_mode in names
        ]
