"""Removing what an agent session left on the daemon: everything of a session that has ended, and
the ingress forwarders of workloads that are gone.

The daemon's list says what there is, so a pass needs no memory of the creates: the first one that
the daemon answers after a broker start sweeps the leftovers of sessions that ended meanwhile, and
what could not be removed is found again by the next. Only what carries this broker's install id is
ever listed here.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from ..audit import AuditWriter, new_audit_id
from . import labels
from .daemon import Daemon
from .identity import SessionSource
from .ownership import labelled_containers, labelled_networks
from .resources import NETWORK, Resource, Resources

#: The order in which the containers of an ended session go. Its networks go after them.
ROLES = (labels.WORKLOAD, labels.INGRESS, labels.DOOR, labels.EXIT)


@dataclass
class _Ended:
    """An ended session that something is left of."""

    audit_id: str = field(default_factory=new_audit_id)
    #: How many were removed, by kind.
    removed: Counter[str] = field(default_factory=Counter[str])


class Cleanup:
    def __init__(
        self,
        *,
        daemon: Daemon,
        audit: AuditWriter,
        resources: Resources,
        sessions: SessionSource,
        install_id: str,
        disconnect: Callable[[str], Awaitable[None]],
    ) -> None:
        """`disconnect` closes the connections of the session with a key."""
        self._daemon = daemon
        self._audit = audit
        self._resources = resources
        self._sessions = sessions
        self._install_id = install_id
        self._disconnect = disconnect
        #: By session key.
        self._ended: dict[str, _Ended] = {}

    async def run(self) -> None:
        """One pass over every session that has something. Raises DaemonError."""
        ours = {labels.BROKER: self._install_id}
        found = [
            *await labelled_containers(self._daemon, ours),
            *await labelled_networks(self._daemon, ours),
        ]
        keys = {key for item in found if (key := item.label(labels.OWNER))}
        for key in sorted(keys | self._ended.keys()):
            if self._sessions.alive(key):
                await self._remove_orphans(key)
            else:
                await self._end(key)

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

    async def _end(self, key: str) -> None:
        """Remove what an ended session has. Its record waits until nothing is left."""
        await self._disconnect(key)
        ended = self._ended.setdefault(key, _Ended())
        owner = {labels.BROKER: self._install_id, labels.OWNER: key}
        complete = True
        async with self._resources.held(key):
            containers = await labelled_containers(self._daemon, owner)
            doomed = [
                Resource(role, container.Id)
                for role in ROLES
                for container in containers
                if container.label(labels.ROLE) == role
            ]
            networks = await labelled_networks(self._daemon, owner)
            doomed += [Resource(NETWORK, network.Id) for network in networks]
            for resource in doomed:
                if await self._resources.remove(resource, ended.audit_id):
                    ended.removed[resource.kind] += 1
                else:
                    complete = False
        if complete:
            del self._ended[key]
            self._resources.forget(key)
            await self._audit.event(
                "docker.session", ended.audit_id, sessionKey=key, removed=dict(ended.removed)
            )
