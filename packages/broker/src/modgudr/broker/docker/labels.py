"""The labels and names of what the broker creates on the daemon."""

from __future__ import annotations

import hashlib

from .identity import AgentSession
from .profiles import PROFILE_LABEL

#: Every label key of the broker's own starts with this.
PREFIX = "modgudr."
BROKER = "modgudr.broker"
OWNER = "modgudr.owner"
SESSION = "modgudr.session"
#: A workload's name on its profile network. Its ingress forwarder carries the same label.
ALIAS = "modgudr.alias"
#: The bindings the client asked for, as JSON, on an ingress forwarder.
PORTS = "modgudr.ports"
NETWORK = "modgudr.network"
OUTSIDE = "outside"
ROLE = "modgudr.role"
WORKLOAD = "workload"
#: The roles of the forwarders (`forwarders.py`).
EXIT = "exit"
DOOR = "door"
INGRESS = "ingress"


def profile_labels(install_id: str, session: AgentSession, profile: str) -> dict[str, str]:
    """What every container and network of a session's profile carries."""
    return {**profile_owner(install_id, session, profile), SESSION: session.id}


def profile_owner(install_id: str, session: AgentSession, profile: str) -> dict[str, str]:
    """What finds them again: a session's id may change with a broker restart, its key does not."""
    return {BROKER: install_id, OWNER: session.key, PROFILE_LABEL: profile}


def workload_labels(install_id: str, session: AgentSession) -> dict[str, str]:
    """What makes a container one of the session's workloads: it carries all of these."""
    return {BROKER: install_id, OWNER: session.key, ROLE: WORKLOAD}


def ingress_labels(install_id: str, session: AgentSession) -> dict[str, str]:
    """The same for the session's ingress forwarders."""
    return {BROKER: install_id, OWNER: session.key, ROLE: INGRESS}


def network_name(session: AgentSession, profile: str) -> str:
    """The profile network's name."""
    digest = hashlib.sha256(session.key.encode()).hexdigest()
    return f"modgudr-{digest[:12]}-{profile}"


def outside_name(session: AgentSession, profile: str) -> str:
    """The name of the profile's outside network."""
    return f"{network_name(session, profile)}-out"
