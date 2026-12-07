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
ALIAS = "modgudr.alias"
ROLE = "modgudr.role"
WORKLOAD = "workload"


def profile_labels(install_id: str, session: AgentSession, profile: str) -> dict[str, str]:
    """What every container and network of a session's profile carries."""
    return {
        BROKER: install_id,
        OWNER: session.key,
        SESSION: session.id,
        PROFILE_LABEL: profile,
    }


def workload_labels(install_id: str, session: AgentSession) -> dict[str, str]:
    """What makes a container one of the session's workloads: it carries all of these."""
    return {BROKER: install_id, OWNER: session.key, ROLE: WORKLOAD}


def network_name(session: AgentSession, profile: str) -> str:
    """The profile network's name."""
    digest = hashlib.sha256(session.key.encode()).hexdigest()
    return f"modgudr-{digest[:12]}-{profile}"
