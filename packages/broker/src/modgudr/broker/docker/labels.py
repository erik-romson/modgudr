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

# The marks on a built image. A container inherits its image's labels, so these never use the
# keys above: the cleanup would take a container that the developer started by hand for its own.
IMAGE_BROKER = "modgudr.image.broker"
IMAGE_OWNER = "modgudr.image.owner"
IMAGE_PROFILE = "modgudr.image.profile"
IMAGE_STATE = "modgudr.image.state"
#: The state of every stage's images while it is built.
BUILDING = "building"
#: The state of a finished build's image, which only its target stage gets.
DONE = "done"
#: The build name, as the profile writes it.
IMAGE_NAME = "modgudr.image.name"
#: A whole number; the highest of a name is its newest image.
IMAGE_BUILD = "modgudr.image.build"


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


def image_owner(install_id: str, key: str) -> dict[str, str]:
    """What every image that the session with this key built carries."""
    return {IMAGE_BROKER: install_id, IMAGE_OWNER: key}


def stage_marks(install_id: str, session: AgentSession, profile: str) -> dict[str, str]:
    """The marks after each `FROM`: the same for every build of a session and profile, so that the
    cache is kept, and kept apart from other sessions."""
    return {**image_owner(install_id, session.key), IMAGE_PROFILE: profile, IMAGE_STATE: BUILDING}


def done_marks(name: str, number: int) -> dict[str, str]:
    """The marks that only the target stage's image gets: a new image for every finished build."""
    return {IMAGE_STATE: DONE, IMAGE_NAME: name, IMAGE_BUILD: str(number)}


def network_name(session: AgentSession, profile: str) -> str:
    """The profile network's name."""
    digest = hashlib.sha256(session.key.encode()).hexdigest()
    return f"modgudr-{digest[:12]}-{profile}"


def outside_name(session: AgentSession, profile: str) -> str:
    """The name of the profile's outside network."""
    return f"{network_name(session, profile)}-out"
