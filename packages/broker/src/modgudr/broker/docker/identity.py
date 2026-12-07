"""Who is who on `docker.sock`: the agent session behind a connection, and this broker's install id.

`agent_session.AgentSessions` is the `SessionSource` of a real broker.
"""

from __future__ import annotations

import os
import re
import secrets
from pathlib import Path
from typing import Protocol

from ..agent_session import AgentSession as AgentSession
from ..server import StartError, SupportsGetsockopt

INSTALL_ID_FILE = "docker-install-id"
_INSTALL_ID = re.compile(r"[0-9a-f]{32}")


class SessionSource(Protocol):
    def at_accept(self, sock: SupportsGetsockopt) -> AgentSession | None:
        """The session the peer belongs to. Called once per connection, right after the accept."""
        ...

    def alive(self, key: str) -> bool:
        """Whether the session with this key still runs."""
        ...


def load_install_id(run_dir: Path) -> str:
    """The id in every label this broker writes, created at the first start.

    An unusable file is refused: with a new id the broker would no longer know its containers.
    """
    path = run_dir / INSTALL_ID_FILE
    try:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return _create_install_id(path)
        with os.fdopen(fd, "rb") as handle:
            value = handle.read(64).decode("latin-1")
    except OSError as exc:
        raise StartError(f"cannot read or create {path}: {exc.strerror}") from exc
    if not _INSTALL_ID.fullmatch(value):
        raise StartError(f"{path} does not hold 32 hex characters")
    return value


def _create_install_id(path: Path) -> str:
    value = secrets.token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags, 0o600), "wb") as handle:
        handle.write(value.encode("ascii"))
    return value
