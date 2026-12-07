"""Which Claude Code session is on the other end of a Unix socket.

`AgentSessions.at_accept` reads the peer from the socket once, walks its parent chain to the top
and takes the outermost process that macOS recognises as Claude Code by its code signature. No
name, path, environment variable or client field takes part. Anything unclear gives no session.

This is not `session.py`, which is the store's lock and unlock session.
"""

from __future__ import annotations

import hashlib
import re
import struct
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Protocol

from .server import SupportsGetsockopt

#: macOS `LOCAL_PEERTOKEN` at level `SOL_LOCAL` returns the peer's `audit_token_t`. Word 5 is the
#: pid; word 7 is the pid version, which tells a process from a later one with the same pid.
LOCAL_PEERTOKEN = 6
AUDIT_TOKEN = struct.Struct("=8I")

#: A longer parent chain is refused rather than walked.
MAX_CHAIN = 64

_KEY = re.compile(r"([1-9][0-9]{0,9})-([1-9][0-9]{0,18})", re.ASCII)


@dataclass(frozen=True)
class Peer:
    """The process at the other end of a socket, as the kernel named it."""

    pid: int
    token: bytes


@dataclass(frozen=True)
class Process:
    """One row of the process table. `start` is in microseconds since the epoch."""

    pid: int
    ppid: int
    uid: int
    start: int


class Signature(Enum):
    """What the running process's code signature says."""

    CLAUDE_CODE = "claude-code"
    #: Unsigned, or signed as something else.
    OTHER = "other"
    #: The system gave no answer, for example because the program file was deleted by an update.
    UNKNOWN = "unknown"


class System(Protocol):
    """What the lookup asks the operating system. Tests inject a fake (`BrokerConfig.agent_system`).

    Every method may raise `OSError`.
    """

    def peer(self, sock: SupportsGetsockopt) -> Peer: ...

    def is_current(self, peer: Peer) -> bool:
        """Whether `peer.pid` still is the process the socket named, not a recycled pid."""
        ...

    def process(self, pid: int) -> Process | None:
        """The live process with this pid; None when there is none or it is a zombie."""
        ...

    def signature(self, pid: int) -> Signature: ...

    def cwd(self, pid: int) -> Path: ...


@dataclass(frozen=True)
class AgentSession:
    """A running Claude Code process."""

    #: For the audit. Derived from `key`, so it stays the same after a broker restart.
    id: str
    #: `<pid>-<start time in microseconds>` of the Claude Code process.
    key: str
    #: The real path of the directory that process was in when this broker first saw it.
    start_dir: Path


class AgentSessions:
    """Finds sessions and remembers each one's start directory while its process lives."""

    def __init__(self, system: System | None, *, uid: int) -> None:
        #: None on a platform without support: no connection has a session there.
        self._system = system
        self._uid = uid
        self._known: dict[str, AgentSession] = {}

    def at_accept(self, sock: SupportsGetsockopt) -> AgentSession | None:
        """The session the peer belongs to, or None. Call it once, right after the accept: the
        kernel's answer follows the last process that used the peer's end of the socket."""
        if self._system is None:
            return None
        try:
            return self._find(self._system, self._system.peer(sock))
        except OSError:
            return None

    def alive(self, key: str) -> bool:
        """Whether `key` still is a live Claude Code process.

        This decides when a session's resources are cleaned up and never grants access, so it
        is False only when the process is known to be gone or to be something else.
        """
        match = _KEY.fullmatch(key)
        if self._system is None or match is None:
            return False
        pid, start = int(match[1]), int(match[2])
        try:
            process = self._system.process(pid)
            gone = (
                process is None
                or process.start != start
                or self._system.signature(pid) is Signature.OTHER
            )
        except OSError:
            return True
        if gone:
            self._known.pop(key, None)
        return not gone

    def _find(self, system: System, peer: Peer) -> AgentSession | None:
        chain = _chain(system, peer.pid)
        if chain is None:
            return None
        for process in reversed(chain):
            if process.uid == self._uid and system.signature(process.pid) is Signature.CLAUDE_CODE:
                break
        else:
            return None
        key = f"{process.pid}-{process.start}"
        session = self._known.get(key)
        if session is None:
            digest = hashlib.sha256(key.encode("ascii")).hexdigest()
            session = AgentSession(f"s-{digest[:12]}", key, system.cwd(process.pid))
        # A pid that was recycled during the lookup shows here, before the answer is used.
        if any(system.process(link.pid) != link for link in chain) or not system.is_current(peer):
            return None
        self._forget_ended(system)
        self._known[key] = session
        return session

    def _forget_ended(self, system: System) -> None:
        for key, session in list(self._known.items()):
            pid, start = (int(part) for part in session.key.split("-"))
            process = system.process(pid)
            if process is None or process.start != start:
                self._known.pop(key, None)


def _chain(system: System, pid: int) -> list[Process] | None:
    """The process and its ancestors, up to but not including pid 1. None for a broken chain."""
    chain: list[Process] = []
    while pid > 1:
        process = system.process(pid)
        if process is None or len(chain) == MAX_CHAIN:
            return None
        # A parent that started after its child is another process with a recycled pid.
        if chain and process.start > chain[-1].start:
            return None
        chain.append(process)
        pid = process.ppid
    return chain


def native_system(platform: str = sys.platform) -> System | None:
    """The real system. macOS only: Linux has no code signature to recognise Claude Code by."""
    if platform != "darwin":
        return None
    from .agent_session_macos import MacSystem

    return MacSystem()
