"""Which Claude Code session a connection belongs to: the walk, the signature and the pid checks."""

from __future__ import annotations

import dataclasses
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from modgudr.broker.agent_session import (
    AUDIT_TOKEN,
    MAX_CHAIN,
    AgentSessions,
    Peer,
    Process,
    Signature,
    native_system,
)
from modgudr.broker.app import build
from tests.support.brokerfx import make_env

UID = 501
TERMINAL, LOGIN, CLAUDE, SHELL, CLIENT = 100, 150, 200, 300, 400


class FakeSock:
    def getsockopt(self, level: int, optname: int, buflen: int, /) -> bytes:
        raise AssertionError("the fake system never reads the socket")


SOCK = FakeSock()


class FakeSystem:
    """A process table: terminal, root's login, Claude Code, a shell and the connected client."""

    def __init__(self) -> None:
        self.table: dict[int, Process] = {}
        self.signatures: dict[int, Signature] = {}
        self.dirs: dict[int, Path] = {CLAUDE: Path("/work/project")}
        self.current = True
        self.peer_error: OSError | None = None
        self.process_error: OSError | None = None
        #: Applied once, when the directory is read: after the walk, before the second look.
        self.during_lookup: Process | None = None
        self.add(TERMINAL, 1, 1_000)
        self.add(LOGIN, TERMINAL, 1_500, uid=0)
        self.add(CLAUDE, LOGIN, 2_000, signature=Signature.CLAUDE_CODE)
        self.add(SHELL, CLAUDE, 3_000)
        self.add(CLIENT, SHELL, 4_000)

    def add(
        self,
        pid: int,
        ppid: int,
        start: int,
        *,
        uid: int = UID,
        signature: Signature = Signature.OTHER,
    ) -> None:
        self.table[pid] = Process(pid, ppid, uid, start)
        self.signatures[pid] = signature

    def change(self, pid: int, **fields: int) -> None:
        self.table[pid] = dataclasses.replace(self.table[pid], **fields)

    def peer(self, sock: object) -> Peer:
        if self.peer_error is not None:
            raise self.peer_error
        return Peer(CLIENT, b"token")

    def is_current(self, peer: Peer) -> bool:
        return self.current

    def process(self, pid: int) -> Process | None:
        if self.process_error is not None:
            raise self.process_error
        return self.table.get(pid)

    def signature(self, pid: int) -> Signature:
        return self.signatures[pid]

    def cwd(self, pid: int) -> Path:
        if self.during_lookup is not None:
            self.table[self.during_lookup.pid] = self.during_lookup
        return self.dirs[pid]


@pytest.fixture
def system() -> FakeSystem:
    return FakeSystem()


@pytest.fixture
def sessions(system: FakeSystem) -> AgentSessions:
    return AgentSessions(system, uid=UID)


# --- the four identity cases -------------------------------------------------------------------


def test_a_descendant_of_claude_code_gets_its_session(sessions: AgentSessions) -> None:
    session = sessions.at_accept(SOCK)
    assert session is not None
    assert (session.key, session.start_dir) == ("200-2000", Path("/work/project"))
    assert session.id.startswith("s-")
    assert sessions.at_accept(SOCK) == session


def test_a_process_without_claude_code_above_it_gets_none(
    system: FakeSystem, sessions: AgentSessions
) -> None:
    system.change(SHELL, ppid=TERMINAL)
    assert sessions.at_accept(SOCK) is None


@pytest.mark.parametrize("pid", [CLIENT, SHELL, CLAUDE])
def test_a_recycled_pid_gets_none(system: FakeSystem, sessions: AgentSessions, pid: int) -> None:
    system.during_lookup = dataclasses.replace(system.table[pid], start=9_000)
    assert sessions.at_accept(SOCK) is None


@pytest.mark.parametrize("signature", [Signature.OTHER, Signature.UNKNOWN])
def test_an_unsigned_or_wrongly_signed_ancestor_gets_none(
    system: FakeSystem, sessions: AgentSessions, signature: Signature
) -> None:
    system.signatures[CLAUDE] = signature
    assert sessions.at_accept(SOCK) is None


# --- the walk ----------------------------------------------------------------------------------


def test_a_parent_that_started_after_its_child_breaks_the_chain(
    system: FakeSystem, sessions: AgentSessions
) -> None:
    system.change(CLAUDE, start=3_500)
    assert sessions.at_accept(SOCK) is None


def test_a_peer_pid_the_socket_no_longer_names_gets_none(
    system: FakeSystem, sessions: AgentSessions
) -> None:
    system.current = False
    assert sessions.at_accept(SOCK) is None


def test_a_missing_link_gets_none(system: FakeSystem, sessions: AgentSessions) -> None:
    del system.table[TERMINAL]
    assert sessions.at_accept(SOCK) is None


def test_a_reparented_process_gets_none(system: FakeSystem, sessions: AgentSessions) -> None:
    system.change(SHELL, ppid=1)
    assert sessions.at_accept(SOCK) is None


def test_the_outermost_claude_code_is_the_session(
    system: FakeSystem, sessions: AgentSessions
) -> None:
    system.signatures[SHELL] = Signature.CLAUDE_CODE
    session = sessions.at_accept(SOCK)
    assert session is not None
    assert session.key == "200-2000"


def test_another_users_claude_code_is_no_session(
    system: FakeSystem, sessions: AgentSessions
) -> None:
    system.change(CLAUDE, uid=UID + 1)
    assert sessions.at_accept(SOCK) is None


def test_an_endless_chain_gets_none(system: FakeSystem, sessions: AgentSessions) -> None:
    for pid in range(1_000, 1_000 + MAX_CHAIN):
        system.add(pid, pid + 1, 500)
    system.add(1_000 + MAX_CHAIN, 1, 500)
    system.change(TERMINAL, ppid=1_000)
    assert sessions.at_accept(SOCK) is None


@pytest.mark.parametrize("where", ["peer_error", "process_error"])
def test_an_os_error_gets_none(system: FakeSystem, sessions: AgentSessions, where: str) -> None:
    setattr(system, where, OSError("not connected"))
    assert sessions.at_accept(SOCK) is None


def test_the_first_directory_is_kept(system: FakeSystem, sessions: AgentSessions) -> None:
    first = sessions.at_accept(SOCK)
    system.dirs[CLAUDE] = Path("/elsewhere")
    assert sessions.at_accept(SOCK) == first


def test_a_new_broker_gives_the_same_id_and_key(
    system: FakeSystem, sessions: AgentSessions
) -> None:
    assert AgentSessions(system, uid=UID).at_accept(SOCK) == sessions.at_accept(SOCK)


def test_an_unsupported_platform_has_no_sessions() -> None:
    assert native_system("linux") is None
    sessions = AgentSessions(None, uid=UID)
    assert sessions.at_accept(SOCK) is None
    assert not sessions.alive("200-2000")


# --- alive -------------------------------------------------------------------------------------


def test_a_running_claude_code_is_alive(system: FakeSystem, sessions: AgentSessions) -> None:
    assert sessions.alive("200-2000")
    system.signatures[CLAUDE] = Signature.UNKNOWN
    assert sessions.alive("200-2000")
    system.process_error = OSError("cannot tell")
    assert sessions.alive("200-2000")


@pytest.mark.parametrize("key", ["200-2001", "999-2000", "300-3000", "", "200", "x-1", "-1-2000"])
def test_anything_else_is_not_alive(sessions: AgentSessions, key: str) -> None:
    assert not sessions.alive(key)


# --- the broker and the real system ------------------------------------------------------------


def test_the_broker_uses_the_injected_system(shortdir: Path, system: FakeSystem) -> None:
    system.change(CLAUDE, uid=os.getuid())
    broker = build(make_env(shortdir, agent_system=system).config)
    session = broker.agent_sessions.at_accept(SOCK)
    assert session is not None
    assert session.key == "200-2000"


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")
class TestMac:
    def test_the_process_table_row_is_ours(self) -> None:
        mac = native_system()
        assert mac is not None
        me = mac.process(os.getpid())
        parent = mac.process(os.getppid())
        assert me is not None
        assert parent is not None
        assert (me.pid, me.ppid, me.uid) == (os.getpid(), os.getppid(), os.getuid())
        assert 0 < parent.start <= me.start
        assert mac.cwd(os.getpid()) == Path.cwd()

    def test_an_ended_process_is_gone(self) -> None:
        mac = native_system()
        assert mac is not None
        with subprocess.Popen(["/bin/sleep", "0"]) as child:
            child.wait()
        assert mac.process(child.pid) is None

    def test_the_peer_token_names_this_process_only(self) -> None:
        mac = native_system()
        assert mac is not None
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with a, b:
            peer = mac.peer(a)
        assert peer.pid == os.getpid()
        assert mac.is_current(peer)
        words = list(AUDIT_TOKEN.unpack(peer.token))
        words[7] += 1
        assert not mac.is_current(Peer(peer.pid, AUDIT_TOKEN.pack(*words)))

    def test_python_is_not_claude_code(self) -> None:
        mac = native_system()
        assert mac is not None
        assert mac.signature(os.getpid()) is not Signature.CLAUDE_CODE
