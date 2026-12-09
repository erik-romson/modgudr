"""What goes when an agent session ends, what a broker start sweeps away, and what stays."""

from __future__ import annotations

import asyncio
import json
import os
import stat
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from modgudr.broker.app import SHUTDOWN_GRACE
from modgudr.broker.docker import cleanup, labels
from modgudr.broker.docker.builds import NUMBERS_FILE, LastNumbers, SessionBuilds, session_builds
from modgudr.broker.docker.daemon import Daemon
from modgudr.broker.docker.identity import AgentSession
from modgudr.broker.docker.refusal import Refusal
from modgudr.broker.server import ensure_private_dir
from tests.support.brokerfx import BrokerEnv, read_audit, running, wait_for
from tests.support.dockerfx import (
    INSTALL_ID,
    FakeDaemon,
    FakeEngine,
    FakeSessions,
    Handler,
    Message,
    agent_session,
    connect,
)
from tests.support.dockerpolicyfx import IMAGE, make_docker_env, make_project

PROFILES = {
    "shared": {
        "images": [IMAGE],
        "egress": ["api.example.com:443", "db.example.com:5432"],
        "ports": [8080],
    }
}
UNLABELLED = "eeee" + "6" * 60
OTHER_INSTALL = "dddd" + "5" * 60


@pytest.fixture
def project(shortdir: Path) -> Path:
    return Path(os.path.realpath(make_project(shortdir)))


@pytest.fixture
def a(project: Path) -> AgentSession:
    return agent_session(project, "a")


@pytest.fixture
def b(project: Path) -> AgentSession:
    return agent_session(project, "b")


@pytest.fixture
def sessions(a: AgentSession) -> FakeSessions:
    return FakeSessions(a)


@pytest.fixture
def env(shortdir: Path, project: Path, sessions: FakeSessions) -> BrokerEnv:
    return make_docker_env(
        shortdir,
        scoped=[project],
        profiles=PROFILES,
        docker_sessions=sessions,
        docker_install_id=INSTALL_ID,
        watchdog_interval=0.05,
    )


@pytest.fixture
async def daemon(env: BrokerEnv) -> AsyncIterator[FakeDaemon]:
    async with FakeDaemon(env.config.user_home / "docker.sock").running() as fake:
        yield fake


@pytest.fixture
def engine(daemon: FakeDaemon) -> FakeEngine:
    engine = FakeEngine(daemon)
    engine.add(UNLABELLED, "plain", {})
    labels = {"modgudr.broker": "f" * 32, "modgudr.owner": "key-a", "modgudr.role": "workload"}
    engine.add(OTHER_INSTALL, "other-install", labels)
    return engine


async def create(env: BrokerEnv) -> Message:
    """A workload of the profile with egress that publishes a port."""
    body = {"Image": "alpine:3.22", "HostConfig": {"PortBindings": {"80/tcp": [{"HostPort": ""}]}}}
    async with connect(env.config.docker_socket) as client:
        return await client.request("POST", "/v1.47/containers/create", json.dumps(body).encode())


async def create_both(
    env: BrokerEnv, sessions: FakeSessions, a: AgentSession, b: AgentSession
) -> None:
    for session in (a, b):
        sessions.next = session
        assert (await create(env)).status == 201


def owned(items: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    """The containers or networks of this install with this owner."""
    return [
        item
        for item in items
        if item["Labels"].get("modgudr.broker") == INSTALL_ID
        and item["Labels"]["modgudr.owner"] == key
    ]


def workloads(engine: FakeEngine) -> list[dict[str, Any]]:
    """This install's workloads: `engine` also holds one of another install."""
    return [c for c in engine.with_role("workload") if c["Labels"]["modgudr.broker"] == INSTALL_ID]


def deletes(daemon: FakeDaemon) -> list[str]:
    return [line for line in daemon.lines if line.startswith("DELETE ")]


def removals(engine: FakeEngine, key: str) -> list[str]:
    """The requests that remove everything of `key`, in the order they are to come."""
    found = owned(engine.containers, key)
    lines = [
        f"DELETE /v1.44/containers/{container['Id']}?force=1&v=1"
        for role in ("workload", "ingress", "door", "exit")
        for container in found
        if container["Labels"]["modgudr.role"] == role
    ]
    return lines + [f"DELETE /v1.44/networks/{n['Id']}" for n in owned(engine.networks, key)]


def records(env: BrokerEnv, kind: str) -> list[dict[str, object]]:
    return [r for r in read_audit(env.audit_dir) if r["type"] == kind]


def removed(env: BrokerEnv) -> list[dict[str, object]]:
    return [r for r in records(env, "docker.resource") if r["action"] == "remove"]


def passes(daemon: FakeDaemon) -> int:
    """How many passes of the cleanup have begun: each lists all containers of the install id."""
    return sum("/containers/json?" in line and "owner" not in line for line in daemon.lines)


async def two_passes(daemon: FakeDaemon) -> None:
    """Wait until the cleanup has listed everything twice more."""
    before = passes(daemon)
    await wait_for(lambda: passes(daemon) >= before + 2)


async def test_an_ended_session_leaves_nothing(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    sessions: FakeSessions,
    a: AgentSession,
    b: AgentSession,
) -> None:
    async with running(env):
        await create_both(env, sessions, a, b)
        expected = removals(engine, a.key)
        assert len(expected) == 7
        kept = (owned(engine.containers, b.key), owned(engine.networks, b.key))
        await two_passes(daemon)
        assert deletes(daemon) == []

        sessions.end(a)
        await wait_for(lambda: bool(records(env, "docker.session")))
        await two_passes(daemon)
    assert deletes(daemon) == expected
    assert (owned(engine.containers, a.key), owned(engine.networks, a.key)) == ([], [])
    assert (owned(engine.containers, b.key), owned(engine.networks, b.key)) == kept
    assert {UNLABELLED, OTHER_INSTALL} <= {container["Id"] for container in engine.containers}

    kinds = ["workload", "ingress", "door", "door", "exit", "network", "network"]
    assert [(r["kind"], r["result"]) for r in removed(env)] == [(kind, "ok") for kind in kinds]
    (session,) = records(env, "docker.session")
    assert session["sessionKey"] == a.key
    assert session["removed"] == {"workload": 1, "ingress": 1, "door": 2, "exit": 1, "network": 2}
    assert {r["auditId"] for r in removed(env)} == {session["auditId"]}


async def test_a_failed_removal_is_tried_again(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    sessions: FakeSessions,
    a: AgentSession,
) -> None:
    async with running(env):
        assert (await create(env)).status == 201
        door = engine.with_role("door")[0]["Id"]
        attempts: list[int] = []

        async def busy_once(
            request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            # What was recorded when the daemon was asked: nothing of the session yet.
            attempts.append(len(records(env, "docker.session")))
            answer = daemon.answer({"message": "busy"}, 500)
            if len(attempts) > 1:
                assert daemon.otherwise is not None
                removal = daemon.otherwise("DELETE", f"/containers/{door}")
                assert removal is not None
                answer = removal
            await answer(request, reader, writer)

        daemon.on("DELETE", f"/containers/{door}", busy_once)
        sessions.end(a)
        await wait_for(lambda: bool(records(env, "docker.session")))
    assert attempts == [0, 0]
    assert (owned(engine.containers, a.key), owned(engine.networks, a.key)) == ([], [])
    results = [(r["kind"], r["result"]) for r in removed(env)]
    # The others did not wait for it.
    assert results == [
        ("workload", "ok"),
        ("ingress", "ok"),
        ("door", "failed"),
        ("door", "ok"),
        ("exit", "ok"),
        ("network", "ok"),
        ("network", "ok"),
        ("door", "ok"),
    ]
    (session,) = records(env, "docker.session")
    assert session["removed"] == {"workload": 1, "ingress": 1, "door": 2, "exit": 1, "network": 2}


async def test_the_forwarder_of_a_vanished_workload_goes(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    async with running(env):
        for _ in range(2):
            assert (await create(env)).status == 201
        gone, kept = engine.with_role("ingress")
        # As `AutoRemove` does: nothing asks the broker.
        engine.containers.remove(workloads(engine)[0])
        await wait_for(lambda: gone not in engine.containers)
        await two_passes(daemon)
    assert deletes(daemon) == [f"DELETE /v1.44/containers/{gone['Id']}?force=1&v=1"]
    assert engine.with_role("ingress") == [kept]
    assert records(env, "docker.session") == []


async def test_a_forwarder_waits_for_its_workload(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    asked, answer = asyncio.Event(), asyncio.Event()

    async def slow() -> None:
        asked.set()
        await answer.wait()

    engine.before_workload = slow
    async with running(env):
        created = asyncio.create_task(create(env))
        await asyncio.wait_for(asked.wait(), 10)
        assert len(engine.with_role("ingress")) == 1
        await two_passes(daemon)
        answer.set()
        assert (await created).status == 201
        await two_passes(daemon)
    assert deletes(daemon) == []


async def test_a_start_sweeps_what_dead_sessions_left(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    sessions: FakeSessions,
    a: AgentSession,
    b: AgentSession,
) -> None:
    async with running(env):
        await create_both(env, sessions, a, b)
    # Shutdown leaves everything.
    assert deletes(daemon) == []
    expected = removals(engine, a.key)
    kept = (owned(engine.containers, b.key), owned(engine.networks, b.key))
    (workload,) = [c for c in kept[0] if c["Labels"]["modgudr.role"] == "workload"]

    sessions.end(a)
    sessions.next = b
    async with running(env):
        await wait_for(lambda: bool(records(env, "docker.session")))
        await two_passes(daemon)
        async with connect(env.config.docker_socket) as client:
            answer = await client.request("GET", f"/v1.47/containers/{workload['Id']}/json")
        assert answer.status == 200
    assert deletes(daemon) == expected
    assert (owned(engine.containers, b.key), owned(engine.networks, b.key)) == kept
    assert [r["sessionKey"] for r in records(env, "docker.session")] == [a.key]


def follow(asked: asyncio.Event) -> Handler:
    """Logs that never end."""

    async def handler(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        await writer.drain()
        asked.set()
        await reader.read()

    return handler


@pytest.mark.parametrize("end", ["session", "shutdown"])
async def test_followed_logs_are_closed(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    sessions: FakeSessions,
    a: AgentSession,
    end: str,
) -> None:
    asked = asyncio.Event()
    async with running(env) as broker, connect(env.config.docker_socket) as client:
        assert (await create(env)).status == 201
        (workload,) = workloads(engine)
        daemon.on("GET", f"/containers/{workload['Id']}/logs", follow(asked))
        target = f"/v1.47/containers/{workload['Id']}/logs?follow=1&stdout=1"
        await client.send(f"GET {target} HTTP/1.1\r\n\r\n".encode())
        assert (await client.receive(head_only=True)).status == 200
        await asyncio.wait_for(asked.wait(), 10)
        if end == "session":
            sessions.end(a)
            assert await client.closed()
            await wait_for(lambda: bool(records(env, "docker.session")))
        else:
            async with asyncio.timeout(SHUTDOWN_GRACE):
                await broker.shutdown()
            assert await client.closed()
            assert deletes(daemon) == []


# --- built images --------------------------------------------------------------------------------

NAME = "shop-server:local"
#: Containers that the broker did not create.
BROKEN = "bbbb" + "1" * 60
BY_HAND = "hhhh" + "2" * 60


def image(number: int) -> str:
    return f"sha256:{number:064x}"


def stage(session: AgentSession) -> dict[str, str]:
    """The marks of a stage that the session built in the profile `shared`."""
    return labels.stage_marks(INSTALL_ID, session, "shared")


def done(session: AgentSession, number: int, name: str = NAME) -> dict[str, str]:
    """The marks of a finished build's image."""
    return {**stage(session), **labels.done_marks(name, number)}


def ids(items: list[dict[str, Any]]) -> list[str]:
    return [item["Id"] for item in items]


def image_deletes(daemon: FakeDaemon, image_id: str) -> int:
    return daemon.lines.count(f"DELETE /v1.44/images/{image_id}?noprune=1")


def numbers_path(env: BrokerEnv) -> Path:
    return env.home / "run" / NUMBERS_FILE


def write_numbers(env: BrokerEnv, content: bytes) -> Path:
    """The last numbers, as a broker that ran before left them."""
    path = numbers_path(env)
    ensure_private_dir(path.parent, uid=os.getuid(), warn=pytest.fail)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(content)
    return path


def numbers(sessions: dict[str, dict[str, dict[str, int]]]) -> bytes:
    return json.dumps({"version": 1, "sessions": sessions}).encode()


async def builds_of(env: BrokerEnv, session: AgentSession) -> SessionBuilds:
    """What steps 07 and 08 see of the session's builds."""
    daemon = Daemon(env.config.user_home / "docker.sock")
    return await session_builds(daemon, LastNumbers(env.home / "run"), INSTALL_ID, session.key)


async def test_a_session_with_images_only_leaves_none(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    sessions: FakeSessions,
    a: AgentSession,
    b: AgentSession,
) -> None:
    # The parent is listed first, and goes only after its child.
    parent, child, other = image(1), image(2), image(3)
    engine.add_image(parent, stage(a))
    engine.add_image(child, done(a, 5), parent=parent)
    engine.add_image(other, done(a, 6, "shop-relay:local"))
    theirs, foreign, plain = image(4), image(5), image(6)
    engine.add_image(theirs, done(b, 7))
    engine.add_image(foreign, {**done(a, 8), labels.IMAGE_BROKER: "f" * 32})
    engine.add_image(plain, {})
    async with running(env):
        await two_passes(daemon)
        assert deletes(daemon) == []

        sessions.end(a)
        await wait_for(lambda: bool(records(env, "docker.session")))
        await two_passes(daemon)
    assert ids(engine.images) == [theirs, foreign, plain]
    assert deletes(daemon) == [
        f"DELETE /v1.44/images/{parent}?noprune=1",
        f"DELETE /v1.44/images/{child}?noprune=1",
        f"DELETE /v1.44/images/{other}?noprune=1",
        f"DELETE /v1.44/images/{parent}?noprune=1",
    ]
    # The parent's first answer was a 409, which is no failure.
    assert [(r["kind"], r["id"], r["result"]) for r in removed(env)] == [
        ("image", child, "ok"),
        ("image", other, "ok"),
        ("image", parent, "ok"),
    ]
    (session,) = records(env, "docker.session")
    assert (session["sessionKey"], session["removed"]) == (a.key, {"image": 3})
    assert {r["auditId"] for r in removed(env)} == {session["auditId"]}


async def test_a_start_removes_the_images_of_dead_sessions_only(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    sessions: FakeSessions,
    a: AgentSession,
    b: AgentSession,
) -> None:
    engine.add_image(image(1), done(a, 1))
    engine.add_image(image(2), done(b, 1))
    sessions.end(b)
    async with running(env):
        await wait_for(lambda: bool(records(env, "docker.session")))
        await two_passes(daemon)
    assert ids(engine.images) == [image(1)]
    (session,) = records(env, "docker.session")
    assert (session["sessionKey"], session["removed"]) == (b.key, {"image": 1})


async def test_a_broken_build_goes_before_the_network(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    sessions: FakeSessions,
    a: AgentSession,
) -> None:
    stage_image = image(1)
    engine.add_image(stage_image, stage(a))
    async with running(env):
        assert (await create(env)).status == 201
        network = labels.network_name(a, "shared")
        engine.started(BROKEN, stage(a), image=stage_image, network=network)
        # The same marks on the default network: the developer started it by hand.
        engine.started(BY_HAND, stage(a), image=stage_image, network="bridge")
        expected = [
            f"DELETE /v1.44/containers/{BROKEN}?force=1&v=1",
            *removals(engine, a.key),
            f"DELETE /v1.44/images/{stage_image}?noprune=1",
        ]
        await two_passes(daemon)

        sessions.end(a)
        await wait_for(lambda: bool(records(env, "docker.session")))
        await two_passes(daemon)
    assert deletes(daemon) == expected
    assert BROKEN not in ids(engine.containers)
    assert BY_HAND in ids(engine.containers)
    assert stage_image in ids(engine.images)
    kinds = ["build", "workload", "ingress", "door", "door", "exit", "network", "network"]
    assert [(r["kind"], r["result"]) for r in removed(env)] == [(kind, "ok") for kind in kinds]
    (session,) = records(env, "docker.session")
    assert session["removed"] == {
        "build": 1,
        "workload": 1,
        "ingress": 1,
        "door": 2,
        "exit": 1,
        "network": 2,
    }


async def test_a_container_started_by_hand_keeps_its_image(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    sessions: FakeSessions,
    a: AgentSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cleanup, "IMAGE_INTERVAL", 0.3)
    held, free = image(1), image(2)
    engine.add_image(held, done(a, 1))
    engine.add_image(free, done(a, 1, "shop-relay:local"))
    engine.started(BY_HAND, done(a, 1), image=held, network="bridge")
    async with running(env):
        sessions.end(a)
        await wait_for(lambda: bool(records(env, "docker.session")))
        # The end asked for it twice; then again, twice, after the record.
        await wait_for(lambda: image_deletes(daemon, held) >= 4, timeout=30)
        assert BY_HAND in ids(engine.containers)
        assert held in ids(engine.images)
        (first,) = records(env, "docker.session")
        assert first["removed"] == {"image": 1}

        engine.containers[:] = [c for c in engine.containers if c["Id"] != BY_HAND]
        await wait_for(lambda: held not in ids(engine.images), timeout=30)
        await wait_for(lambda: len(records(env, "docker.session")) == 2)
    assert not [line for line in deletes(daemon) if "/containers/" in line]
    assert [(r["id"], r["result"]) for r in removed(env)] == [(free, "ok"), (held, "ok")]
    second = records(env, "docker.session")[1]
    assert (second["sessionKey"], second["removed"]) == (a.key, {"image": 1})


async def test_images_are_listed_once_when_nothing_was_built(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    async with running(env):
        assert (await create(env)).status == 201
        await wait_for(lambda: passes(daemon) >= 20, timeout=30)
    assert len([line for line in daemon.lines if line.startswith("GET /v1.44/images/json?")]) == 1


async def test_an_older_image_never_becomes_the_newest(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    a: AgentSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cleanup, "IMAGE_INTERVAL", 0.3)
    older, newer = image(1), image(2)
    engine.add_image(older, done(a, 1))
    engine.add_image(newer, done(a, 2))
    engine.started(BY_HAND, done(a, 1), image=older, network="bridge")
    async with running(env):
        # The first pass finds the older image superseded, and a container holds it.
        await wait_for(lambda: image_deletes(daemon, older) >= 1, timeout=30)
        assert [b.id for b in (await builds_of(env, a)).newest.values()] == [newer]

        # Removed outside the broker.
        engine.images[:] = [i for i in engine.images if i["Id"] != newer]
        found = await builds_of(env, a)
        assert found.newest == {}
        assert [b.id for b in found.superseded] == [older]
        assert found.last == {("shared", NAME): 2}

        engine.containers[:] = [c for c in engine.containers if c["Id"] != BY_HAND]
        await wait_for(lambda: older not in ids(engine.images), timeout=30)
    assert image_deletes(daemon, newer) == 0
    assert json.loads(numbers_path(env).read_bytes()) == {
        "version": 1,
        "sessions": {a.key: {"shared": {NAME: 2}}},
    }
    assert stat.S_IMODE(numbers_path(env).stat().st_mode) == 0o600
    assert records(env, "docker.session") == []


async def test_the_last_numbers_of_ended_sessions_are_dropped(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    sessions: FakeSessions,
    a: AgentSession,
    b: AgentSession,
) -> None:
    path = write_numbers(env, numbers({a.key: {"shared": {NAME: 3}}, b.key: {"shared": {NAME: 4}}}))
    sessions.end(b)
    async with running(env):
        await wait_for(lambda: b.key not in json.loads(path.read_bytes())["sessions"])
        written = path.stat().st_ino
        await two_passes(daemon)
        # Nothing changed, so nothing was written.
        assert path.stat().st_ino == written
    assert json.loads(path.read_bytes()) == {
        "version": 1,
        "sessions": {a.key: {"shared": {NAME: 3}}},
    }
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert [p.name for p in path.parent.iterdir() if p.name.startswith(".tmp-")] == []


BROKEN_FILES = [
    pytest.param(b"{not json", False, id="not-json"),
    pytest.param(
        json.dumps({"version": 1, "sessions": {"key-a": {"shared": {NAME: "1"}}}}).encode(),
        False,
        id="not-a-number",
    ),
    pytest.param(numbers({"key-a": {"shared": {NAME: 1}}}), True, id="read-only"),
]


@pytest.mark.parametrize(("content", "read_only"), BROKEN_FILES)
async def test_a_broken_numbers_file_is_a_500_with_its_path(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    a: AgentSession,
    content: bytes,
    read_only: bool,
) -> None:
    # Higher than the file's: the number has to be written.
    engine.add_image(image(1), done(a, 2))
    path = write_numbers(env, content)
    if read_only:
        path.parent.chmod(0o500)
    try:
        with pytest.raises(Refusal) as refused:
            await builds_of(env, a)
    finally:
        path.parent.chmod(0o700)
    assert (refused.value.status, refused.value.rule) == (500, "build")
    assert f" {path} cannot be " in str(refused.value)
    assert path.read_bytes() == content
    assert [p.name for p in path.parent.iterdir()] == [NUMBERS_FILE]


async def test_without_the_numbers_file_superseded_images_stay(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    sessions: FakeSessions,
    a: AgentSession,
    b: AgentSession,
) -> None:
    engine.add_image(image(1), done(a, 1))
    engine.add_image(image(2), done(a, 2))
    engine.add_image(image(3), done(b, 1))
    path = write_numbers(env, b"{not json")
    sessions.end(b)
    async with running(env):
        await wait_for(lambda: bool(records(env, "docker.session")))
        await two_passes(daemon)
    # What the ended session had goes all the same.
    assert ids(engine.images) == [image(1), image(2)]
    assert path.read_bytes() == b"{not json"
