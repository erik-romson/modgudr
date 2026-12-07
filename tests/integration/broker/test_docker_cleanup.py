"""What goes when an agent session ends, what a broker start sweeps away, and what stays."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from modgudr.broker.app import SHUTDOWN_GRACE
from modgudr.broker.docker.identity import AgentSession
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


async def two_passes(daemon: FakeDaemon) -> None:
    """Wait until the cleanup has listed everything twice more."""

    def passes() -> int:
        return sum(
            "/containers/json?" in line and "modgudr.owner" not in line for line in daemon.lines
        )

    before = passes()
    await wait_for(lambda: passes() >= before + 2)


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
