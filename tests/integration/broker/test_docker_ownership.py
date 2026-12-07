"""The container endpoints of `docker.sock`: a session sees and touches only its own workloads."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from collections.abc import AsyncIterator
from pathlib import Path
from urllib.parse import parse_qs, quote

import pytest

from modgudr.broker.app import Broker
from tests.support.brokerfx import BrokerEnv, read_audit, running, wait_for
from tests.support.dockerfx import (
    INSTALL_ID,
    Client,
    FakeDaemon,
    FakeEngine,
    FakeSessions,
    Message,
    agent_session,
    connect,
    raw,
)
from tests.support.dockerpolicyfx import make_docker_env, make_project

A = "aaaa" + "1" * 60
B = "bbbb" + "2" * 60
#: Two containers whose ids start alike, one of each session.
A_TWIN = "cccc" + "3" * 60
B_TWIN = "cccc" + "4" * 60
FORGED = "dddd" + "5" * 60
PLAIN = "eeee" + "6" * 60


def owned_by(key: str, broker: str = INSTALL_ID) -> dict[str, str]:
    return {"modgudr.broker": broker, "modgudr.owner": key, "modgudr.role": "workload"}


@pytest.fixture
def project(shortdir: Path) -> Path:
    return Path(os.path.realpath(make_project(shortdir)))


@pytest.fixture
def env(shortdir: Path, project: Path) -> BrokerEnv:
    sessions = FakeSessions(agent_session(project))
    return make_docker_env(
        shortdir, scoped=[project], docker_sessions=sessions, docker_install_id=INSTALL_ID
    )


@pytest.fixture
async def daemon(env: BrokerEnv) -> AsyncIterator[FakeDaemon]:
    async with FakeDaemon(env.config.user_home / "docker.sock").running() as fake:
        yield fake


@pytest.fixture
def engine(daemon: FakeDaemon) -> FakeEngine:
    engine = FakeEngine(daemon)
    engine.add(A, "mine", owned_by("key-a"))
    engine.add(B, "theirs", owned_by("key-b"))
    engine.add(A_TWIN, "mine-twin", {**owned_by("key-a"), "org.testcontainers": "true"})
    engine.add(B_TWIN, "theirs-twin", owned_by("key-b"))
    # An image label can name the owner, but not the install id.
    engine.add(FORGED, "forged", owned_by("key-a", broker="f" * 32))
    engine.add(PLAIN, "plain", {})
    return engine


@pytest.fixture
async def broker(env: BrokerEnv, engine: FakeEngine) -> AsyncIterator[Broker]:
    async with running(env) as b:
        yield b


@pytest.fixture
async def client(env: BrokerEnv, broker: Broker) -> AsyncIterator[Client]:
    async with connect(env.config.docker_socket) as c:
        yield c


def records(env: BrokerEnv, *types: str) -> list[dict[str, object]]:
    return [r for r in read_audit(env.audit_dir) if r["type"] in types]


async def call(env: BrokerEnv, method: str, target: str) -> Message:
    """One request on a connection of its own."""
    async with connect(env.config.docker_socket) as client:
        return await client.request(method, f"/v1.47{target}")


def forwarded(daemon: FakeDaemon) -> list[str]:
    """What reached the daemon, without the broker's own `_ping`."""
    return [line for line in daemon.lines if line != "GET /v1.44/_ping"]


ENDPOINTS = [
    ("GET", "/containers/{}/json"),
    ("POST", "/containers/{}/start"),
    ("POST", "/containers/{}/stop"),
    ("POST", "/containers/{}/kill"),
    ("POST", "/containers/{}/wait"),
    ("GET", "/containers/{}/logs"),
    ("POST", "/containers/{}/resize"),
    ("DELETE", "/containers/{}?force=1"),
]


@pytest.mark.parametrize(
    "ref", ["theirs", B, B[:12], B[:4]], ids=["name", "full-id", "prefix-12", "prefix-4"]
)
async def test_another_sessions_container_does_not_exist(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, ref: str
) -> None:
    for method, target in ENDPOINTS:
        answer = await call(env, method, target.format(ref))
        assert (answer.status, answer.message) == (404, f"No such container: {ref}"), target
    assert forwarded(daemon) == [f"GET /v1.44/containers/{ref}/json"] * len(ENDPOINTS)
    denied = records(env, "denied", "bad_request", "failed", "decision")
    assert [(r["type"], r["rule"], r["status"]) for r in denied] == [
        ("denied", "ownership", 404)
    ] * len(ENDPOINTS)


@pytest.mark.parametrize("ref", ["cccc", "forged", FORGED, "plain", "nosuch"])
async def test_what_is_not_surely_owned_does_not_exist(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, ref: str
) -> None:
    for method, target in ENDPOINTS:
        answer = await call(env, method, target.format(ref))
        assert (answer.status, answer.message) == (404, f"No such container: {ref}"), target
    assert forwarded(daemon) == [f"GET /v1.44/containers/{ref}/json"] * len(ENDPOINTS)


@pytest.mark.parametrize("ref", ["mine", A, A[:4]], ids=["name", "full-id", "prefix"])
async def test_an_owned_container_is_asked_for_by_its_full_id(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, ref: str
) -> None:
    requests = [
        ("POST", f"/containers/{ref}/start", f"/containers/{A}/start"),
        ("POST", f"/containers/{ref}/stop?t=1", f"/containers/{A}/stop?t=1"),
        ("POST", f"/containers/{ref}/stop?signal=SIGINT", f"/containers/{A}/stop?signal=SIGINT"),
        ("POST", f"/containers/{ref}/kill?signal=SIGKILL", f"/containers/{A}/kill?signal=SIGKILL"),
        ("POST", f"/containers/{ref}/kill?signal=9", f"/containers/{A}/kill?signal=9"),
        ("POST", f"/containers/{ref}/resize?h=24&w=80", f"/containers/{A}/resize?h=24&w=80"),
        ("DELETE", f"/containers/{ref}?force=1", f"/containers/{A}?force=1&v=1"),
        ("DELETE", f"/containers/{ref}?v=0", f"/containers/{A}?v=1"),
        ("DELETE", f"/containers/{ref}", f"/containers/{A}?v=1"),
    ]
    for method, target, _ in requests:
        assert (await call(env, method, target)).status == 204, target
    sent = [line for line in forwarded(daemon) if "/v1.47/" in line]
    assert sent == [f"{method} /v1.47{target}" for method, _, target in requests]
    inspected = await call(env, "GET", f"/containers/{ref}/json?size=1")
    assert json.loads(inspected.body)["Id"] == A
    assert forwarded(daemon)[-1] == f"GET /v1.47/containers/{A}/json?size=1"
    assert len(records(env, "decision")) == len(requests) + 1


async def test_the_daemon_gets_no_body(daemon: FakeDaemon, client: Client) -> None:
    answer = await client.request(
        "POST", "/v1.47/containers/mine/start", b'{"Privileged":true}', Content_Type="a/b"
    )
    assert answer.status == 204
    request = daemon.requests[-1]
    assert (request.body, request.header("Content-Type")) == (b"", None)
    # The connection stays usable.
    assert (await client.request("GET", "/_ping")).status == 200


@pytest.mark.parametrize(
    ("method", "target", "status"),
    [
        ("DELETE", "/containers/mine?link=1", 403),
        ("POST", "/containers/mine/start?detachKeys=x", 403),
        ("GET", "/containers/mine/logs?x=1", 403),
        ("GET", "/containers/json?x=1", 403),
        ("POST", "/containers/mine/kill?signal=SIGFOO", 400),
        ("POST", "/containers/mine/kill?signal=19", 400),
        ("POST", "/containers/mine/wait?condition=healthy", 400),
        ("POST", "/containers/mine/stop?t=1&t=2", 400),
        ("GET", "/containers/json?filters=notjson", 400),
        ("GET", "/containers/json?filters=%5B%5D", 400),
        ("GET", "/containers/json?filters=%7B%22label%22%3A1%7D", 400),
        ("GET", f"/containers/json?filters={quote(json.dumps({'before': ['theirs']}))}", 403),
        ("GET", f"/containers/json?filters={quote(json.dumps({'since': {'theirs': True}}))}", 403),
    ],
)
async def test_a_refused_query_reaches_nothing(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, method: str, target: str, status: int
) -> None:
    answer = await call(env, method, target)
    assert (answer.status, answer.message.startswith("modgudr: ")) == (status, True)
    assert forwarded(daemon) == []
    (record,) = records(env, "denied", "bad_request", "decision")
    assert record["rule"] == "query"


@pytest.mark.parametrize(
    ("method", "target"),
    [
        ("GET", "/containers/mine/top"),
        ("GET", "/containers/mine/stats"),
        ("GET", "/containers/mine/archive"),
        ("POST", "/containers/mine/restart"),
        ("POST", "/containers/mine/rename"),
        ("POST", "/containers/mine"),
        ("DELETE", "/containers/mine/json"),
    ],
)
async def test_other_endpoints_stay_refused(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, method: str, target: str
) -> None:
    answer = await call(env, method, target)
    assert (answer.status, "is not allowed through docker.sock" in answer.message) == (403, True)
    assert forwarded(daemon) == []


def listed(answer: Message) -> list[str]:
    assert answer.status == 200, answer.body
    return [item["Id"] for item in json.loads(answer.body)]


def filtering(filters: object) -> str:
    return f"/containers/json?all=1&filters={quote(json.dumps(filters))}"


async def test_the_list_holds_only_the_sessions_workloads(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon
) -> None:
    assert listed(await call(env, "GET", "/containers/json?all=1")) == [A, A_TWIN]
    query = parse_qs(forwarded(daemon)[-1].partition("?")[2])
    assert query["all"] == ["1"]
    assert sorted(json.loads(query["filters"][0])["label"]) == [
        f"modgudr.broker={INSTALL_ID}",
        "modgudr.owner=key-a",
        "modgudr.role=workload",
    ]
    # Both forms of a filter: the Docker CLI sends the second.
    for form in (["modgudr.owner=key-b"], {"modgudr.owner=key-b": True}):
        assert listed(await call(env, "GET", filtering({"label": form}))) == []
    for form in (["org.testcontainers=true"], {"org.testcontainers=true": True}):
        assert listed(await call(env, "GET", filtering({"label": form}))) == [A_TWIN]


async def test_what_the_daemon_lists_beyond_the_filter_is_dropped(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    everything = [*engine.containers, {"Id": "f" * 64, "Labels": None}]
    daemon.reply("GET", "/containers/json", everything)
    assert listed(await call(env, "GET", "/containers/json")) == [A, A_TWIN]


@pytest.mark.parametrize("body", [b"{}", b"not json", b'[{"Labels":"x"}]'])
async def test_an_unusable_list_is_502(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, body: bytes
) -> None:
    daemon.reply("GET", "/containers/json", body)
    assert (await call(env, "GET", "/containers/json")).status == 502


@pytest.mark.parametrize(
    "answer",
    [
        b"HTTP/1.1 500 No\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
    ],
    ids=["error", "no-id"],
)
async def test_an_unusable_lookup_is_502(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, answer: bytes
) -> None:
    daemon.on("GET", "/containers/mine/json", raw(answer))
    assert (await call(env, "POST", "/containers/mine/start")).status == 502
    assert records(env, "decision") == []


async def test_followed_logs_end_when_the_client_closes(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon
) -> None:
    closed = asyncio.Event()

    async def follow(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n")
        await writer.drain()
        # Nothing more is written, so only the close can end this.
        with contextlib.suppress(ConnectionError):
            await reader.read()
        closed.set()

    daemon.on("GET", f"/containers/{A}/logs", follow)
    async with connect(env.config.docker_socket) as client:
        await client.send(b"GET /v1.47/containers/mine/logs?follow=1&stdout=1 HTTP/1.1\r\n\r\n")
        head = await client.receive(head_only=True)
        assert (head.status, head.header("Connection")) == (200, "close")
        async with asyncio.timeout(10):
            assert await client.reader.readexactly(10) == b"5\r\nfirst\r\n"
        assert not closed.is_set()
    async with asyncio.timeout(2):
        await closed.wait()
    await wait_for(lambda: bool(records(env, "completion")))
    (completion,) = records(env, "completion")
    assert (completion["status"], completion["bytes"]) == (200, 5)


async def test_wait_before_start_returns_when_the_daemon_answers(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon
) -> None:
    exited = asyncio.Event()

    async def wait(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        await writer.drain()
        await exited.wait()
        writer.write(b'10\r\n{"StatusCode":0}\r\n0\r\n\r\n')
        await writer.drain()

    daemon.on("POST", f"/containers/{A}/wait", wait)
    async with connect(env.config.docker_socket) as client:
        await client.send(b"POST /v1.47/containers/mine/wait?condition=next-exit HTTP/1.1\r\n\r\n")
        # The head comes at once: `docker run` waits for it before it starts the container.
        assert (await client.receive(head_only=True)).status == 200
        assert (await call(env, "POST", "/containers/mine/start")).status == 204
        exited.set()
        async with asyncio.timeout(10):
            assert await client.reader.read() == b'10\r\n{"StatusCode":0}\r\n0\r\n\r\n'
    assert f"POST /v1.47/containers/{A}/wait?condition=next-exit" in daemon.lines


async def test_shutdown_ends_a_stream(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    asked = asyncio.Event()

    async def silent(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        asked.set()
        await reader.read()

    daemon.on("POST", f"/containers/{A}/wait", silent)
    async with running(env) as broker, connect(env.config.docker_socket) as client:
        await client.send(b"POST /v1.47/containers/mine/wait HTTP/1.1\r\n\r\n")
        await asyncio.wait_for(asked.wait(), 10)
        await asyncio.wait_for(broker.shutdown(), 4)
        assert await client.closed()
    (completion,) = records(env, "completion")
    assert completion["status"] is None
