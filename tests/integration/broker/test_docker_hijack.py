"""Exec and attach through `docker.sock`: ownership, sealed profiles and the raw streams."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from modgudr.broker.app import Broker
from tests.support.brokerfx import BrokerEnv, audit_text, read_audit, running, wait_for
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
    upgrade,
)
from tests.support.dockerpolicyfx import IMAGE, make_docker_env, make_project

OTHER = "docker.io/library/redis:7@sha256:" + "1" * 64
#: Containers of session A, by profile, and one of session B.
OPEN = "aaaa" + "1" * 60
SEALED = "bbbb" + "2" * 60
DROPPED = "cccc" + "3" * 60
THEIRS = "dddd" + "4" * 60
#: The exec instance the daemon creates in OPEN.
EXEC = "eeee" + "5" * 60
START = f"/exec/{EXEC}/start"
UPGRADE = {"Connection": "Upgrade", "Upgrade": "tcp"}
#: The same as header lines.
ASK = ("Connection: Upgrade", "Upgrade: tcp")


def labels(key: str, profile: str) -> dict[str, str]:
    return {
        "modgudr.broker": INSTALL_ID,
        "modgudr.owner": key,
        "modgudr.role": "workload",
        "modgudr.profile": profile,
    }


@pytest.fixture
def project(shortdir: Path) -> Path:
    return Path(os.path.realpath(make_project(shortdir)))


@pytest.fixture
def sessions(project: Path) -> FakeSessions:
    return FakeSessions(agent_session(project))


@pytest.fixture
def env(shortdir: Path, project: Path, sessions: FakeSessions) -> BrokerEnv:
    return make_docker_env(
        shortdir,
        scoped=[project],
        profiles={"shared": {"images": [IMAGE]}, "closed": {"images": [OTHER], "sealed": True}},
        docker_sessions=sessions,
        docker_install_id=INSTALL_ID,
    )


@pytest.fixture
async def daemon(env: BrokerEnv) -> AsyncIterator[FakeDaemon]:
    async with FakeDaemon(env.config.user_home / "docker.sock").running() as fake:
        engine = FakeEngine(fake)
        engine.add(OPEN, "open", labels("key-a", "shared"))
        engine.add(SEALED, "sealed", labels("key-a", "closed"))
        engine.add(DROPPED, "dropped", labels("key-a", "no-longer-there"))
        engine.add(THEIRS, "theirs", labels("key-b", "shared"))
        fake.reply("POST", f"/containers/{OPEN}/exec", {"Id": EXEC}, status=201)
        yield fake


@pytest.fixture
async def broker(env: BrokerEnv, daemon: FakeDaemon) -> AsyncIterator[Broker]:
    async with running(env) as b:
        yield b


@pytest.fixture
async def client(env: BrokerEnv, broker: Broker) -> AsyncIterator[Client]:
    async with connect(env.config.docker_socket) as c:
        yield c


def records(env: BrokerEnv, *types: str) -> list[dict[str, object]]:
    return [r for r in read_audit(env.audit_dir) if r["type"] in types]


async def stream_record(env: BrokerEnv) -> dict[str, object]:
    """The completion record of the one raw stream."""

    def found() -> list[dict[str, object]]:
        return [r for r in records(env, "completion") if "endCause" in r]

    await wait_for(lambda: bool(found()))
    (record,) = found()
    return record


async def call(
    env: BrokerEnv, method: str, target: str, body: object = None, **headers: str
) -> Message:
    """One request on a connection of its own."""
    content = None if body is None else json.dumps(body).encode()
    async with connect(env.config.docker_socket) as client:
        return await client.request(method, f"/v1.47{target}", content, **headers)


async def create_exec(env: BrokerEnv, **body: object) -> None:
    answer = await call(env, "POST", "/containers/open/exec", {"Cmd": ["cat"], **body})
    assert (answer.status, json.loads(answer.body)) == (201, {"Id": EXEC})


def start_request(*headers: str) -> bytes:
    """An attached exec start."""
    lines = [f"POST /v1.47{START} HTTP/1.1", "Content-Length: 16", *headers, "", ""]
    return "\r\n".join(lines).encode() + b'{"Detach":false}'


async def echo(
    request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    """Send everything back, and a last word after the client's half-close."""
    while data := await reader.read(64 * 1024):
        writer.write(data)
        await writer.drain()
    writer.write(b"bye")
    await writer.drain()


class Hold:
    """Keeps a stream open and silent until the proxy closes it."""

    def __init__(self) -> None:
        self.closed = asyncio.Event()

    async def __call__(
        self, request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        with contextlib.suppress(ConnectionError):
            await reader.read()
        self.closed.set()


# --- exec create ---------------------------------------------------------------------------------


async def test_an_exec_create_is_checked_forwarded_and_audited(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon
) -> None:
    body = {"Cmd": ["id", "-u"], "Env": ["PGPASSWORD=hunter2"], "User": "app", "WorkingDir": "/w"}
    await create_exec(env, **body, Privileged=False, DetachKeys="")
    request = daemon.requests[-1]
    assert request.first == f"POST /v1.47/containers/{OPEN}/exec HTTP/1.1"
    assert request.header("Content-Type") == "application/json"
    assert json.loads(request.body) == body
    (decision,) = records(env, "decision")
    assert (decision["statement"], decision["user"], decision["workingDir"]) == (
        "id -u",
        "app",
        "/w",
    )
    assert decision["envNames"] == ["PGPASSWORD"]
    assert "hunter2" not in audit_text(env.audit_dir)


async def test_a_refused_exec_create_does_not_reach_the_daemon(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon
) -> None:
    target = "/containers/open/exec"
    answer = await call(env, "POST", target, {"Cmd": ["id"], "Privileged": True})
    assert (answer.status, answer.message) == (403, "modgudr: Privileged is not allowed")
    assert (await call(env, "POST", target)).status == 400
    assert (await call(env, "POST", f"{target}?x=1", {"Cmd": ["id"]})).status == 403
    answer = await call(env, "POST", "/containers/theirs/exec", {"Cmd": ["id"]})
    assert (answer.status, answer.message) == (404, "No such container: theirs")
    assert not [line for line in daemon.lines if line.startswith("POST")]
    refused = records(env, "denied", "bad_request", "decision")
    assert [r["rule"] for r in refused] == ["exec", "exec", "query", "ownership"]


async def test_an_exec_create_answer_without_an_id_is_502(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon
) -> None:
    daemon.reply("POST", f"/containers/{OPEN}/exec", {}, status=201)
    assert (await call(env, "POST", "/containers/open/exec", {"Cmd": ["id"]})).status == 502


# --- sealed profiles -----------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["sealed", "dropped"])
async def test_nothing_gets_into_a_sealed_container(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, name: str
) -> None:
    """Nor into one whose profile is gone: nothing says that it was not sealed."""
    answers = [await call(env, "POST", f"/containers/{name}/exec", {"Cmd": ["id"]})]
    for value in ("1", "true", "yes", "no"):
        target = f"/containers/{name}/attach?stream=1&stdin={value}"
        answers.append(await call(env, "POST", target, **UPGRADE))
    assert [answer.status for answer in answers] == [403] * 5
    assert [r["rule"] for r in records(env, "denied")] == ["sealed"] * 5
    assert not [line for line in daemon.lines if line.startswith("POST")]


@pytest.mark.parametrize("query", ["stream=1&stdin=0&stdout=1", "stream=1&stdout=1"])
async def test_the_output_of_a_sealed_container_can_be_attached(
    env: BrokerEnv, client: Client, daemon: FakeDaemon, query: str
) -> None:
    daemon.on("POST", f"/containers/{SEALED}/attach", upgrade(raw(b"output")))
    answer = await client.request("POST", f"/v1.47/containers/sealed/attach?{query}", **UPGRADE)
    assert answer.status == 101
    async with asyncio.timeout(10):
        assert await client.reader.read() == b"output"
    assert daemon.lines[-1] == f"POST /v1.47/containers/{SEALED}/attach?{query}"


# --- exec ids ------------------------------------------------------------------------------------


async def test_an_exec_id_works_only_for_the_session_that_created_it(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, sessions: FakeSessions, project: Path
) -> None:
    daemon.reply("GET", f"/exec/{EXEC}/json", {"ID": EXEC, "ExitCode": 3})
    daemon.reply("POST", f"/exec/{EXEC}/resize")

    async def use(exec_id: str) -> list[Message]:
        return [
            await call(env, "POST", f"/exec/{exec_id}/start", {"Detach": False}, **UPGRADE),
            await call(env, "GET", f"/exec/{exec_id}/json"),
            await call(env, "POST", f"/exec/{exec_id}/resize?h=24&w=80"),
        ]

    await create_exec(env)
    before = len(daemon.requests)
    unknown = "f" * 64
    answers = await use(unknown)
    sessions.next = agent_session(project, "b")
    answers += await use(EXEC)
    assert [(answer.status, answer.message) for answer in answers] == [
        (404, f"No such exec instance: {exec_id}") for exec_id in (unknown, EXEC) for _ in range(3)
    ]
    assert len(daemon.requests) == before

    sessions.next = agent_session(project)
    assert json.loads((await call(env, "GET", f"/exec/{EXEC}/json")).body)["ExitCode"] == 3
    assert (await call(env, "POST", f"/exec/{EXEC}/resize?h=24&w=80")).status == 200
    assert daemon.lines[before:] == [
        f"GET /v1.47/exec/{EXEC}/json",
        f"POST /v1.47/exec/{EXEC}/resize?h=24&w=80",
    ]


async def test_a_detached_start_is_an_ordinary_request(
    env: BrokerEnv, daemon: FakeDaemon, client: Client
) -> None:
    await create_exec(env)
    daemon.reply("POST", START)
    assert (await client.request("POST", f"/v1.47{START}", b'{"Detach":true}')).status == 200
    request = daemon.requests[-1]
    assert (request.header("Upgrade"), json.loads(request.body)) == (None, {"Detach": True})
    # The connection stays usable.
    assert (await client.request("GET", "/_ping")).status == 200


# --- raw streams ---------------------------------------------------------------------------------


async def test_a_stream_passes_bytes_and_half_closes_both_ways(
    env: BrokerEnv, daemon: FakeDaemon, client: Client
) -> None:
    await create_exec(env)
    daemon.on("POST", START, upgrade(echo))
    # The first input comes right behind the request.
    await client.send(start_request(*ASK) + b"first-input")
    head = await client.receive()
    assert (head.status, head.header("Connection"), head.header("Upgrade")) == (
        101,
        "Upgrade",
        "tcp",
    )
    async with asyncio.timeout(10):
        assert await client.reader.readexactly(11) == b"first-input"
        # Not HTTP any more, whatever it looks like.
        more = b"GET /_ping HTTP/1.1\r\n\r\n" + bytes(range(256)) * 1024
        await client.send(more)
        assert await client.reader.readexactly(len(more)) == more
        client.writer.write_eof()
        assert await client.reader.read() == b"bye"
    request = daemon.requests[-1]
    assert (request.header("Connection"), request.header("Upgrade")) == ("Upgrade", "tcp")
    assert json.loads(request.body) == {"Detach": False}
    record = await stream_record(env)
    assert (record["status"], record["endCause"]) == (101, "daemon")
    assert (record["bytesFromClient"], record["bytes"]) == (11 + len(more), 11 + len(more) + 3)
    assert isinstance(record["durationMs"], int)
    assert "first-input" not in audit_text(env.audit_dir)


async def test_attach_with_stdin(env: BrokerEnv, daemon: FakeDaemon, client: Client) -> None:
    daemon.on("POST", f"/containers/{OPEN}/attach", upgrade(echo))
    query = "stream=1&stdin=1&stdout=1&stderr=1&logs=1&detachKeys=ctrl-x"
    target = f"/v1.47/containers/open/attach?{query}"
    assert (await client.request("POST", target, **UPGRADE)).status == 101
    await client.send(b"input")
    client.writer.write_eof()
    async with asyncio.timeout(10):
        assert await client.reader.read() == b"inputbye"
    assert daemon.lines[-1] == f"POST /v1.47/containers/{OPEN}/attach?{query}"
    assert daemon.requests[-1].body == b""


@pytest.mark.parametrize(
    "headers",
    [(), ("Upgrade: tcp",), ("Connection: Upgrade",), ("Connection: Upgrade", "Upgrade: h2c")],
)
async def test_without_the_upgrade_headers_a_start_is_400(
    env: BrokerEnv, daemon: FakeDaemon, client: Client, headers: tuple[str, ...]
) -> None:
    await create_exec(env)
    before = len(daemon.requests)
    # What follows is input for the stream that the client expected, not a request.
    await client.send(start_request(*headers) + b"DELETE /v1.47/containers/open HTTP/1.1\r\n\r\n")
    answer = await client.receive()
    assert (answer.status, answer.header("Connection")) == (400, "close")
    assert await client.closed()
    assert len(daemon.requests) == before
    (record,) = records(env, "bad_request", "denied")
    assert (record["type"], record["rule"]) == ("bad_request", "upgrade")


async def test_attach_without_the_upgrade_headers_is_400(env: BrokerEnv, broker: Broker) -> None:
    assert (await call(env, "POST", "/containers/open/attach?stream=1&stdout=1")).status == 400


async def test_another_answer_than_101_is_an_ordinary_answer(
    env: BrokerEnv, daemon: FakeDaemon, client: Client
) -> None:
    await create_exec(env)
    daemon.reply("POST", START, {"message": "the container is paused"}, status=409)
    await client.send(start_request(*ASK) + b"GET /_ping HTTP/1.1\r\n\r\n")
    answer = await client.receive()
    assert (answer.status, answer.message) == (409, "the container is paused")
    assert answer.header("Connection") == "close"
    assert await client.closed()
    assert daemon.lines[-1] == f"POST /v1.47{START}"
    assert not [r for r in records(env, "completion") if "endCause" in r]


async def test_a_101_to_logs_closes_both_connections(
    env: BrokerEnv, daemon: FakeDaemon, client: Client
) -> None:
    hold = Hold()
    daemon.on("GET", f"/containers/{OPEN}/logs", upgrade(hold))
    answer = await client.request("GET", "/v1.47/containers/open/logs?stdout=1")
    assert (answer.status, answer.header("Connection")) == (502, "close")
    assert await client.closed()
    async with asyncio.timeout(2):
        await hold.closed.wait()


async def test_a_stream_ends_with_its_session(
    env: BrokerEnv, daemon: FakeDaemon, client: Client, sessions: FakeSessions, project: Path
) -> None:
    await create_exec(env)
    hold = Hold()
    daemon.on("POST", START, upgrade(hold))
    await client.send(start_request(*ASK) + b"input")
    assert (await client.receive()).status == 101
    assert not hold.closed.is_set()
    sessions.end(agent_session(project))
    async with asyncio.timeout(2):
        assert await client.reader.read() == b""
        await hold.closed.wait()
    record = await stream_record(env)
    assert (record["status"], record["endCause"]) == (101, "session-end")
    assert (record["bytesFromClient"], record["bytes"]) == (5, 0)


async def test_a_stream_ends_at_shutdown(env: BrokerEnv, daemon: FakeDaemon) -> None:
    hold = Hold()
    daemon.on("POST", START, upgrade(hold))
    async with running(env) as broker, connect(env.config.docker_socket) as client:
        await create_exec(env)
        await client.send(start_request(*ASK))
        assert (await client.receive()).status == 101
        await asyncio.wait_for(broker.shutdown(), 4)
        assert await client.closed()
        async with asyncio.timeout(2):
            await hold.closed.wait()
    record = await stream_record(env)
    assert (record["status"], record["endCause"]) == (101, "shutdown")


async def test_a_client_that_leaves_ends_the_stream(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon
) -> None:
    async def talk(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        # Until the proxy closes the connection.
        while True:
            writer.write(b"x" * 1024)
            await writer.drain()
            await asyncio.sleep(0.01)

    await create_exec(env)
    daemon.on("POST", START, upgrade(talk))
    async with connect(env.config.docker_socket) as client:
        await client.send(start_request(*ASK))
        assert (await client.receive()).status == 101
    assert (await stream_record(env))["endCause"] == "client"


async def test_output_survives_input_the_daemon_no_longer_takes(
    env: BrokerEnv, daemon: FakeDaemon, client: Client
) -> None:
    """A process that ends without reading all its input still gets its output to the client."""
    # Fits in the buffers on the way while the client reads nothing.
    output = bytes(range(250)) * 400
    go_on, left = asyncio.Event(), asyncio.Event()

    async def leave(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await go_on.wait()
        writer.write(output)
        writer.close()
        await writer.wait_closed()
        left.set()

    await create_exec(env)
    daemon.on("POST", START, upgrade(leave))
    await client.send(start_request(*ASK))
    assert (await client.receive()).status == 101
    client.writer.transport.pause_reading()
    go_on.set()
    await asyncio.wait_for(left.wait(), 10)
    await client.send(b"more input")
    client.writer.transport.resume_reading()
    async with asyncio.timeout(10):
        assert await client.reader.read() == output
    record = await stream_record(env)
    assert (record["endCause"], record["bytes"]) == ("daemon", len(output))
