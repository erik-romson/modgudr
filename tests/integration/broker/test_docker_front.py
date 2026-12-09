"""`docker.sock` with an in-process broker in front of a fake daemon."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from modgudr.broker.app import Broker
from modgudr.broker.audit import AuditUnavailable
from modgudr.broker.docker import front
from modgudr.broker.docker.daemon import MAX_ANSWER
from modgudr.broker.docker.refusal import Refusal
from tests.support.brokerfx import BrokerEnv, read_audit, running, wait_for
from tests.support.dockerfx import (
    INSTALL_ID,
    Client,
    FakeDaemon,
    FakeSessions,
    Message,
    agent_session,
    connect,
    raw,
    upgrade,
)
from tests.support.dockerpolicyfx import PROJECT, make_docker_env, make_project, write_project


@pytest.fixture
def project(shortdir: Path) -> Path:
    """The start directory of the session, with a scope that has one profile."""
    return Path(os.path.realpath(make_project(shortdir)))


@pytest.fixture
def sessions(project: Path) -> FakeSessions:
    return FakeSessions(agent_session(project))


@pytest.fixture
def env(shortdir: Path, project: Path, sessions: FakeSessions) -> BrokerEnv:
    return make_docker_env(
        shortdir, scoped=[project], docker_sessions=sessions, docker_install_id=INSTALL_ID
    )


@pytest.fixture
async def daemon(env: BrokerEnv) -> AsyncIterator[FakeDaemon]:
    async with FakeDaemon(env.config.user_home / "docker.sock").running() as fake:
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


def refusals(env: BrokerEnv) -> list[dict[str, object]]:
    return records(env, "denied", "bad_request", "failed")


def head(*lines: str) -> bytes:
    return "\r\n".join([*lines, "", ""]).encode()


# --- requests outside the HTTP subset ------------------------------------------------------------

CREATE = "POST /v1.47/containers/create HTTP/1.1"
CHUNKED = "Transfer-Encoding: chunked"


@pytest.mark.parametrize(
    ("data", "status"),
    [
        pytest.param(head(CREATE, "Content-Length: 2", CHUNKED) + b"{}", 400, id="cl-and-te"),
        pytest.param(head(CREATE, *["Content-Length: 2"] * 2) + b"{}", 400, id="two-cl"),
        pytest.param(head(CREATE, "Content-Length: -1"), 400, id="negative-cl"),
        pytest.param(head(CREATE, f"{CHUNKED}, identity"), 400, id="te-list"),
        pytest.param(head(CREATE, CHUNKED) + b"2;x=y\r\n{}\r\n0\r\n\r\n", 400, id="extension"),
        pytest.param(head(CREATE, "A: b", " folded"), 400, id="folded"),
        pytest.param(head("GET /v1.47/containers/../images/json HTTP/1.1"), 400, id="dot-dot"),
        pytest.param(head("GET /v1.47/%2e%2e/info HTTP/1.1"), 400, id="escaped-dot-dot"),
        pytest.param(head("GET http://d/v1.47/info HTTP/1.1"), 400, id="absolute-form"),
        pytest.param(head(CREATE, "A: " + "b" * 17 * 1024), 400, id="17-kib-head"),
        pytest.param(head(CREATE, *["A: b"] * 101), 400, id="101-headers"),
        pytest.param(
            head(CREATE, CHUNKED) + (b"10000\r\n" + b"x" * 65536 + b"\r\n") * 32 + b"0\r\n\r\n",
            413,
            id="2-mib-body",
        ),
    ],
)
async def test_a_request_outside_the_subset_is_refused(
    env: BrokerEnv, daemon: FakeDaemon, client: Client, data: bytes, status: int
) -> None:
    # What follows a refused request is never read as a request.
    await client.send(data + head("GET /_ping HTTP/1.1"))
    answer = await client.receive()
    assert answer.status == status
    assert answer.message.startswith("modgudr: ")
    assert answer.header("Connection") == "close"
    assert await client.closed()
    (record,) = records(env, "bad_request", "denied", "failed", "decision")
    assert (record["type"], record["channel"], record["op"]) == ("bad_request", "docker", "docker")
    assert (record["layer"], record["rule"], record["status"]) == ("docker", "http", status)
    assert daemon.connects == 0


# --- forwarding ----------------------------------------------------------------------------------


async def test_a_chunked_body_is_forwarded_once_with_its_length(
    daemon: FakeDaemon, client: Client
) -> None:
    await client.send(
        head(
            "GET /v1.47/info?b=2&a=x%2Fy HTTP/1.1",
            "Host: elsewhere",
            CHUNKED,
            "Content-Type: application/json",
            "User-Agent: test/1",
            "X-Registry-Auth: c2VjcmV0",
            "X-Other: y",
        )
        + b'3\r\n{"a\r\n4\r\n":1}\r\n0\r\n\r\n'
    )
    assert (await client.receive()).status == 200
    assert daemon.lines == ["GET /v1.44/_ping", "GET /v1.47/info?b=2&a=x%2Fy"]
    request = daemon.requests[1]
    assert request.body == b'{"a":1}'
    assert dict(request.headers) == {
        "Host": "docker",
        "Content-Type": "application/json",
        "User-Agent": "test/1",
        "Connection": "close",
        "Content-Length": "7",
    }


async def test_three_requests_on_one_connection(
    env: BrokerEnv, daemon: FakeDaemon, client: Client
) -> None:
    assert (await client.request("GET", "/_ping")).body == b"OK"
    assert json.loads((await client.request("GET", "/version")).body)["Version"] == "29.10.1"
    info = await client.request("GET", "/v1.47/info?x=secret")
    assert json.loads(info.body) == {"OSType": "linux", "ServerVersion": "29.10.1"}

    await wait_for(lambda: len(records(env, "completion")) == 3)
    decisions = records(env, "decision")
    assert [(r["method"], r["path"], r["apiVersion"]) for r in decisions] == [
        ("GET", "/_ping", None),
        ("GET", "/version", None),
        ("GET", "/info", "1.47"),
    ]
    for record in decisions:
        assert (record["channel"], record["op"]) == ("docker", "docker")
        assert (record["agentSession"], record["sessionKey"]) == ("s-a", "key-a")
        assert record["peerUid"] == os.getuid()
        assert "secret" not in json.dumps(record)
    completions = records(env, "completion")
    assert len({r["auditId"] for r in decisions}) == 3
    assert [r["auditId"] for r in completions] == [r["auditId"] for r in decisions]
    assert [r["status"] for r in completions] == [200, 200, 200]
    assert completions[0]["bytes"] == 2
    assert completions[2]["bytes"] == len(info.body)
    assert all(isinstance(r["durationMs"], int) for r in completions)
    assert refusals(env) == []


async def test_two_requests_in_one_send(env: BrokerEnv, daemon: FakeDaemon, client: Client) -> None:
    first = head("GET /v1.47/info HTTP/1.1", "Content-Length: 4") + b"GET "
    await client.send(first + head("GET /_ping HTTP/1.1"))
    assert json.loads((await client.receive()).body)["OSType"] == "linux"
    assert (await client.receive()).body == b"OK"
    assert daemon.lines[1:] == ["GET /v1.47/info", "GET /_ping"]
    assert daemon.requests[1].body == b"GET "
    assert len(records(env, "decision")) == 2


async def test_http_1_0_is_answered_and_closed(daemon: FakeDaemon, client: Client) -> None:
    daemon.reply("GET", "/_ping", chunks=[b"O", b"K"])
    await client.send(head("GET /_ping HTTP/1.0", "Connection: keep-alive"))
    answer = await client.receive()
    assert (answer.status, answer.body) == (200, b"OK")
    assert answer.header("Transfer-Encoding") is None
    assert await client.closed()


async def test_a_chunked_answer_stays_chunked(daemon: FakeDaemon, client: Client) -> None:
    daemon.reply("GET", "/info", chunks=[b"{}", b"\n"])
    answer = await client.request("GET", "/v1.47/info")
    assert answer.body == b"{}\n"
    assert answer.header("Transfer-Encoding") == "chunked"
    assert (await client.request("GET", "/_ping")).status == 200


async def test_an_answer_without_a_length_ends_with_the_connection(
    daemon: FakeDaemon, client: Client
) -> None:
    daemon.on("GET", "/info", raw(b"HTTP/1.1 200 OK\r\n\r\nuntil the end"))
    answer = await client.request("GET", "/v1.47/info")
    assert answer.body == b"until the end"
    assert answer.header("Connection") == "close"


async def test_a_daemon_error_is_passed_on(daemon: FakeDaemon, client: Client) -> None:
    daemon.reply("GET", "/info", {"message": "no"}, status=500)
    answer = await client.request("GET", "/v1.47/info")
    assert (answer.status, answer.message) == (500, "no")


async def test_continue_is_sent_only_after_the_head_is_allowed(
    daemon: FakeDaemon, client: Client
) -> None:
    expect = ("Expect: 100-continue", "Content-Length: 2")
    await client.send(head("GET /v1.47/info HTTP/1.1", *expect))
    assert (await client.receive(head_only=True)).first == "HTTP/1.1 100 Continue"
    await client.send(b"{}")
    assert (await client.receive()).status == 200
    assert daemon.requests[-1].body == b"{}"
    await client.send(head("POST /v1.47/commit HTTP/1.1", *expect))
    assert (await client.receive()).status == 403
    assert await client.closed()


async def test_an_idle_connection_is_closed(
    monkeypatch: pytest.MonkeyPatch, env: BrokerEnv, broker: Broker
) -> None:
    monkeypatch.setattr(front, "IDLE", 0.1)
    async with connect(env.config.docker_socket) as client:
        assert await client.closed()


# --- who is asking -------------------------------------------------------------------------------


async def test_another_uid_is_refused(
    shortdir: Path, project: Path, sessions: FakeSessions
) -> None:
    other = os.getuid() + 1
    env = make_docker_env(
        shortdir, scoped=[project], docker_sessions=sessions, peer_uid=lambda sock: other
    )
    async with (
        FakeDaemon(env.config.user_home / "docker.sock").running() as daemon,
        running(env),
        connect(env.config.docker_socket) as client,
    ):
        assert (await client.request("GET", "/_ping")).status == 403
        assert await client.closed()
        (record,) = refusals(env)
        assert (record["type"], record["rule"], record["peerUid"]) == ("denied", "uid", other)
        assert "agentSession" not in record
        assert daemon.connects == 0


async def test_a_connection_without_a_session_is_refused(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, sessions: FakeSessions
) -> None:
    sessions.next = None
    async with connect(env.config.docker_socket) as client:
        answer = await client.request("GET", "/_ping")
        assert answer.status == 403
        assert answer.message == (
            "modgudr: no Claude Code session was found for this connection; "
            "see `modgudr doctor --agent claude`"
        )
        assert await client.closed()
    (record,) = refusals(env)
    assert (record["type"], record["rule"]) == ("denied", "session")
    assert daemon.connects == 0


async def test_the_session_is_taken_at_accept(
    env: BrokerEnv, client: Client, sessions: FakeSessions
) -> None:
    assert (await client.request("GET", "/_ping")).status == 200
    sessions.next = None
    assert (await client.request("GET", "/_ping")).status == 200
    assert [r["sessionKey"] for r in records(env, "decision")] == ["key-a", "key-a"]


# --- API versions --------------------------------------------------------------------------------


@pytest.mark.parametrize(("theirs", "shared"), [("1.58", "1.57"), ("1.52", "1.52")])
async def test_the_newest_version_is_the_daemons_at_most_1_57(
    daemon: FakeDaemon, client: Client, theirs: str, shared: str
) -> None:
    daemon.api_version = theirs
    ping = await client.request("HEAD", "/_ping")
    assert (ping.status, ping.header("Api-Version")) == (200, shared)
    assert daemon.lines == ["HEAD /_ping"]
    assert (await client.request("GET", "/_ping")).header("Api-Version") == shared
    assert (await client.request("GET", f"/v{shared}/info")).header("Api-Version") == shared

    version = json.loads((await client.request("GET", "/version")).body)
    for part in (version, version["Components"][0]["Details"]):
        assert (part["ApiVersion"], part["MinAPIVersion"]) == (shared, "1.44")

    answer = await client.request("GET", "/v1.58/info")
    assert answer.status == 400
    assert answer.message == (
        f"client version 1.58 is too new. Maximum supported API version is {shared}"
    )


async def test_a_version_the_daemon_does_not_have_is_too_new(
    env: BrokerEnv, daemon: FakeDaemon, client: Client
) -> None:
    daemon.api_version = "1.52"
    answer = await client.request("GET", "/v1.53/info")
    assert (answer.status, "Maximum supported API version is 1.52" in answer.message) == (400, True)
    assert daemon.lines == ["GET /v1.44/_ping"]
    (record,) = refusals(env)
    assert (record["type"], record["rule"]) == ("bad_request", "version")
    assert (record["path"], record["apiVersion"]) == ("/info", "1.53")


@pytest.mark.parametrize("version", ["1.43", "1", "1.x", "1.047", "1.47.1"])
async def test_an_old_or_malformed_version_is_too_old(
    daemon: FakeDaemon, client: Client, version: str
) -> None:
    answer = await client.request("GET", f"/v{version}/info")
    assert answer.status == 400
    assert answer.message == (
        f"client version {version} is too old. Minimum supported API version is 1.44, "
        "please upgrade your client to a newer version"
    )
    assert daemon.connects == 0


async def test_only_ping_and_version_work_without_a_version(
    daemon: FakeDaemon, client: Client
) -> None:
    answer = await client.request("GET", "/info")
    assert (answer.status, "an API version is needed" in answer.message) == (400, True)
    assert daemon.connects == 0


async def test_the_version_is_asked_again_after_the_daemon_was_away(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, client: Client
) -> None:
    assert (await client.request("GET", "/v1.57/info")).status == 200
    daemon.path.rename(daemon.path.with_name("away.sock"))
    assert (await client.request("GET", "/v1.57/info")).status == 502
    daemon.path.with_name("away.sock").rename(daemon.path)
    daemon.api_version = "1.50"
    assert (await client.request("GET", "/v1.57/info")).status == 400


# --- routes --------------------------------------------------------------------------------------


async def test_a_route_that_is_not_allowed(
    env: BrokerEnv, daemon: FakeDaemon, client: Client
) -> None:
    answer = await client.request("POST", "/v1.47/commit", b"tar")
    assert answer.status == 403
    assert answer.message == "modgudr: POST /commit is not allowed through docker.sock"
    (record,) = refusals(env)
    assert (record["type"], record["layer"], record["rule"]) == ("denied", "docker", "route")
    assert (record["method"], record["path"], record["apiVersion"]) == ("POST", "/commit", "1.47")
    assert daemon.lines == ["GET /v1.44/_ping"]
    # The connection stays usable.
    assert (await client.request("GET", "/_ping")).status == 200


# --- the project file ----------------------------------------------------------------------------

FOUR = [
    ("HEAD", "/_ping"),
    ("GET", "/_ping"),
    ("GET", "/v1.47/version"),
    ("GET", "/v1.47/info"),
]


async def four(client: Client) -> list[Message]:
    return [await client.request(method, target) for method, target in FOUR]


def assert_refused(env: BrokerEnv, daemon: FakeDaemon, answers: list[Message], text: str) -> None:
    assert [answer.status for answer in answers] == [403] * 4
    assert all(text in answer.message for answer in answers[1:])
    found = refusals(env)
    assert [(r["type"], r["rule"]) for r in found] == [("denied", "project-file")] * 4
    assert daemon.connects == 0


async def test_an_unapproved_project_file_stops_every_request(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, client: Client, project: Path
) -> None:
    write_project(project, PROJECT)
    answers = await four(client)
    assert_refused(env, daemon, answers, f"run `modgudr trust` in `{project}`")
    broker.trust.approve(project, PROJECT.encode())
    assert [answer.status for answer in await four(client)] == [200] * 4


async def test_a_removed_project_file_stops_every_request(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, client: Client, project: Path
) -> None:
    broker.trust.approve(project, PROJECT.encode())
    assert_refused(env, daemon, await four(client), "is gone")


async def test_a_project_without_profiles_is_refused(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon, sessions: FakeSessions, shortdir: Path
) -> None:
    sessions.next = agent_session(Path(os.path.realpath(shortdir)))
    async with connect(env.config.docker_socket) as client:
        assert_refused(env, daemon, await four(client), "no Docker profiles apply")


# --- failures ------------------------------------------------------------------------------------


async def test_without_a_decision_record_nothing_is_forwarded(
    monkeypatch: pytest.MonkeyPatch, broker: Broker, daemon: FakeDaemon, client: Client
) -> None:
    async def unavailable(audit_id: str, **fields: object) -> None:
        raise AuditUnavailable("no space")

    monkeypatch.setattr(broker.audit, "decision", unavailable)
    answer = await client.request("GET", "/_ping")
    assert (answer.status, answer.message) == (503, "modgudr: the audit log cannot be written")
    assert daemon.connects == 0


async def test_a_refusal_with_500_is_recorded_as_failed(
    monkeypatch: pytest.MonkeyPatch, env: BrokerEnv, daemon: FakeDaemon, client: Client
) -> None:
    # A build context that cannot be stored is the broker's own failure, like a 502.
    message = "modgudr: the broker cannot store the build context: No space left on device"

    def full(query: object) -> Refusal:
        return Refusal(500, "build", message)

    monkeypatch.setattr(front, "check_query", full)
    answer = await client.request("POST", "/v1.47/containers/create", b"{}")
    assert (answer.status, answer.message) == (500, message)
    (record,) = refusals(env)
    assert (record["type"], record["rule"], record["status"]) == ("failed", "build", 500)
    assert record["message"] == message
    assert records(env, "decision") == []


async def test_while_the_audit_is_degraded_every_request_gets_503(
    env: BrokerEnv, broker: Broker, daemon: FakeDaemon
) -> None:
    (day,) = env.audit_dir.glob("audit-*.jsonl")
    day.chmod(0o400)
    try:
        assert not await broker.audit.event("lock", reason="test")
        for target in ("/_ping", "/v1.47/info", "/v1.47/nosuch", "/a/../b"):
            async with connect(env.config.docker_socket) as client:
                assert (await client.request("GET", target)).status == 503
        assert daemon.connects == 0
    finally:
        day.chmod(0o600)
    async with connect(env.config.docker_socket) as client:
        assert (await client.request("GET", "/_ping")).status == 200


async def test_a_missing_daemon_is_502(env: BrokerEnv) -> None:
    async with running(env), connect(env.config.docker_socket) as client:
        for target in ("/_ping", "/v1.47/info"):
            answer = await client.request("GET", target)
            assert answer.status == 502
            assert answer.message == "modgudr: the Docker daemon is not reachable"
        assert (await client.request("HEAD", "/_ping")).status == 502
    # `/info` needs the daemon's version before it can be decided.
    (failed,) = refusals(env)
    assert (failed["type"], failed["rule"], failed["path"]) == ("failed", "daemon", "/info")
    assert len(records(env, "decision")) == 2
    assert [r["status"] for r in records(env, "completion")] == [502, 502]


@pytest.mark.parametrize(
    "answer",
    [
        b"",
        b"not http\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
        b"HTTP/1.1 200 OK\r\nApi-Version: new\r\nContent-Length: 2\r\n\r\nOK",
    ],
    ids=["nothing", "not-http", "no-api-version", "bad-api-version"],
)
async def test_an_unusable_daemon_answer_is_502(
    daemon: FakeDaemon, client: Client, answer: bytes
) -> None:
    daemon.on("GET", "/_ping", raw(answer))
    assert (await client.request("GET", "/_ping")).status == 502


@pytest.mark.parametrize(
    "body", [b"[]", b"{", b" " * (MAX_ANSWER + 1)], ids=["list", "not-json", "too-large"]
)
async def test_a_version_answer_that_cannot_be_rewritten_is_502(
    daemon: FakeDaemon, client: Client, body: bytes
) -> None:
    daemon.reply("GET", "/version", body)
    assert (await client.request("GET", "/version")).status == 502
    assert (await client.request("GET", "/_ping")).status == 200


async def test_an_upgrade_nobody_asked_for_is_not_passed_on(
    daemon: FakeDaemon, client: Client
) -> None:
    daemon.on("GET", "/info", upgrade(raw(b"raw bytes")))
    assert (await client.request("GET", "/v1.47/info")).status == 502


async def test_an_answer_the_daemon_cuts_short_closes_the_connection(
    env: BrokerEnv, daemon: FakeDaemon, client: Client
) -> None:
    daemon.on("GET", "/info", raw(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort"))
    await client.send(head("GET /v1.47/info HTTP/1.1"))
    assert (await client.receive(head_only=True)).status == 200
    async with asyncio.timeout(10):
        assert await client.reader.read() == b"short"
    await wait_for(lambda: bool(records(env, "completion")))
    (completion,) = records(env, "completion")
    assert (completion["status"], completion["bytes"]) == (200, 5)
    assert completion["error"] == "the Docker daemon closed the connection"


async def test_shutdown_ends_a_request_the_daemon_does_not_answer(
    env: BrokerEnv, daemon: FakeDaemon
) -> None:
    asked = asyncio.Event()

    async def silent(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        asked.set()
        await reader.read()

    daemon.on("GET", "/info", silent)
    async with running(env) as broker, connect(env.config.docker_socket) as client:
        await client.send(head("GET /v1.47/info HTTP/1.1"))
        await asyncio.wait_for(asked.wait(), 10)
        await asyncio.wait_for(broker.shutdown(), 4)
        assert await client.closed()
    (completion,) = records(env, "completion")
    assert completion["status"] is None
