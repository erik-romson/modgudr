"""`POST /build` through `docker.sock` against the fake daemon: what the daemon gets, what the
client sees, and how each build ends."""

from __future__ import annotations

import asyncio
import io
import json
import os
import re
import tarfile
import threading
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, cast
from urllib.parse import parse_qsl, urlencode

import pytest
import yaml

from modgudr.broker.app import SHUTDOWN_GRACE, Broker
from modgudr.broker.audit import AuditUnavailable
from modgudr.broker.docker import builds, context, front, labels
from modgudr.broker.docker.builds import STAGES_REMOVED, error_message, volume_line
from modgudr.broker.docker.context import DOCKERFILE, IGNORED
from modgudr.broker.docker.dockerfile import read_dockerfile
from modgudr.broker.docker.http import encode_chunk
from modgudr.broker.docker.identity import AgentSession
from modgudr.broker.docker.images import parse_image
from modgudr.broker.docker.model import Profile
from tests.support.brokerfx import (
    BrokerEnv,
    audit_text,
    read_audit,
    running,
    wait_for,
    write_file,
)
from tests.support.dockerfx import (
    INSTALL_ID,
    Client,
    FakeDaemon,
    FakeEngine,
    FakeSessions,
    Handler,
    Message,
    agent_session,
    connect,
)
from tests.support.dockerpolicyfx import IMAGE, SHARED, make_docker_env, make_project

NAME = "shop-server:local"
RELAY = "shop-relay:local"
WEB = "shop-web:local"
FAST = "shop-fast:local"
TINY = "shop-tiny:local"
PROFILES: Mapping[str, object] = {
    "shop": {"images": [IMAGE], "builds": [NAME, RELAY, WEB]},
    "fast": {"images": [IMAGE], "builds": [FAST], "cpus": 1.5},
    "tiny": {"images": [IMAGE], "builds": [TINY], "cpus": 0.001},
}
LIMITS = {"maxContext": "8MiB", "timeoutMinutes": 1, "maxImages": 2}
#: The company's `memory`, 4GiB, as the daemon gets it.
MEMORY = str(4 * 1024**3)
REF = parse_image(IMAGE)
#: The id that the fake engine gives every image that it inspects.
ZERO = "sha256:" + "0" * 64
INSPECT = f"/images/{REF.pinned}/json"
ARCH = "arm64"

DOCKERFILE_TEXT = """\
FROM alpine:3.22 AS build
RUN echo built > /out
FROM alpine:3.22
COPY --from=build /out /out
"""
FILES = {"app.txt": b"app\n"}
BUILD_PATH = "/v1.44/build"


def tar(dockerfile: str = DOCKERFILE_TEXT, files: Mapping[str, bytes] = FILES) -> bytes:
    """A build context as the Docker CLI sends it: the files and `Dockerfile`."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, content in {**files, "Dockerfile": dockerfile.encode()}.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


CONTEXT = tar()


def untar(data: bytes) -> dict[str, bytes]:
    """The files of a tar, in order."""
    found: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            content = archive.extractfile(member)
            found[member.name] = content.read() if content else b""
    return found


def target(**changes: str | None) -> str:
    """The target of a build as the CLI asks for it; a None value leaves the key out."""
    query = {"dockerfile": "Dockerfile", "t": NAME, "version": "1", **changes}
    return "/v1.47/build?" + urlencode({k: v for k, v in query.items() if v is not None})


def query_of(request: Message) -> list[tuple[str, str]]:
    return parse_qsl(request.first.split(" ")[1].partition("?")[2], keep_blank_values=True)


def messages(body: bytes) -> list[dict[str, Any]]:
    return [json.loads(line) for line in body.split(b"\r\n") if line]


def stream_line(text: str) -> dict[str, str]:
    return {"stream": f"modgudr: {text}\n"}


def error_line(message: str) -> dict[str, Any]:
    return json.loads(error_message(message))


def image_id(number: int) -> str:
    return f"sha256:{number:064x}"


# --- the daemon's builder ------------------------------------------------------------------------

#: The marks after a `FROM`, as the broker writes them.
_MARKS = re.compile(r'([A-Za-z0-9._/-]+)="([^"]*)"')


@dataclass
class Builder:
    """The daemon's `POST /build`: each build makes a stage with the marks of the Dockerfile, and
    the target's image with the query's labels on top, and then answers with `output`."""

    engine: FakeEngine
    #: What the daemon sends after its head; None: the lines of a build that worked.
    output: list[bytes] | None = None
    #: False: the daemon closes the connection without the last chunk.
    ends: bool = True
    #: Awaited after the images are made and before the answer.
    before: Callable[[], Awaitable[object]] | None = None
    #: Each build's request, and the stage and the target's image it made.
    requests: list[Message] = field(default_factory=list[Message])
    stages: list[str] = field(default_factory=list[str])
    done: list[str] = field(default_factory=list[str])
    _made: int = 0x100

    def __post_init__(self) -> None:
        self.engine.daemon.on("POST", "/build", self.handle)

    def _new_id(self) -> str:
        self._made += 1
        return image_id(self._made)

    async def handle(
        self, request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.requests.append(request)
        text = untar(request.body)[DOCKERFILE].decode()
        marks_line = next(line for line in text.splitlines() if line.startswith("LABEL modgudr."))
        stage_marks = dict(_MARKS.findall(marks_line))
        stage, done = self._new_id(), self._new_id()
        self.engine.add_image(stage, stage_marks)
        query = dict(query_of(request))
        self.engine.add_image(done, {**stage_marks, **json.loads(query["labels"])}, parent=stage)
        self.stages.append(stage)
        self.done.append(done)
        if self.before is not None:
            await self.before()
        output = self.output if self.output is not None else succeeded(done)
        writer.write(
            b"HTTP/1.1 200 OK\r\nApi-Version: 1.57\r\nContent-Type: application/json\r\n"
            b"Server: Docker/fake\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        )
        for chunk in output:
            writer.write(encode_chunk(chunk))
            await writer.drain()
        if self.ends:
            writer.write(encode_chunk(b""))
        await writer.drain()


def succeeded(done: str) -> list[bytes]:
    """The output of a build that worked."""
    return [
        b'{"stream":"Step 1/4 : FROM 0000\\n"}\r\n',
        json.dumps({"aux": {"ID": done}}).encode() + b"\r\n",
        json.dumps({"stream": f"Successfully built {done[7:19]}\n"}).encode() + b"\r\n",
    ]


FAILED = [
    b'{"stream":"Step 2/4 : RUN echo built \\u003e /out\\n"}\r\n',
    b'{"errorDetail":{"code":1,"message":"The command returned a non-zero code: 1"},'
    b'"error":"The command returned a non-zero code: 1"}\r\n',
]


def silent(closed: asyncio.Event) -> Handler:
    """A daemon that says nothing until the broker closes the connection."""

    async def handler(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await reader.read()
        closed.set()

    return handler


# --- fixtures ------------------------------------------------------------------------------------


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
def ceiling() -> Mapping[str, object]:
    return {"builds": LIMITS}


@pytest.fixture
def profiles() -> Mapping[str, object]:
    return PROFILES


@pytest.fixture
def env(
    shortdir: Path,
    project: Path,
    sessions: FakeSessions,
    ceiling: Mapping[str, object],
    profiles: Mapping[str, object],
) -> BrokerEnv:
    return make_docker_env(
        shortdir,
        scoped=[project],
        profiles=profiles,
        ceiling=ceiling,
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
    return FakeEngine(daemon)


@pytest.fixture
def builder(engine: FakeEngine) -> Builder:
    return Builder(engine)


@pytest.fixture
async def broker(env: BrokerEnv, daemon: FakeDaemon) -> AsyncIterator[Broker]:
    async with running(env) as started:
        yield started


async def build(
    env: BrokerEnv, asked: str | None = None, body: bytes = CONTEXT, **headers: str
) -> Message:
    """A build, as the CLI sends it."""
    async with connect(env.config.docker_socket) as client:
        return await client.request(
            "POST",
            asked or target(),
            body,
            Content_Type="application/x-tar",
            X_Registry_Config="e30=",
            **headers,
        )


def build_head(asked: str | None = None) -> bytes:
    """The head of a build of CONTEXT."""
    return (
        f"POST {asked or target()} HTTP/1.1\r\nHost: d\r\nContent-Type: application/x-tar\r\n"
        f"Content-Length: {len(CONTEXT)}\r\n\r\n"
    ).encode()


async def head_only(client: Client, asked: str) -> Message:
    """Send the head of a build and no body; the answer has to come all the same."""
    await client.send(build_head(asked))
    return await client.receive()


def records(env: BrokerEnv, *types: str) -> list[dict[str, object]]:
    return [r for r in read_audit(env.audit_dir) if r["type"] in types]


async def completion(env: BrokerEnv, count: int = 1) -> dict[str, object]:
    """The record of the `count`th build that ended, the last one. It is written after the
    client has the answer's last byte."""
    await wait_for(lambda: len(records(env, "completion")) >= count)
    found = records(env, "completion")
    assert len(found) == count, found
    return found[-1]


def sent_builds(daemon: FakeDaemon) -> list[str]:
    return [line for line in daemon.lines if line.startswith(f"POST {BUILD_PATH}")]


def image_deletes(daemon: FakeDaemon) -> list[str]:
    return [line for line in daemon.lines if line.startswith("DELETE /v1.44/images/")]


def building(broker: Broker) -> set[str]:
    """The keys of the sessions that hold a build's slot."""
    docker = broker._docker  # pyright: ignore[reportPrivateUsage]
    assert docker is not None
    return docker._building  # pyright: ignore[reportPrivateUsage]


async def first_pass(broker: Broker) -> None:
    """Wait until the cleanup has listed the images that sessions built before the broker started:
    from then on it removes only what a build leaves superseded."""
    docker = broker._docker  # pyright: ignore[reportPrivateUsage]
    assert docker is not None
    await wait_for(lambda: docker._cleanup._swept, timeout=30)  # pyright: ignore[reportPrivateUsage]


def daemon_dockerfile(session: AgentSession, dockerfile: str = DOCKERFILE_TEXT) -> bytes:
    """The Dockerfile that the daemon is to get for a build of `shop`."""
    profile = Profile.model_validate(PROFILES["shop"])
    marks = labels.stage_marks(INSTALL_ID, session, "shop")
    read = read_dockerfile(dockerfile.encode(), profile, marks, None, {}, ARCH)
    return read.text({REF: ZERO})


# --- a build -------------------------------------------------------------------------------------


async def test_a_build_with_two_stages(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    builder: Builder,
    broker: Broker,
    a: AgentSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(builds, "time_ns", lambda: 1_000)
    asked = target()
    # As the CLI sends it: chunked, with the registry header.
    async with connect(env.config.docker_socket) as client:
        await client.send(
            f"POST {asked} HTTP/1.1\r\nHost: d\r\nUser-Agent: Docker-Client/29.7.2\r\n"
            "Content-Type: application/x-tar\r\nTransfer-Encoding: chunked\r\n"
            "X-Registry-Config: e30=\r\n\r\n".encode()
            + encode_chunk(CONTEXT[:3000])
            + encode_chunk(CONTEXT[3000:])
            + encode_chunk(b"")
        )
        answer = await client.receive()
        assert await client.closed()

    assert answer.status == 200
    assert answer.header("Transfer-Encoding") == "chunked"
    assert answer.header("Connection") == "close"
    assert answer.body == b"".join(succeeded(builder.done[0]))

    (request,) = builder.requests
    assert request.first.split(" ")[1].partition("?")[0] == BUILD_PATH
    network = labels.network_name(a, "shop")
    assert network in [item["Name"] for item in engine.networks]
    done = {
        "modgudr.image.build": "1000",
        "modgudr.image.name": NAME,
        "modgudr.image.state": "done",
    }
    assert query_of(request) == [
        ("version", "1"),
        ("rm", "1"),
        ("forcerm", "1"),
        ("dockerfile", DOCKERFILE),
        ("labels", json.dumps(done)),
        ("networkmode", network),
        ("memory", MEMORY),
        ("memswap", MEMORY),
        ("cpuperiod", "100000"),
        ("cpuquota", "200000"),
    ]
    assert request.headers == [
        ("Host", "docker"),
        ("Content-Type", "application/x-tar"),
        ("Connection", "close"),
        ("Content-Length", str(len(request.body))),
    ]
    sent = untar(request.body)
    assert list(sent) == ["app.txt", DOCKERFILE, ".dockerignore"]
    assert sent["app.txt"] == FILES["app.txt"]
    assert sent[".dockerignore"] == IGNORED
    assert sent[DOCKERFILE] == daemon_dockerfile(a)
    assert b"alpine" not in sent[DOCKERFILE]
    assert f"FROM {ZERO.removeprefix('sha256:')}".encode() in sent[DOCKERFILE]

    (decision,) = records(env, "decision")
    assert (decision["method"], decision["path"], decision["sessionKey"]) == (
        "POST",
        "/build",
        a.key,
    )
    assert (decision["buildName"], decision["profile"]) == (NAME, "shop")
    assert decision["images"] == [REF.pinned]
    assert decision["contextBytes"] == len(CONTEXT)
    assert isinstance(decision["contextSha256"], str) and len(decision["contextSha256"]) == 64
    record = await completion(env)
    assert record["auditId"] == decision["auditId"]
    assert (record["status"], record["result"]) == (200, "ok")
    assert record["bytes"] == len(answer.body)
    assert isinstance(record["durationMs"], int)
    assert "endCause" not in record
    assert not building(broker)


REFUSED_CASES = [
    ("no-docker-builds", {}, SHARED, target(), (), 403, front.NO_BUILDS),
    (
        "max-images",
        {"builds": LIMITS},
        PROFILES,
        target(),
        (RELAY, WEB),
        403,
        "this session has built images of 2 names, the most that docker.builds.maxImages allows; "
        "remove one with docker rmi",
    ),
    ("bad-query", {"builds": LIMITS}, PROFILES, target(version="2"), (), 403, builds.CLASSIC),
    (
        "too-few-cpus",
        {"builds": LIMITS},
        PROFILES,
        target(t=TINY),
        (),
        403,
        "cpus 0.001 is too little for a build: the daemon needs at least 0.01",
    ),
]


@pytest.mark.parametrize(
    ("ceiling", "profiles", "asked", "built", "status", "text"),
    [c[1:] for c in REFUSED_CASES],
    ids=[c[0] for c in REFUSED_CASES],
)
async def test_a_build_is_refused_before_its_body_is_read(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    broker: Broker,
    a: AgentSession,
    asked: str,
    built: tuple[str, ...],
    status: int,
    text: str,
) -> None:
    for number, name in enumerate(built, 1):
        marks = labels.stage_marks(INSTALL_ID, a, "shop")
        engine.add_image(image_id(number), {**marks, **labels.done_marks(name, number)})
    async with connect(env.config.docker_socket) as client:
        answer = await head_only(client, asked)
    assert answer.status == status
    assert answer.message.startswith("modgudr: ")
    assert text in answer.message
    assert answer.header("Connection") == "close"
    assert sent_builds(daemon) == []
    (record,) = records(env, "denied", "decision")
    assert (record["type"], record["rule"], record["status"]) == ("denied", "build", status)
    assert not building(broker)


@pytest.mark.parametrize(
    ("asked", "quota"),
    [(target(), "200000"), (target(t=FAST), "150000")],
    ids=["company-limits", "cpus-1.5"],
)
async def test_the_limits_of_run(
    env: BrokerEnv, daemon: FakeDaemon, builder: Builder, broker: Broker, asked: str, quota: str
) -> None:
    assert (await build(env, asked)).status == 200
    query = dict(query_of(builder.requests[0]))
    limits = {key: query[key] for key in ("memory", "memswap", "cpuperiod", "cpuquota")}
    assert limits == {"memory": MEMORY, "memswap": MEMORY, "cpuperiod": "100000", "cpuquota": quota}


async def test_what_the_client_asks_for_is_passed_on(
    env: BrokerEnv, daemon: FakeDaemon, builder: Builder, broker: Broker
) -> None:
    dockerfile = DOCKERFILE_TEXT.replace("RUN echo built", "ARG VERSION\nRUN echo $VERSION")
    asked = target(target="build", nocache="1", q="1", buildargs='{"VERSION":"2"}')
    answer = await build(env, asked, tar(dockerfile))
    assert answer.status == 200
    # Quiet: no lines of the broker's own.
    assert answer.body == b"".join(succeeded(builder.done[0]))
    query = query_of(builder.requests[0])
    assert query[:8] == [
        ("version", "1"),
        ("rm", "1"),
        ("forcerm", "1"),
        ("dockerfile", DOCKERFILE),
        ("target", "build"),
        ("buildargs", '{"VERSION": "2"}'),
        ("nocache", "1"),
        ("q", "1"),
    ]
    assert [key for key, _ in query[8:]] == [
        "labels",
        "networkmode",
        "memory",
        "memswap",
        "cpuperiod",
        "cpuquota",
    ]


# --- the base images -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("config", "text"),
    [
        ({"OnBuild": ["RUN echo hi"]}, "has ONBUILD triggers, which would run unchecked"),
        ({"Shell": ["/bin/bash", "-c"]}, "has a shell of its own; RUN, CMD and ENTRYPOINT use"),
    ],
    ids=["onbuild", "shell"],
)
async def test_a_base_image_that_would_run_unchecked_is_refused(
    env: BrokerEnv,
    daemon: FakeDaemon,
    builder: Builder,
    broker: Broker,
    config: dict[str, object],
    text: str,
) -> None:
    daemon.on("GET", INSPECT, daemon.answer({"Id": ZERO, "Config": config}))
    answer = await build(env)
    assert answer.status == 403
    assert text in answer.message
    assert sent_builds(daemon) == []
    record = await completion(env)
    assert (record["status"], record["result"]) == (403, "failed")

    # The slot is free again.
    daemon.on("GET", INSPECT, daemon.answer({"Id": ZERO, "Config": {}}))
    assert (await build(env)).status == 200


async def test_a_base_image_removed_right_after_its_inspect(
    env: BrokerEnv, daemon: FakeDaemon, builder: Builder, broker: Broker
) -> None:
    # The daemon gets the image's id only, and does not pull it.
    message = f"invalid repository name ({ZERO.removeprefix('sha256:')})"
    builder.output = [error_message(message)]
    answer = await build(env)
    assert answer.status == 200
    assert messages(answer.body)[-1]["error"] == message
    assert b"alpine" not in untar(builder.requests[0].body)[DOCKERFILE]
    assert (await completion(env))["result"] == "failed"
    assert [line for line in daemon.lines if "/images/create" in line] == []


async def test_a_base_image_removed_before_its_inspect_is_502(
    env: BrokerEnv, daemon: FakeDaemon, builder: Builder, broker: Broker
) -> None:
    answers = iter(
        [daemon.answer({"Id": ZERO}), daemon.answer({"message": "No such image"}, status=404)]
    )

    async def removed(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await next(answers)(request, reader, writer)

    daemon.on("GET", INSPECT, removed)
    answer = await build(env)
    assert (answer.status, answer.message) == (
        502,
        f"modgudr: the image {REF} is no longer on the Docker daemon",
    )
    assert sent_builds(daemon) == []
    assert (await completion(env))["result"] == "failed"


@pytest.mark.parametrize("quiet", [False, True], ids=["plain", "quiet"])
async def test_a_volume_of_the_base_image_is_said_first(
    env: BrokerEnv, daemon: FakeDaemon, builder: Builder, broker: Broker, quiet: bool
) -> None:
    config = {"Volumes": {"/var/lib/data": {}}}
    daemon.on("GET", INSPECT, daemon.answer({"Id": ZERO, "Config": config}))
    answer = await build(env, target(q="1" if quiet else None))
    assert answer.status == 200
    found = messages(answer.body)
    if quiet:
        assert answer.body == b"".join(succeeded(builder.done[0]))
    else:
        assert found[0] == stream_line(volume_line("/var/lib/data"))
        assert found[1:] == messages(b"".join(succeeded(builder.done[0])))


# --- one build at a time -------------------------------------------------------------------------


async def test_a_session_has_one_build_at_a_time(
    env: BrokerEnv,
    daemon: FakeDaemon,
    builder: Builder,
    broker: Broker,
    sessions: FakeSessions,
    b: AgentSession,
) -> None:
    go_on = asyncio.Event()
    builder.before = go_on.wait
    first = asyncio.create_task(build(env))
    await wait_for(lambda: len(builder.requests) == 1)

    second = await build(env)
    assert (second.status, second.message) == (409, f"modgudr: {front.BUILD_RUNNING}")
    sessions.next = b
    other = asyncio.create_task(build(env))
    await wait_for(lambda: len(builder.requests) == 2)

    go_on.set()
    assert [(await first).status, (await other).status] == [200, 200]
    assert not building(broker)


async def test_builds_right_after_each_other_never_get_409(
    env: BrokerEnv, daemon: FakeDaemon, builder: Builder, broker: Broker
) -> None:
    statuses = [(await build(env)).status for _ in range(20)]
    assert statuses == [200] * 20
    assert len(sent_builds(daemon)) == 20


# --- the numbers ---------------------------------------------------------------------------------


@pytest.mark.parametrize("removed", [False, True], ids=["kept", "removed"])
async def test_a_clock_that_goes_back_still_gives_a_higher_number(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    builder: Builder,
    broker: Broker,
    monkeypatch: pytest.MonkeyPatch,
    removed: bool,
) -> None:
    times = [5_000, 1_000]
    monkeypatch.setattr(builds, "time_ns", lambda: times.pop(0))
    assert (await build(env)).status == 200
    if removed:
        engine.images[:] = [image for image in engine.images if image["Id"] != builder.done[0]]
    assert (await build(env)).status == 200
    numbers = [
        json.loads(dict(query_of(request))["labels"])["modgudr.image.build"]
        for request in builder.requests
    ]
    assert numbers == ["5000", "5001"]


async def test_a_numbers_file_that_cannot_be_written_fails_the_build(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine, builder: Builder, broker: Broker
) -> None:
    assert (await build(env)).status == 200
    deletes = image_deletes(daemon)
    run = env.home / "run"

    async def lock() -> None:
        run.chmod(0o500)

    builder.before = lock
    try:
        answer = await build(env)
    finally:
        run.chmod(0o700)
    assert answer.status == 200
    last = messages(answer.body)[-1]
    assert " cannot be " in last["error"] and builds.NUMBERS_FILE in last["error"]
    assert last == error_line(last["error"])
    assert image_deletes(daemon) == deletes
    assert builder.done[0] in [image["Id"] for image in engine.images]
    second = await completion(env, 2)
    assert (second["status"], second["result"]) == (200, "failed")


# --- how a build ends ----------------------------------------------------------------------------


@pytest.mark.parametrize("where", ["context", "pull", "build"])
async def test_a_client_that_leaves_ends_the_build(
    env: BrokerEnv, daemon: FakeDaemon, builder: Builder, broker: Broker, where: str
) -> None:
    closed = asyncio.Event()
    if where == "pull":
        daemon.on("GET", INSPECT, daemon.answer({"message": "No such image"}, status=404))

        async def pulling(
            request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            writer.write(encode_chunk(b'{"status":"Pulling fs layer"}\r\n'))
            await writer.drain()
            await reader.read()
            closed.set()

        daemon.on("POST", "/images/create", pulling)
    else:
        daemon.on("POST", "/build", silent(closed))

    async with connect(env.config.docker_socket) as client:
        if where == "context":
            await client.send(build_head() + CONTEXT[:1000])
            await wait_for(lambda: bool(building(broker)))
        else:
            await client.send(build_head() + CONTEXT)
            path = "/images/create" if where == "pull" else BUILD_PATH
            await wait_for(lambda: any(path in line for line in daemon.lines))

    await wait_for(lambda: not building(broker))
    if where == "context":
        assert records(env, "decision", "completion") == []
        return
    async with asyncio.timeout(5):
        await closed.wait()
    record = await completion(env)
    assert record["endCause"] == "client"
    assert "result" not in record
    assert len(records(env, "decision")) == 1


async def test_a_session_that_ends_ends_its_build(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    builder: Builder,
    broker: Broker,
    sessions: FakeSessions,
    a: AgentSession,
) -> None:
    closed = asyncio.Event()
    lines_when_closed: list[int] = []

    async def until_closed(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await reader.read()
        lines_when_closed.append(len(daemon.lines))
        closed.set()

    daemon.on("POST", "/build", until_closed)
    task = asyncio.create_task(build(env))
    await wait_for(lambda: bool(sent_builds(daemon)))
    sessions.end(a)
    async with asyncio.timeout(10):
        await closed.wait()
    await wait_for(lambda: bool(records(env, "docker.session")), timeout=10)
    with pytest.raises((AssertionError, ConnectionError)):
        # The broker closed the connection without an answer.
        await task

    kinds = [r["type"] for r in read_audit(env.audit_dir)]
    assert kinds.index("completion") < kinds.index("docker.session")
    record = await completion(env)
    assert record["endCause"] == "session-end"
    assert "result" not in record
    # The cleanup came after the daemon's build was closed.
    first_delete = min(
        index for index, line in enumerate(daemon.lines) if line.startswith("DELETE ")
    )
    assert first_delete >= lines_when_closed[0]
    owner = labels.OWNER
    assert [n for n in engine.networks if n["Labels"].get(owner) == a.key] == []
    assert not building(broker)


class HeldFile:
    """A file of a build's context; the first write of the new tar waits for the test."""

    def __init__(self, inner: BinaryIO, hold: bool, log: list[tuple[str, str]]) -> None:
        self.inner = inner
        self.hold = hold
        self.log = log
        self.waiting = threading.Event()
        self.go = threading.Event()

    @property
    def closed(self) -> bool:
        return self.inner.closed

    def write(self, data: bytes) -> int:
        self.log.append(("write", threading.current_thread().name))
        if self.hold:
            self.hold = False
            self.waiting.set()
            assert self.go.wait(30)
        return self.inner.write(data)

    def read(self, size: int = -1) -> bytes:
        return self.inner.read(size)

    def seek(self, offset: int, whence: int = 0) -> int:
        return self.inner.seek(offset, whence)

    def tell(self) -> int:
        return self.inner.tell()

    def flush(self) -> None:
        self.inner.flush()

    def close(self) -> None:
        self.log.append(("close", threading.current_thread().name))
        self.inner.close()


@pytest.mark.parametrize("how", ["session-end", "shutdown"])
async def test_an_end_while_the_thread_reads_the_context(
    env: BrokerEnv,
    daemon: FakeDaemon,
    builder: Builder,
    sessions: FakeSessions,
    a: AgentSession,
    monkeypatch: pytest.MonkeyPatch,
    how: str,
) -> None:
    made: list[HeldFile] = []
    log: list[tuple[str, str]] = []
    real = context._new_file  # pyright: ignore[reportPrivateUsage]

    def new_file(folder: Path) -> BinaryIO:
        # The received file comes first, then the new tar, which the thread writes.
        held = HeldFile(real(folder), len(made) == 1, log)
        made.append(held)
        return cast("BinaryIO", held)

    monkeypatch.setattr(context, "_new_file", new_file)
    loop = asyncio.get_running_loop()
    async with running(env) as broker, connect(env.config.docker_socket) as client:
        await client.send(build_head() + CONTEXT)
        await wait_for(lambda: len(made) == 2)
        received, written = made
        assert await asyncio.to_thread(written.waiting.wait, 10)
        if how == "session-end":
            sessions.end(a)
            await asyncio.sleep(0.5)
            # The connection's task waits for the thread, which holds both files.
            assert not received.closed and not written.closed
            assert building(broker)
            written.go.set()
            assert await client.closed()
        else:
            loop.call_later(0.5, written.go.set)
            started = loop.time()
            await broker.shutdown()
            assert loop.time() - started < SHUTDOWN_GRACE
        assert received.closed and written.closed
        assert not building(broker)
    main = threading.main_thread().name
    closes = [index for index, (op, _) in enumerate(log) if op == "close"]
    in_thread = [index for index, (_, thread) in enumerate(log) if thread != main]
    assert len(closes) == 2 and in_thread and max(in_thread) < min(closes)
    assert sent_builds(daemon) == []


async def test_a_build_over_its_time_gets_the_reason(
    env: BrokerEnv,
    daemon: FakeDaemon,
    builder: Builder,
    broker: Broker,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(front, "MINUTE", 2.0)
    closed = asyncio.Event()
    daemon.on("POST", "/build", silent(closed))
    answer = await build(env)
    assert answer.status == 200
    assert answer.header("Content-Type") == "application/json"
    reason = "modgudr: the build took longer than docker.builds.timeoutMinutes, 1 minutes"
    assert messages(answer.body) == [error_line(reason)]
    async with asyncio.timeout(5):
        await closed.wait()
    record = await completion(env)
    assert (record["status"], record["endCause"]) == (200, "timeout")
    assert "result" not in record
    assert not building(broker)


@pytest.mark.parametrize("how", ["error-detail", "cut"])
async def test_a_failed_build_removes_no_superseded_image(
    env: BrokerEnv,
    daemon: FakeDaemon,
    engine: FakeEngine,
    builder: Builder,
    broker: Broker,
    how: str,
) -> None:
    # A pass that comes later would remove the first build's image as superseded.
    await first_pass(broker)
    assert (await build(env)).status == 200
    deletes = image_deletes(daemon)
    if how == "error-detail":
        builder.output = FAILED
    else:
        builder.output, builder.ends = [b'{"stream":"Step 2/4 : RUN'], False
    answer = await build(env)
    assert answer.status == 200
    if how == "error-detail":
        assert answer.body == b"".join(FAILED)
    else:
        reason = "modgudr: the Docker daemon closed the connection"
        assert answer.body == b'{"stream":"Step 2/4 : RUN' + error_message(reason)
    second = await completion(env, 2)
    assert (second["status"], second["result"]) == (200, "failed")
    assert image_deletes(daemon) == deletes
    assert builder.done[0] in [image["Id"] for image in engine.images]


async def test_an_early_answer_of_the_daemon_is_passed_on(
    env: BrokerEnv, daemon: FakeDaemon, builder: Builder, broker: Broker
) -> None:
    async def refuse(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        # Before a byte of the body is read. Then, as Go's server does, it closes its side and
        # waits a moment before it closes, so that the client can read the answer.
        await daemon.answer({"message": "the daemon's own refusal"}, status=500)(
            request, reader, writer
        )
        writer.write_eof()
        await asyncio.sleep(0.5)

    daemon.on("POST", "/build", refuse, early=True)
    large = tar(files={"large.bin": os.urandom(4 * 1024**2)})
    answer = await build(env, body=large)
    assert (answer.status, answer.message) == (500, "the daemon's own refusal")
    assert len(sent_builds(daemon)) == 1
    record = await completion(env)
    assert (record["status"], record["result"]) == (500, "failed")
    assert not building(broker)


async def test_old_stages_go_before_every_10th_build(
    env: BrokerEnv, daemon: FakeDaemon, builder: Builder, broker: Broker
) -> None:
    for _ in range(9):
        answer = await build(env)
        assert stream_line(STAGES_REMOVED) not in messages(answer.body)
    before = len(daemon.lines)
    answer = await build(env)
    assert answer.status == 200
    assert messages(answer.body)[0] == stream_line(STAGES_REMOVED)
    tenth = daemon.lines.index(sent_builds(daemon)[-1])
    removed = [line for line in daemon.lines[before:tenth] if line.startswith("DELETE ")]
    # The 9th stage has a child, the image of the 9th build: it stays, and a second pass ends.
    stages = [*builder.stages[:9], builder.stages[8]]
    assert removed == [f"DELETE /v1.44/images/{stage}?noprune=1" for stage in stages]
    left = [image["Id"] for image in builder.engine.images]
    assert builder.stages[8] in left
    assert not set(builder.stages[:8]) & set(left)


async def test_a_build_argument_is_nowhere_in_the_audit(
    env: BrokerEnv, daemon: FakeDaemon, builder: Builder, broker: Broker
) -> None:
    dockerfile = DOCKERFILE_TEXT + "ARG TOKEN\nRUN echo $TOKEN\n"
    builder.output = [b'{"stream":"hunter2\\n"}\r\n', *succeeded(image_id(1))]
    answer = await build(env, target(buildargs='{"TOKEN":"hunter2"}'), tar(dockerfile))
    assert answer.status == 200
    assert b"hunter2" in answer.body
    assert ("buildargs", '{"TOKEN": "hunter2"}') in query_of(builder.requests[0])
    await wait_for(lambda: bool(records(env, "completion")))
    assert "hunter2" not in audit_text(env.audit_dir)


async def test_without_a_decision_record_nothing_is_built(
    env: BrokerEnv,
    daemon: FakeDaemon,
    builder: Builder,
    broker: Broker,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def unavailable(audit_id: str, **fields: object) -> None:
        raise AuditUnavailable("no space")

    monkeypatch.setattr(broker.audit, "decision", unavailable)
    answer = await build(env)
    assert (answer.status, answer.message) == (503, "modgudr: the audit log cannot be written")
    assert sent_builds(daemon) == []
    assert not building(broker)


# --- running what was built ----------------------------------------------------------------------

CREATE_PATH = "/containers/create"


async def ask(env: BrokerEnv, method: str, target: str, body: bytes | None = None) -> Message:
    async with connect(env.config.docker_socket) as client:
        return await client.request(method, target, body, Content_Type="application/json")


async def create(env: BrokerEnv, image: str = NAME) -> Message:
    return await ask(env, "POST", "/v1.47/containers/create", json.dumps({"Image": image}).encode())


def created_from(engine: FakeEngine) -> list[str]:
    """The images that the containers were created from, in order."""
    return [body["Image"] for body in engine.sent(CREATE_PATH) if "Image" in body]


async def gone(env: BrokerEnv) -> None:
    """What create, inspect, list and removal say of a name that has no image."""
    message = f"No such image: {NAME}"
    answer = await create(env)
    assert (answer.status, answer.message) == (404, message)
    answer = await ask(env, "GET", f"/v1.47/images/{NAME}/json")
    assert (answer.status, answer.message) == (404, message)
    answer = await ask(env, "GET", "/v1.47/images/json")
    assert (answer.status, json.loads(answer.body)) == (200, [])
    answer = await ask(env, "DELETE", f"/v1.47/images/{NAME}")
    assert (answer.status, answer.message) == (404, message)


async def test_a_build_can_be_run_inspected_listed_and_removed(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine, builder: Builder, broker: Broker
) -> None:
    await gone(env)
    assert (await build(env)).status == 200
    (done,) = builder.done

    assert (await create(env)).status == 201
    assert created_from(engine) == [done]
    inspected = await ask(env, "GET", f"/v1.47/images/{NAME}/json")
    assert (inspected.status, json.loads(inspected.body)["RepoTags"]) == (200, [NAME])
    listed = await ask(env, "GET", "/v1.47/images/json")
    assert [(image["Id"], image["RepoTags"]) for image in json.loads(listed.body)] == [
        (done, [NAME])
    ]

    removed = await ask(env, "DELETE", f"/v1.47/images/{NAME}")
    assert (removed.status, json.loads(removed.body)) == (200, [{"Deleted": done}])
    assert [image["Id"] for image in engine.images] == builder.stages
    await gone(env)


async def test_two_sessions_with_one_build_name_get_their_own_image(
    env: BrokerEnv,
    engine: FakeEngine,
    builder: Builder,
    broker: Broker,
    sessions: FakeSessions,
    a: AgentSession,
    b: AgentSession,
) -> None:
    assert (await build(env)).status == 200
    sessions.next = b
    await gone(env)
    assert (await build(env)).status == 200
    first, second = builder.done
    for session in (a, b):
        sessions.next = session
        assert (await create(env)).status == 201
    assert created_from(engine) == [first, second]

    # A removal is the session's own.
    removed = await ask(env, "DELETE", f"/v1.47/images/{NAME}")
    assert removed.status == 200
    sessions.next = a
    assert (await create(env)).status == 201
    assert created_from(engine)[-1] == first


async def test_a_broker_restart_between_build_and_create_changes_nothing(
    env: BrokerEnv, engine: FakeEngine, builder: Builder
) -> None:
    async with running(env):
        assert (await build(env)).status == 200
        assert (await build(env)).status == 200
    first, second = builder.done
    async with running(env):
        assert (await create(env)).status == 201
        listed = await ask(env, "GET", "/v1.47/images/json")
        assert [image["Id"] for image in json.loads(listed.body)] == [second]
    assert created_from(engine) == [second]
    assert first not in {image["Id"] for image in engine.images}


async def test_a_newest_image_that_is_gone_is_never_replaced_by_an_older_one(
    env: BrokerEnv, engine: FakeEngine, builder: Builder
) -> None:
    async with running(env):
        assert (await build(env)).status == 200
        (first,) = builder.done
        # A container uses it, so the next build cannot remove it.
        engine.started("c" * 64, {}, image=first, network="n")
        assert (await build(env)).status == 200
        second = builder.done[1]
        assert {image["Id"] for image in engine.images} >= {first, second}
        engine.images[:] = [image for image in engine.images if image["Id"] != second]
    async with running(env):
        await gone(env)
        assert first in {image["Id"] for image in engine.images}

        assert (await build(env)).status == 200
        third = builder.done[2]
        assert (await create(env)).status == 201
    assert created_from(engine) == [third]


async def test_code_that_is_changed_and_changed_back_gives_the_newest_build(
    env: BrokerEnv, engine: FakeEngine, builder: Builder, broker: Broker
) -> None:
    changed = DOCKERFILE_TEXT + "COPY app.txt /app.txt\n"
    for number, text in enumerate((DOCKERFILE_TEXT, changed, DOCKERFILE_TEXT)):
        assert (await build(env, body=tar(text))).status == 200
        # A container keeps each image, so that the older ones are there to be mistaken.
        engine.started(f"{number:064x}", {}, image=builder.done[number], network="n")
    first, second, third = builder.done
    assert {first, second, third} <= {image["Id"] for image in engine.images}
    # The daemon's creation times and order of listing say nothing about which build is newest.
    for image in engine.images:
        image["Created"] = 1 if image["Id"] == third else 9
    engine.images.reverse()
    assert (await create(env)).status == 201
    assert created_from(engine) == [third]
    listed = await ask(env, "GET", "/v1.47/images/json")
    assert [image["Id"] for image in json.loads(listed.body)] == [third]


async def test_a_profile_that_loses_the_build_name_gives_403(
    env: BrokerEnv, engine: FakeEngine, builder: Builder
) -> None:
    async with running(env):
        assert (await build(env)).status == 200
    path = env.policy_dir / "55-docker.yaml"
    policy = yaml.safe_load(path.read_text())
    del policy["scopes"]["shop"]["docker"]["profiles"]["shop"]["builds"]
    write_file(path, yaml.safe_dump(policy))
    async with running(env):
        answer = await create(env)
    assert answer.status == 403
    assert f"no profile lists the image {NAME}" in answer.message
    assert created_from(engine) == []
