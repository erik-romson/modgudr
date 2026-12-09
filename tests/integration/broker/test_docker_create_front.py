"""Creates through `docker.sock`: the profile network, the slots and the answers."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from modgudr.broker.audit import AuditUnavailable
from tests.support.brokerfx import BrokerEnv, read_audit, running, wait_for
from tests.support.dockerfx import (
    INSTALL_ID,
    FakeDaemon,
    FakeEngine,
    FakeSessions,
    Message,
    agent_session,
    connect,
    raw,
)
from tests.support.dockerpolicyfx import IMAGE, make_docker_env, make_project

OTHER = "docker.io/library/redis:7@sha256:" + "1" * 64
TEMURIN = "docker.io/library/eclipse-temurin:25-jdk@sha256:" + "2" * 64
SHOP = "shop-server:local"
CREATE = "/v1.47/containers/create"
NETWORK_CREATE = "/networks/create"
CONTAINER_CREATE = "/containers/create"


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
        profiles={
            "shared": {"images": [IMAGE]},
            "cache": {"images": [OTHER]},
            "shop": {"images": [TEMURIN], "builds": [SHOP]},
        },
        ceiling={"builds": {"maxContext": "8MiB", "timeoutMinutes": 1, "maxImages": 2}},
        max_containers=2,
        docker_sessions=sessions,
        docker_install_id=INSTALL_ID,
    )


@pytest.fixture
async def daemon(env: BrokerEnv) -> AsyncIterator[FakeDaemon]:
    async with FakeDaemon(env.config.user_home / "docker.sock").running() as fake:
        yield fake


@pytest.fixture
def engine(daemon: FakeDaemon) -> FakeEngine:
    return FakeEngine(daemon)


async def create(
    env: BrokerEnv, image: str = "alpine:3.22", target: str = CREATE, **body: object
) -> Message:
    """One create on a connection of its own."""
    async with connect(env.config.docker_socket) as client:
        content = json.dumps({"Image": image, **body}).encode()
        return await client.request("POST", target, content, Content_Type="application/json")


def records(env: BrokerEnv, *types: str) -> list[dict[str, object]]:
    return [r for r in read_audit(env.audit_dir) if r["type"] in types]


async def test_a_create_makes_the_network_and_the_container(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    async with running(env):
        target = f"{CREATE}?name=db&platform=linux%2Farm64"
        answer = await create(env, target=target, Env=["A=s3cret"])
        assert answer.status == 201
        assert json.loads(answer.body) == {"Id": engine.containers[0]["Id"], "Warnings": []}
        await wait_for(lambda: bool(records(env, "completion")))

    (network,) = engine.sent(NETWORK_CREATE)
    owner = {
        "modgudr.broker": INSTALL_ID,
        "modgudr.owner": "key-a",
        "modgudr.session": "s-a",
        "modgudr.profile": "shared",
    }
    assert network == {
        "Name": network["Name"],
        "Driver": "bridge",
        "Internal": True,
        "Options": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
        "Labels": owner,
    }
    (container,) = engine.sent(CONTAINER_CREATE)
    assert container["HostConfig"]["NetworkMode"] == network["Name"]
    assert container["NetworkingConfig"]["EndpointsConfig"].keys() == {network["Name"]}
    assert owner.items() <= container["Labels"].items()
    assert container["Env"] == ["A=s3cret"]
    request = daemon.requests[-1]
    assert request.first == f"POST {target} HTTP/1.1"
    assert request.header("Content-Type") == "application/json"

    (decision,) = records(env, "decision")
    (resource,) = records(env, "docker.resource")
    assert (decision["method"], decision["path"]) == ("POST", CONTAINER_CREATE)
    assert resource["auditId"] == decision["auditId"]
    assert [resource[key] for key in ("action", "kind", "id", "result")] == [
        "create",
        "network",
        engine.networks[0]["Id"],
        "ok",
    ]
    assert "s3cret" not in json.dumps(read_audit(env.audit_dir))


async def test_one_network_per_session_and_profile(
    env: BrokerEnv, engine: FakeEngine, sessions: FakeSessions, project: Path
) -> None:
    async with running(env):
        assert (await create(env)).status == 201
        assert (await create(env, "redis:7")).status == 201
        sessions.next = agent_session(project, "b")
        assert (await create(env)).status == 201
    sessions.next = agent_session(project)
    engine.containers.clear()
    # A network from before a broker restart is used again.
    async with running(env):
        assert (await create(env)).status == 201
    names = [network["Name"] for network in engine.networks]
    assert len(set(names)) == len(names) == 3
    modes = [body["HostConfig"]["NetworkMode"] for body in engine.sent(CONTAINER_CREATE)]
    assert modes == [*names, names[0]]


async def test_concurrent_first_creates_make_one_network(
    env: BrokerEnv, engine: FakeEngine
) -> None:
    async with running(env):
        answers = await asyncio.gather(create(env), create(env))
    assert [answer.status for answer in answers] == [201, 201]
    assert len(engine.sent(NETWORK_CREATE)) == 1


async def test_a_network_the_daemon_refuses(env: BrokerEnv, engine: FakeEngine) -> None:
    message = "all predefined address pools have been fully subnetted"
    engine.errors[NETWORK_CREATE] = (500, message)
    async with running(env):
        for tries in (1, 2):
            answer = await create(env)
            assert answer.status == 502
            assert message in answer.message
            assert len(engine.sent(NETWORK_CREATE)) == tries
        assert engine.sent(CONTAINER_CREATE) == []
        assert [(r["id"], r["result"]) for r in records(env, "docker.resource")] == [
            (None, "failed"),
            (None, "failed"),
        ]
        # Neither kept its slot.
        engine.errors.clear()
        assert [(await create(env)).status for _ in range(2)] == [201, 201]


async def test_five_concurrent_creates_with_two_slots(env: BrokerEnv, engine: FakeEngine) -> None:
    async with running(env):
        answers = await asyncio.gather(*(create(env) for _ in range(5)))
        assert sorted(answer.status for answer in answers) == [201, 201, 403, 403, 403]
        text = "modgudr: this session already has 2 containers; remove one first"
        assert [answer.message for answer in answers if answer.status == 403] == [text] * 3
        denied = records(env, "denied")
        assert [(r["layer"], r["rule"]) for r in denied] == [("docker", "max-containers")] * 3
        assert len(engine.containers) == 2
        # A removed container makes room.
        engine.containers.pop()
        assert (await create(env)).status == 201


async def test_a_create_in_flight_takes_a_slot(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    """The daemon holds two creates back, so its own list is still empty."""
    waiting = 0
    go_on = asyncio.Event()

    async def held(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        nonlocal waiting
        waiting += 1
        await go_on.wait()
        await daemon.answer({"message": "conflict"}, 409)(request, reader, writer)

    async with running(env):
        daemon.on("POST", CONTAINER_CREATE, held)
        first = [asyncio.create_task(create(env)) for _ in range(2)]
        await wait_for(lambda: waiting == 2)
        assert "already has 2 containers" in (await create(env)).message
        go_on.set()
        assert [(await task).message for task in first] == ["conflict"] * 2
        # The failed creates gave their slots back.
        assert (await create(env)).message == "conflict"


async def test_a_missing_image_is_passed_on(env: BrokerEnv, engine: FakeEngine) -> None:
    engine.errors[CONTAINER_CREATE] = (404, "No such image: alpine")
    async with running(env):
        # More than there are slots.
        for _ in range(3):
            answer = await create(env)
            assert (answer.status, answer.message) == (404, "No such image: alpine")


async def test_a_refused_create_does_not_reach_the_daemon(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    async with running(env):
        answer = await create(env, HostConfig={"Privileged": True})
        assert (answer.status, answer.message) == (
            403,
            "modgudr: HostConfig.Privileged is not allowed",
        )
        assert (await create(env, "alpine:3.21")).status == 403
        assert (await create(env, target=f"{CREATE}?x=1")).status == 403
        async with connect(env.config.docker_socket) as client:
            assert (await client.request("POST", CREATE)).status == 400
            assert (await client.request("POST", CREATE, b"{")).status == 400
    assert daemon.lines == ["GET /v1.44/_ping"]
    assert [(r["type"], r["rule"]) for r in records(env, "denied", "bad_request", "decision")] == [
        ("denied", "create"),
        ("denied", "image"),
        ("denied", "create"),
        ("bad_request", "create"),
        ("bad_request", "create"),
    ]


async def test_without_a_decision_record_nothing_is_created(
    monkeypatch: pytest.MonkeyPatch, env: BrokerEnv, engine: FakeEngine
) -> None:
    async def unavailable(audit_id: str, **fields: object) -> None:
        raise AuditUnavailable("no space")

    async with running(env) as broker:
        with monkeypatch.context() as patch:
            patch.setattr(broker.audit, "decision", unavailable)
            assert [(await create(env)).status for _ in range(3)] == [503] * 3
        assert (engine.networks, engine.containers) == ([], [])
        assert (await create(env)).status == 201


@pytest.mark.parametrize("body", [b"{}", b"[]", b"not json"])
async def test_a_create_answer_without_an_id_is_502(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine, body: bytes
) -> None:
    daemon.reply("POST", CONTAINER_CREATE, body, status=201)
    async with running(env):
        assert (await create(env)).status == 502


async def test_an_unusable_container_list_is_502(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    async with running(env):
        for answer in (b"HTTP/1.1 200 OK\r\n\r\n{}", b"HTTP/1.1 500 No\r\n\r\nno"):
            daemon.on("GET", "/containers/json", raw(answer))
            assert (await create(env)).status == 502
    assert engine.sent(NETWORK_CREATE) == []


async def test_creates_on_one_connection(env: BrokerEnv, engine: FakeEngine) -> None:
    async with running(env), connect(env.config.docker_socket) as client:
        body = json.dumps({"Image": "alpine:3.22"}).encode()
        statuses = [(await client.request("POST", CREATE, body)).status for _ in range(3)]
    assert statuses == [201, 201, 403]


# --- a build name --------------------------------------------------------------------------------


async def test_a_create_before_the_build_is_404_and_takes_no_slot(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    async with running(env):
        # More than there are slots.
        for _ in range(3):
            answer = await create(env, SHOP)
            assert (answer.status, answer.message) == (404, f"No such image: {SHOP}")
        assert (engine.networks, engine.containers) == ([], [])
        assert (await create(env)).status == 201
        assert (await create(env)).status == 201
    assert [r["rule"] for r in records(env, "denied")] == ["image"] * 3


async def test_a_create_from_the_newest_image_of_a_build_name(
    env: BrokerEnv, engine: FakeEngine
) -> None:
    engine.add_built(1, 10, profile="shop", name=SHOP)
    newest = engine.add_built(2, 30, profile="shop", name=SHOP)
    engine.add_built(3, 20, profile="shop", name=SHOP)
    # Another session's image, with a higher number.
    engine.add_built(4, 99, profile="shop", name=SHOP, session="key-b")
    async with running(env):
        answer = await create(env, SHOP, Cmd=["true"])
        assert answer.status == 201, answer.body
    (container,) = engine.sent(CONTAINER_CREATE)
    assert container["Image"] == newest
    assert container["Cmd"] == ["true"]
    assert container["Labels"]["modgudr.profile"] == "shop"
    # The profile of the build name.
    assert container["HostConfig"]["NetworkMode"] == engine.networks[0]["Name"]


async def test_a_name_whose_newest_image_is_gone_is_not_built(
    env: BrokerEnv, engine: FakeEngine
) -> None:
    engine.add_built(1, 10, profile="shop", name=SHOP)
    newest = engine.add_built(2, 20, profile="shop", name=SHOP)
    async with running(env):
        assert (await create(env, SHOP)).status == 201
        engine.images[:] = [image for image in engine.images if image["Id"] != newest]
        answer = await create(env, SHOP)
    assert (answer.status, answer.message) == (404, f"No such image: {SHOP}")


@pytest.mark.parametrize(
    ("image", "body", "status"),
    [
        (SHOP, {"Labels": {"modgudr.profile": "shared"}}, 403),
        ("sha256:" + "1" * 64, {}, 403),
        ("1" * 64, {}, 403),
        ("shop-server:other", {}, 403),
    ],
)
async def test_what_is_not_a_build_name_or_names_the_wrong_profile(
    env: BrokerEnv, engine: FakeEngine, image: str, body: dict[str, object], status: int
) -> None:
    engine.add_built(1, 10, profile="shop", name=SHOP)
    async with running(env):
        answer = await create(env, image, **body)
    assert answer.status == status, answer.body
    assert engine.sent(CONTAINER_CREATE) == []
