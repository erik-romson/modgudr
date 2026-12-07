"""Pulls and image inspects through `docker.sock`: the digest rewrite and the registry
credentials."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
from collections.abc import AsyncIterator, Mapping
from pathlib import Path
from urllib.parse import parse_qsl, quote

import pytest

from modgudr.broker.app import build
from modgudr.broker.ops import LOCKED_MESSAGE
from modgudr.broker.server import StartError
from tests.support.brokerfx import (
    SECRETS,
    BrokerEnv,
    lock,
    read_audit,
    running,
    unlock,
    wait_for,
    write_file,
    write_secrets,
)
from tests.support.dockerfx import (
    INSTALL_ID,
    FakeDaemon,
    FakeSessions,
    Message,
    agent_session,
    connect,
)
from tests.support.dockerpolicyfx import DOCKER_COMPANY, IMAGE, make_docker_env, make_project

DIGEST = "sha256:" + "0" * 64
PRIVATE_DIGEST = "sha256:" + "1" * 64
PRIVATE = f"registry.example.com/team/server:1.4@{PRIVATE_DIGEST}"
PASSWORD = "r3gistry-p4ssword-0123"
PULL = "/v1.47/images/create"
ALPINE = f"{PULL}?fromImage=alpine&tag=3.22"
SERVER = f"{PULL}?fromImage=registry.example.com%2Fteam%2Fserver&tag=1.4"
PROGRESS = [b'{"status":"Pulling"}\r\n', b'{"status":"Downloaded"}\r\n']


def registry_entry(env: BrokerEnv, secret: str = "file:registry") -> None:
    write_file(
        env.policy_dir / "56-registries.yaml",
        "docker:\n  registries:\n"
        f'    registry.example.com: {{username: ci-reader, secret: "{secret}"}}\n',
    )


@pytest.fixture
def project(shortdir: Path) -> Path:
    return Path(os.path.realpath(make_project(shortdir)))


@pytest.fixture
def env(shortdir: Path, project: Path) -> BrokerEnv:
    env = make_docker_env(
        shortdir,
        scoped=[project],
        profiles={"shared": {"images": [IMAGE]}, "phone": {"images": [IMAGE, PRIVATE]}},
        secrets={**SECRETS, "registry": {"value": PASSWORD, "hosts": ["registry.example.com"]}},
        docker_sessions=FakeSessions(agent_session(project)),
        docker_install_id=INSTALL_ID,
    )
    company = DOCKER_COMPANY.replace("[docker.io]", "[docker.io, registry.example.com]")
    write_file(env.policy_dir / "00-company.yaml", company)
    registry_entry(env)
    return env


@pytest.fixture
async def daemon(env: BrokerEnv) -> AsyncIterator[FakeDaemon]:
    async with FakeDaemon(env.config.user_home / "docker.sock").running() as fake:
        fake.reply("POST", "/images/create", chunks=PROGRESS)
        yield fake


async def send(env: BrokerEnv, method: str, target: str, **headers: str) -> Message:
    async with connect(env.config.docker_socket) as client:
        return await client.request(method, target, **headers)


def pulls(daemon: FakeDaemon) -> list[Message]:
    return [r for r in daemon.requests if "/images/create" in r.first]


def query(request: Message) -> list[tuple[str, str]]:
    return parse_qsl(request.first.split(" ")[1].partition("?")[2])


@pytest.mark.parametrize(
    "asked",
    [
        "fromImage=alpine&tag=3.22",
        f"fromImage=alpine&tag={DIGEST}",
        f"fromImage=alpine@{DIGEST}",
        f"fromImage=docker.io%2Flibrary%2Falpine%3A3.22@{DIGEST}",
    ],
)
async def test_a_pull_is_forwarded_by_digest(
    env: BrokerEnv, daemon: FakeDaemon, asked: str
) -> None:
    async with running(env):
        answer = await send(env, "POST", f"{PULL}?{asked}")
    assert answer.status == 200
    assert answer.body == b"".join(PROGRESS)
    (pull,) = pulls(daemon)
    assert pull.first.startswith(f"POST {PULL}?")
    assert query(pull) == [("fromImage", "docker.io/library/alpine"), ("tag", DIGEST)]
    assert pull.header("X-Registry-Auth") is None


async def test_the_platform_is_passed_on(env: BrokerEnv, daemon: FakeDaemon) -> None:
    async with running(env):
        answer = await send(env, "POST", f"{ALPINE}&platform=linux%2Farm64")
    assert answer.status == 200
    assert query(pulls(daemon)[0])[-1] == ("platform", "linux/arm64")


async def test_the_progress_is_relayed_as_it_comes(env: BrokerEnv, daemon: FakeDaemon) -> None:
    go_on = asyncio.Event()

    async def slow(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\none\r\n")
        await writer.drain()
        await go_on.wait()
        writer.write(b"3\r\ntwo\r\n0\r\n\r\n")
        await writer.drain()

    daemon.on("POST", "/images/create", slow)
    async with running(env), connect(env.config.docker_socket) as client:
        await client.send(f"POST {ALPINE} HTTP/1.1\r\nHost: d\r\n\r\n".encode())
        assert (await client.receive(head_only=True)).status == 200
        async with asyncio.timeout(10):
            assert await client.reader.readexactly(8) == b"3\r\none\r\n"
            go_on.set()
            assert await client.reader.readexactly(13) == b"3\r\ntwo\r\n0\r\n\r\n"


@pytest.mark.parametrize(
    ("asked", "status"),
    [
        ("fromImage=alpine&tag=3.21", 403),
        (f"fromImage=alpine&tag={PRIVATE_DIGEST}", 403),
        ("fromImage=busybox&tag=latest", 403),
        ("fromSrc=-", 403),
        ("fromImage=alpine&tag=3.22&fromSrc=-", 403),
        ("fromImage=alpine&tag=3.22&repo=x", 403),
        ("fromImage=alpine&tag=3.22&message=x", 403),
        ("fromImage=alpine&tag=3.22&changes=x", 403),
        ("fromImage=alpine&tag=", 403),
        ("fromImage=alpine", 403),
        ("fromImage=alpine%3A3.22", 403),
        (f"fromImage=alpine@{DIGEST}&tag=", 403),
        ("tag=3.22", 400),
        ("fromImage=alpine%3A3.22&tag=3.22", 400),
        (f"fromImage=alpine&tag=3.22@{DIGEST}", 400),
        ("fromImage=alpine&tag=3.22&tag=3.21", 400),
    ],
)
async def test_what_is_not_pulled(
    env: BrokerEnv, daemon: FakeDaemon, asked: str, status: int
) -> None:
    async with running(env):
        answer = await send(env, "POST", f"{PULL}?{asked}")
    assert answer.status == status, answer.body
    assert pulls(daemon) == []


async def test_a_clients_credential_never_reaches_the_daemon(
    env: BrokerEnv, daemon: FakeDaemon
) -> None:
    async with running(env):
        answer = await send(env, "POST", ALPINE, X_Registry_Auth="Y2xpZW50cw==")
    assert answer.status == 200
    assert pulls(daemon)[0].header("X-Registry-Auth") is None


async def test_the_brokers_credential_is_sent_and_never_recorded(
    env: BrokerEnv, daemon: FakeDaemon, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    async with running(env):
        await unlock(env)
        answer = await send(env, "POST", SERVER, X_Registry_Auth="Y2xpZW50cw==")
        assert answer.status == 200
        await wait_for(lambda: any(r["type"] == "completion" for r in read_audit(env.audit_dir)))

    (pull,) = pulls(daemon)
    assert query(pull) == [
        ("fromImage", "registry.example.com/team/server"),
        ("tag", PRIVATE_DIGEST),
    ]
    header = pull.header("X-Registry-Auth")
    assert header is not None
    assert json.loads(base64.urlsafe_b64decode(header)) == {
        "username": "ci-reader",
        "password": PASSWORD,
        "serveraddress": "registry.example.com",
    }
    written = [p.read_text() for p in env.audit_dir.rglob("*") if p.is_file()]
    assert written
    for text in (*written, caplog.text, env.stderr.getvalue()):
        assert header not in text
        assert PASSWORD not in text


async def test_a_locked_store_refuses_only_what_needs_it(
    env: BrokerEnv, daemon: FakeDaemon
) -> None:
    async with running(env):
        refused = await send(env, "POST", SERVER)
        assert (refused.status, refused.message) == (403, f"modgudr: {LOCKED_MESSAGE}")
        assert (await send(env, "POST", ALPINE)).status == 200
        await unlock(env)
        assert (await send(env, "POST", SERVER)).status == 200
        await lock(env)
        assert (await send(env, "POST", SERVER)).status == 403
    assert len(pulls(daemon)) == 2


@pytest.mark.parametrize(
    "pins",
    [
        pytest.param({}, id="no-pin"),
        pytest.param({"hosts": ["other.example.com"]}, id="another-host"),
        pytest.param({"hosts": ["registry.example.com:5000"]}, id="another-port"),
    ],
)
async def test_a_secret_goes_only_where_it_is_pinned(
    env: BrokerEnv, daemon: FakeDaemon, pins: Mapping[str, object]
) -> None:
    write_secrets(env.secrets_file, {**SECRETS, "registry": {"value": PASSWORD, **pins}})
    async with running(env):
        await unlock(env)
        answer = await send(env, "POST", SERVER)
    assert answer.status == 403
    assert "pin" in answer.message
    assert pulls(daemon) == []


async def test_a_secret_of_another_store_stops_the_start(env: BrokerEnv) -> None:
    registry_entry(env, "other:item")
    with pytest.raises(StartError, match=r"docker\.registries\.registry\.example\.com uses"):
        build(env.config)


@pytest.mark.parametrize("name", ["alpine:3.22", f"docker.io/library/alpine@{DIGEST}"])
async def test_an_inspect_asks_for_the_digest(
    env: BrokerEnv, daemon: FakeDaemon, name: str
) -> None:
    pinned = f"/images/docker.io/library/alpine@{DIGEST}/json"
    daemon.reply("GET", pinned, {"Id": DIGEST})
    async with running(env):
        answer = await send(env, "GET", f"/v1.47/images/{name}/json")
    assert (answer.status, json.loads(answer.body)) == (200, {"Id": DIGEST})
    assert daemon.lines[-1] == f"GET /v1.47{pinned}"


@pytest.mark.parametrize("name", ["busybox", "alpine:3.21", "0" * 64])
async def test_an_image_no_profile_lists_is_not_there(
    env: BrokerEnv, daemon: FakeDaemon, name: str
) -> None:
    async with running(env):
        answer = await send(env, "GET", f"/v1.47/images/{name}/json")
    assert (answer.status, answer.message) == (404, f"No such image: {name}")
    assert not [line for line in daemon.lines if "/images/" in line]


# --- the image list ------------------------------------------------------------------------------


def image(number: int, *digests: str, tags: tuple[str, ...] = ()) -> dict[str, object]:
    """An image as the daemon lists it, with details that a client must not get."""
    return {
        "Id": f"sha256:{number:064x}",
        "ParentId": "sha256:parent",
        "RepoTags": list(tags),
        "RepoDigests": list(digests),
        "Created": number,
        "Size": 100 + number,
        "SharedSize": 7,
        "Labels": {"n": str(number)},
        "Containers": 3,
        "Manifests": [{"ImageData": {"Containers": ["foreign-container"]}}],
    }


DAEMON_IMAGES = [
    image(1, f"alpine@{DIGEST}", f"secret/copy@{DIGEST}", tags=("alpine:3.22", "secret/copy:1")),
    image(2, f"registry.example.com/team/server@{PRIVATE_DIGEST}"),
    # The listed name with another digest, the listed digest under another name, and no name.
    image(3, f"alpine@{PRIVATE_DIGEST}", tags=("alpine:latest",)),
    image(4, f"busybox@{DIGEST}", tags=("busybox:latest",)),
    image(5, f"<none>@{DIGEST}", tags=("<none>:<none>",)),
    {**image(6, tags=("local:1",)), "RepoDigests": None},
]


async def listed(env: BrokerEnv, daemon: FakeDaemon, asked: str = "") -> list[dict[str, object]]:
    daemon.reply("GET", "/images/json", DAEMON_IMAGES)
    async with running(env):
        answer = await send(env, "GET", f"/v1.47/images/json{asked}")
    assert answer.status == 200, answer.body
    assert daemon.lines[-1] == "GET /v1.47/images/json?digests=1"
    return json.loads(answer.body)


@pytest.mark.parametrize("asked", ["", "?all=1&digests=0&shared-size=1&manifests=1&filters=%7B%7D"])
async def test_the_list_has_only_listed_images(
    env: BrokerEnv, daemon: FakeDaemon, asked: str
) -> None:
    alpine, server = await listed(env, daemon, asked)
    assert alpine == {
        "Id": f"sha256:{1:064x}",
        "ParentId": "",
        "RepoTags": ["alpine:3.22"],
        "RepoDigests": [f"alpine@{DIGEST}"],
        "Created": 1,
        "Size": 101,
        "SharedSize": -1,
        "Labels": {"n": "1"},
        "Containers": -1,
    }
    # The daemon has no tag for an image that was pulled by digest. The profile has.
    assert server["RepoTags"] == ["registry.example.com/team/server:1.4"]


@pytest.mark.parametrize(
    ("reference", "ids"),
    [
        ("alpine", [1]),
        ("docker.io/library/alpine:3.22", [1]),
        ("alpine:latest", []),
        ("busybox", []),
        ("registry.example.com/team/server:1.4", [2]),
    ],
)
async def test_the_list_filtered_by_reference(
    env: BrokerEnv, daemon: FakeDaemon, reference: str, ids: list[int]
) -> None:
    filters = quote(json.dumps({"reference": {reference: True}}))
    found = await listed(env, daemon, f"?filters={filters}")
    assert [item["Created"] for item in found] == ids


@pytest.mark.parametrize(
    ("asked", "status"),
    [
        ("foo=1", 403),
        ("all=1&all=0", 400),
        ("filters=x", 400),
        ("filters=" + quote('{"since": ["alpine"]}'), 403),
        ("filters=" + quote('{"reference": ["alp*"]}'), 400),
    ],
)
async def test_a_refused_list(env: BrokerEnv, daemon: FakeDaemon, asked: str, status: int) -> None:
    async with running(env):
        answer = await send(env, "GET", f"/v1.47/images/json?{asked}")
    assert answer.status == status
    assert not [line for line in daemon.lines if "/images/json" in line]
