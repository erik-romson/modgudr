"""The forwarders behind `docker.sock`: what a create makes, in which order, and what goes again."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import AsyncIterator, Mapping
from pathlib import Path
from typing import Any

import pytest

from modgudr.broker.app import Broker
from modgudr.broker.docker.daemon import DaemonError
from modgudr.broker.docker.model import Profile
from modgudr.broker.docker.resources import Resources
from tests.support.brokerfx import BrokerEnv, read_audit, running, wait_for
from tests.support.dockerfx import (
    INSTALL_ID,
    START,
    FakeDaemon,
    FakeEngine,
    FakeSessions,
    Message,
    agent_session,
    connect,
)
from tests.support.dockerpolicyfx import IMAGE, make_docker_env, make_project, write_project

PLAIN = "docker.io/library/redis:7@sha256:" + "1" * 64
LAN = "docker.io/library/nginx:1@sha256:" + "2" * 64
FORWARDER = "docker.io/library/python@sha256:" + "0" * 64
NETWORK_CREATE = "/networks/create"
CONTAINER_CREATE = "/containers/create"
EGRESS = ["api.example.com:443", "db.example.com:5432", "api.example.com:8443"]
PROFILES: Mapping[str, Mapping[str, object]] = {
    "shared": {"images": [IMAGE], "egress": EGRESS, "ports": [8080]},
    "plain": {"images": [PLAIN], "ports": [8080]},
    "lan": {"images": [LAN], "ports": [8080], "publish": "lan"},
}
IN_USE = (
    "failed to set up container networking: driver failed programming external connectivity on "
    "endpoint quiet_door (0a1b2c): Bind for 127.0.0.1:8080 failed: port is already allocated"
)


@pytest.fixture
def project(shortdir: Path) -> Path:
    return Path(os.path.realpath(make_project(shortdir)))


@pytest.fixture
def exit_hosts() -> dict[str, list[str]]:
    return {}


@pytest.fixture
def env(shortdir: Path, project: Path, exit_hosts: dict[str, list[str]]) -> BrokerEnv:
    return make_docker_env(
        shortdir,
        scoped=[project],
        profiles=PROFILES,
        ceiling={"publishLan": True, "deniedCidrs": ["203.0.113.0/24"]},
        docker_sessions=FakeSessions(agent_session(project)),
        docker_install_id=INSTALL_ID,
        docker_exit_hosts=exit_hosts,
    )


@pytest.fixture
async def daemon(env: BrokerEnv) -> AsyncIterator[FakeDaemon]:
    async with FakeDaemon(env.config.user_home / "docker.sock").running() as fake:
        yield fake


@pytest.fixture
def engine(daemon: FakeDaemon) -> FakeEngine:
    return FakeEngine(daemon)


async def call(env: BrokerEnv, method: str, target: str, body: object = None) -> Message:
    """One request on a connection of its own."""
    content = None if body is None else json.dumps(body).encode()
    async with connect(env.config.docker_socket) as client:
        return await client.request(method, f"/v1.47{target}", content)


async def create(env: BrokerEnv, image: str = "alpine:3.22", **ports: str) -> Message:
    """A create that publishes `p80="8080"`: container port 80 at host port 8080."""
    bindings = {f"{key[1:]}/tcp": [{"HostPort": port}] for key, port in ports.items()}
    body = {"Image": image, "HostConfig": {"PortBindings": bindings}}
    return await call(env, "POST", CONTAINER_CREATE, body)


async def prepare_profile(
    broker: Broker, project: Path, name: str, profile: Mapping[str, object]
) -> None:
    """What a build asks of the broker before it starts: the profile's network and forwarders."""
    front = broker._docker  # pyright: ignore[reportPrivateUsage]
    assert front is not None
    resources: Resources = front._resources  # pyright: ignore[reportPrivateUsage]
    await resources.prepare_profile(
        agent_session(project), name, Profile.model_validate(profile), "audit-build"
    )


def changes(daemon: FakeDaemon) -> list[str]:
    """What the daemon was asked to change, as `<method> <path>` without version and query."""
    lines = [line.partition("?")[0].split(" ") for line in daemon.lines]
    return [f"{method} /{target.split('/', 2)[2]}" for method, target in lines if method != "GET"]


def resources(env: BrokerEnv) -> list[tuple[object, ...]]:
    return [
        (r["action"], r["kind"], r["result"])
        for r in read_audit(env.audit_dir)
        if r["type"] == "docker.resource"
    ]


def roles(engine: FakeEngine) -> list[str]:
    return [container["Labels"]["modgudr.role"] for container in engine.containers]


def endpoints(body: Mapping[str, Any]) -> dict[str, Any]:
    return body["NetworkingConfig"]["EndpointsConfig"]


def config(body: Mapping[str, Any], mode: str) -> dict[str, Any]:
    """The forwarder's settings in its command."""
    assert body["Cmd"][:2] == ["python3", "-c"]
    assert body["Cmd"][3] == mode
    return json.loads(body["Cmd"][4])


async def test_the_first_create_with_egress(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    async with running(env):
        assert (await create(env)).status == 201
        ids = [container["Id"] for container in engine.containers]
        assert changes(daemon) == [
            "POST /networks/create",
            "POST /networks/create",
            "POST /containers/create",
            f"POST /containers/{ids[0]}/start",
            "POST /containers/create",
            f"POST /containers/{ids[1]}/start",
            "POST /containers/create",
            f"POST /containers/{ids[2]}/start",
            "POST /containers/create",
        ]
        assert resources(env) == [
            ("create", kind, "ok") for kind in ("network", "network", "exit", "door", "door")
        ]
        # The second create finds all of it.
        assert (await create(env)).status == 201
    assert roles(engine) == ["exit", "door", "door", "workload", "workload"]
    assert len(engine.sent(NETWORK_CREATE)) == 2

    inside, outside = engine.sent(NETWORK_CREATE)
    owner = {
        "modgudr.broker": INSTALL_ID,
        "modgudr.owner": "key-a",
        "modgudr.session": "s-a",
        "modgudr.profile": "shared",
    }
    assert outside == {
        "Name": f"{inside['Name']}-out",
        "Driver": "bridge",
        "Labels": {**owner, "modgudr.network": "outside"},
    }
    leave, api, db, workload, _ = engine.sent(CONTAINER_CREATE)
    for body, role in ((leave, "exit"), (api, "door"), (db, "door")):
        assert body["Labels"] == {**owner, "modgudr.role": role}
        assert (body["Image"], body["User"]) == (FORWARDER, "65534")
        assert body["HostConfig"] == {
            "NetworkMode": outside["Name"],
            "ReadonlyRootfs": True,
            "CapDrop": ["ALL"],
            "Memory": 64 * 1024**2,
            "MemorySwap": 64 * 1024**2,
            "Sysctls": {"net.ipv4.ip_forward": "0"},
        }
    assert "bridge" not in [name for body in (leave, api, db, workload) for name in endpoints(body)]

    settings = config(leave, "exit")
    assert settings["routes"] == {str(20000 + i): entry for i, entry in enumerate(EGRESS)}
    subnets = [network["IPAM"]["Config"][0]["Subnet"] for network in engine.networks]
    assert settings["deny"][-3:] == [*subnets, "203.0.113.0/24"]
    assert "echo.example.net" in settings["denyNames"]
    assert endpoints(leave).keys() == {outside["Name"]}
    (alias,) = endpoints(leave)[outside["Name"]]["Aliases"]
    for body, host, ports in (
        (api, "api.example.com", {"443": 20000, "8443": 20002}),
        (db, "db.example.com", {"5432": 20001}),
    ):
        assert endpoints(body) == {inside["Name"]: {"Aliases": [host]}, outside["Name"]: {}}
        assert config(body, "relay") == {"target": alias, "ports": ports}
    assert endpoints(workload).keys() == {inside["Name"]}


async def test_concurrent_first_creates_make_one_exit(env: BrokerEnv, engine: FakeEngine) -> None:
    async with running(env):
        answers = await asyncio.gather(create(env), create(env))
    assert [answer.status for answer in answers] == [201, 201]
    assert sorted(roles(engine)) == ["door", "door", "exit", "workload", "workload"]


@pytest.mark.parametrize("at", [CONTAINER_CREATE, START])
async def test_a_failing_second_door_takes_everything_back(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine, at: str
) -> None:
    def refuse(path: str, body: Mapping[str, Any]) -> tuple[int, str] | None:
        if path != at:
            return None
        second = any("db.example.com" in e.get("Aliases", ()) for e in endpoints(body).values())
        return (500, "no space left") if second else None

    async with running(env):
        engine.refuse = refuse
        answer = await create(env)
        assert (answer.status, "no space left" in answer.message) == (502, True)
        assert (engine.containers, engine.networks) == ([], [])
        removed = [kind for action, kind, _ in resources(env) if action == "remove"]
        started = ["door"] if at == START else []
        assert removed == [*started, "door", "exit", "network", "network"]
        deleted = [line for line in daemon.lines if line.startswith("DELETE /v1.44/containers/")]
        assert all(line.endswith("?force=1&v=1") for line in deleted)
        # The next create starts over.
        engine.refuse = None
        assert (await create(env)).status == 201
    assert roles(engine) == ["exit", "door", "door", "workload"]


async def test_a_prepared_profile_needs_nothing_more_for_a_create(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine, project: Path
) -> None:
    async with running(env) as broker:
        await prepare_profile(broker, project, "shared", PROFILES["shared"])
        assert roles(engine) == ["exit", "door", "door"]
        assert len(engine.networks) == 2
        before = len(changes(daemon))
        assert (await create(env)).status == 201
        assert changes(daemon)[before:] == ["POST /containers/create"]
    assert roles(engine) == ["exit", "door", "door", "workload"]
    assert len(engine.networks) == 2
    assert resources(env) == [
        ("create", kind, "ok") for kind in ("network", "network", "exit", "door", "door")
    ]


@pytest.mark.parametrize("at", [CONTAINER_CREATE, START])
async def test_a_failing_second_door_takes_a_prepared_profile_back(
    env: BrokerEnv, engine: FakeEngine, project: Path, at: str
) -> None:
    def refuse(path: str, body: Mapping[str, Any]) -> tuple[int, str] | None:
        if path != at:
            return None
        second = any("db.example.com" in e.get("Aliases", ()) for e in endpoints(body).values())
        return (500, "no space left") if second else None

    async with running(env) as broker:
        engine.refuse = refuse
        with pytest.raises(DaemonError, match="no space left"):
            await prepare_profile(broker, project, "shared", PROFILES["shared"])
        assert (engine.containers, engine.networks) == ([], [])
        removed = [kind for action, kind, _ in resources(env) if action == "remove"]
        started = ["door"] if at == START else []
        assert removed == [*started, "door", "exit", "network", "network"]


async def test_a_prepared_profile_without_egress_is_one_internal_network(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine, project: Path
) -> None:
    async with running(env) as broker:
        await prepare_profile(broker, project, "plain", PROFILES["plain"])
        assert changes(daemon) == ["POST /networks/create"]
    (inside,) = engine.sent(NETWORK_CREATE)
    assert inside["Internal"] is True
    assert engine.containers == []


async def test_a_changed_profile_gets_a_new_exit(
    env: BrokerEnv, engine: FakeEngine, project: Path
) -> None:
    async def approve(*egress: str) -> None:
        profile = {"images": [IMAGE], "egress": egress}
        text = json.dumps({"profiles": {"shared": profile}})
        write_project(project, text)
        broker.trust.approve(project, text.encode())

    async with running(env) as broker:
        assert (await create(env)).status == 201
        await approve("other.example.com:443")
        assert (await create(env)).status == 201
        assert roles(engine) == ["workload", "exit", "door", "workload"]
        (leave,) = engine.with_role("exit")
        assert config(leave, "exit")["routes"] == {"20000": "other.example.com:443"}
        await approve()
        assert (await create(env)).status == 201
    assert roles(engine) == ["workload"] * 3


async def test_an_incomplete_set_is_made_again(env: BrokerEnv, engine: FakeEngine) -> None:
    async with running(env):
        assert (await create(env)).status == 201
        engine.containers.remove(engine.with_role("door")[0])
        assert (await create(env)).status == 201
    assert sorted(roles(engine)) == ["door", "door", "exit", "workload", "workload"]


async def test_the_exit_gets_the_hosts_of_the_test_seam(
    env: BrokerEnv, engine: FakeEngine, exit_hosts: dict[str, list[str]]
) -> None:
    async with running(env):
        exit_hosts["api.example.com"] = ["192.0.2.1"]
        assert (await create(env)).status == 201
    (leave,) = engine.with_role("exit")
    assert config(leave, "exit")["hosts"] == exit_hosts


async def test_without_egress_only_a_port_needs_the_outside(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    async with running(env):
        assert (await create(env, "redis:7")).status == 201
        assert changes(daemon) == ["POST /networks/create", "POST /containers/create"]
        before = len(changes(daemon))
        assert (await create(env, "redis:7", p80="", p443="8080")).status == 201
        (ingress,) = engine.with_role("ingress")
        assert changes(daemon)[before:] == [
            "POST /networks/create",
            "POST /containers/create",
            f"POST /containers/{ingress['Id']}/start",
            "POST /containers/create",
        ]
    inside, outside = engine.sent(NETWORK_CREATE)
    assert outside["Labels"]["modgudr.network"] == "outside"
    _, forwarder, workload = engine.sent(CONTAINER_CREATE)
    alias = workload["Labels"]["modgudr.alias"]
    assert forwarder["Labels"]["modgudr.alias"] == alias
    assert json.loads(forwarder["Labels"]["modgudr.ports"]) == {
        "80/tcp": [{"HostIp": "", "HostPort": ""}],
        "443/tcp": [{"HostIp": "", "HostPort": "8080"}],
    }
    assert config(forwarder, "relay") == {"target": alias, "ports": {"80": 80, "443": 443}}
    assert endpoints(forwarder) == {inside["Name"]: {}, outside["Name"]: {}}
    assert forwarder["HostConfig"]["NetworkMode"] == outside["Name"]
    assert forwarder["ExposedPorts"] == {"80/tcp": {}, "443/tcp": {}}
    assert forwarder["HostConfig"]["PortBindings"] == {
        "80/tcp": [{"HostIp": "127.0.0.1", "HostPort": ""}],
        "443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
    }
    assert "PortBindings" not in workload["HostConfig"]
    assert endpoints(workload).keys() == {inside["Name"]}


async def test_publish_lan(env: BrokerEnv, engine: FakeEngine) -> None:
    async with running(env):
        assert (await create(env, "nginx:1", p80="8080")).status == 201
        body = {
            "Image": "nginx:1",
            "HostConfig": {"PortBindings": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": ""}]}},
        }
        assert (await call(env, "POST", CONTAINER_CREATE, body)).status == 201
    bindings = [c["HostConfig"]["PortBindings"]["80/tcp"] for c in engine.with_role("ingress")]
    assert bindings == [
        [{"HostIp": "0.0.0.0", "HostPort": "8080"}],
        # What the client asks for is narrower.
        [{"HostIp": "127.0.0.1", "HostPort": ""}],
    ]


@pytest.mark.parametrize(
    "message",
    [
        IN_USE,
        "ports are not available: exposing port TCP 127.0.0.1:8080 -> 127.0.0.1:0: listen tcp4 "
        "127.0.0.1:8080: bind: address already in use",
    ],
    ids=["container", "program"],
)
async def test_a_port_in_use(env: BrokerEnv, engine: FakeEngine, message: str) -> None:
    def refuse(path: str, body: Mapping[str, Any]) -> tuple[int, str] | None:
        return (500, message) if path == START and "PortBindings" in body["HostConfig"] else None

    async with running(env):
        assert (await create(env, "redis:7")).status == 201
        engine.refuse = refuse
        answer = await create(env, "redis:7", p80="8080")
        text = "modgudr: port 8080 is in use on 127.0.0.1"
        assert (answer.status, answer.message) == (409, text)
        assert roles(engine) == ["workload"]
        # The outside network was this create's own, the profile network was not.
        assert len(engine.networks) == 1
        engine.refuse = None
        assert (await create(env, "redis:7", p80="8080")).status == 201
        await wait_for(lambda: len(completions(env)) == 3)
        assert completions(env) == [201, 409, 201]


def completions(env: BrokerEnv) -> list[object]:
    return [r["status"] for r in read_audit(env.audit_dir) if r["type"] == "completion"]


async def test_a_failed_workload_takes_its_forwarder_with_it(
    env: BrokerEnv, engine: FakeEngine
) -> None:
    def refuse(path: str, body: Mapping[str, Any]) -> tuple[int, str] | None:
        workload = body["Labels"].get("modgudr.role") == "workload"
        return (404, "No such image: alpine") if workload else None

    async with running(env):
        engine.refuse = refuse
        answer = await create(env, p80="8080")
        assert (answer.status, answer.message) == (404, "No such image: alpine")
        # The exit and the doors wait for the next try.
        assert roles(engine) == ["exit", "door", "door"]
        assert resources(env)[-1] == ("remove", "ingress", "ok")


async def test_a_removed_workload_takes_its_forwarder_with_it(
    env: BrokerEnv, engine: FakeEngine
) -> None:
    async with running(env):
        for port in ("8080", ""):
            assert (await create(env, "redis:7", p80=port)).status == 201
        first, second = engine.with_role("workload")
        gone, kept = engine.with_role("ingress")
        assert (await call(env, "DELETE", f"/containers/{first['Id']}?force=1")).status == 204
        assert engine.containers == [kept, second]
        assert resources(env)[-1] == ("remove", "ingress", "ok")
        # A forwarder is nobody's.
        for method, target in (("GET", "json"), ("POST", "start"), ("POST", "stop")):
            answer = await call(env, method, f"/containers/{kept['Id']}/{target}")
            assert answer.status == 404
        assert (await call(env, "DELETE", f"/containers/{kept['Id']}")).status == 404
    assert gone["HostConfig"]["PortBindings"]["80/tcp"][0]["HostPort"] == "8080"


async def test_a_start_starts_the_stopped_forwarders_first(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    async with running(env):
        for _ in range(2):
            assert (await create(env, p80="")).status == 201
        (leave,), doors = engine.with_role("exit"), engine.with_role("door")
        ingress, _ = engine.with_role("ingress")
        workload, _ = engine.with_role("workload")
        for container in engine.containers:
            container["State"] = "exited"
    # A broker restart loses nothing of this.
    async with running(env):
        before = len(changes(daemon))
        start = f"/containers/{workload['Id']}/start"
        assert (await call(env, "POST", start)).status == 204
        order = [leave, *doors, ingress, workload]
        assert changes(daemon)[before:] == [f"POST /containers/{c['Id']}/start" for c in order]
        # Those that run are left alone.
        assert (await call(env, "POST", start)).status == 204
        assert changes(daemon)[before + len(order) :] == [f"POST {start}"]


async def test_a_workload_does_not_start_without_its_forwarders(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    async with running(env):
        assert (await create(env, "redis:7", p80="8080")).status == 201
        (ingress,), (workload,) = engine.with_role("ingress"), engine.with_role("workload")
        ingress["State"] = "exited"
        engine.refuse = lambda path, body: (500, IN_USE) if body is ingress else None
        answer = await call(env, "POST", f"/containers/{workload['Id']}/start")
        assert (answer.status, "port 8080 is in use" in answer.message) == (409, True)
    assert workload["State"] == "created"


async def test_inspect_and_list_show_the_ports(env: BrokerEnv, engine: FakeEngine) -> None:
    async with running(env):
        assert (await create(env, "redis:7", p80="8080")).status == 201
        (workload,) = engine.with_role("workload")
        inspected = json.loads((await call(env, "GET", f"/containers/{workload['Id']}/json")).body)
        listed = json.loads((await call(env, "GET", "/containers/json?all=1")).body)
    binding = {"HostIp": "127.0.0.1", "HostPort": "8080"}
    assert inspected["NetworkSettings"]["Ports"] == {"80/tcp": [binding]}
    assert inspected["HostConfig"]["PortBindings"] == {"80/tcp": [{**binding, "HostIp": ""}]}
    (item,) = listed
    port = {"IP": "127.0.0.1", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}
    assert (item["Id"], item["Ports"]) == (workload["Id"], [port])


async def test_a_missing_forwarder_image_is_pulled(
    env: BrokerEnv, daemon: FakeDaemon, engine: FakeEngine
) -> None:
    daemon.reply("GET", f"/images/{FORWARDER}/json", {"message": "No such image"}, status=404)
    daemon.reply("POST", "/images/create", chunks=[b'{"status":"Pulling"}\r\n', b'{"status":"Ok"}'])
    async with running(env):
        assert (await create(env, "redis:7", p80="")).status == 201
        (pull,) = [line for line in daemon.lines if "/images/create" in line]
        name, digest = FORWARDER.split("@")
        target = f"fromImage={name}&tag={digest}".replace("/", "%2F").replace(":", "%3A")
        assert pull == f"POST /v1.44/images/create?{target}"

        # The status was 200 before the pull failed.
        error = b'{"errorDetail":{"message":"toomanyrequests"},"error":"toomanyrequests"}\r\n'
        daemon.reply("POST", "/images/create", chunks=[b'{"status":"Pulling"}\r\n', error])
        answer = await create(env)
        assert (answer.status, "cannot be pulled: toomanyrequests" in answer.message) == (502, True)
    assert roles(engine) == ["ingress", "workload"]
    assert len(engine.networks) == 2
