"""The create body: one row per key and value class."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from modgudr.broker.docker.create import (
    HOST_CONFIG_KEYS,
    CreateContext,
    CreatePlan,
    check_create,
    check_query,
    default_limits,
)
from modgudr.broker.docker.model import DockerCeiling, Profile
from modgudr.broker.docker.refusal import Refusal
from tests.support.dockerfx import INSTALL_ID, agent_session

D = "sha256:" + "d" * 64
E = "sha256:" + "e" * 64
GIB = 1024**3
TESTCONTAINERS = Path(__file__).parents[2] / "data" / "docker" / "testcontainers-create.json"

CEILING = DockerCeiling.model_validate(
    {
        "registries": ["docker.io"],
        "maxContainers": 6,
        "memory": "4GiB",
        "cpus": 2,
        "publishLan": True,
        "forwarderImage": f"python:3.13-alpine@{D}",
    }
)
PROFILES = {
    name: Profile.model_validate(profile)
    for name, profile in {
        "web": {"images": [f"alpine:3.22@{D}"], "ports": [8080]},
        "small": {"images": [f"redis:7@{D}"], "memory": "1GiB", "cpus": 0.5},
        "lan": {"images": [f"nginx:1@{D}"], "publish": "lan"},
        "sealed": {"images": [f"busybox:1@{D}"], "sealed": True},
        "one": {"images": [f"postgres:17@{D}"]},
        "two": {"images": [f"postgres:17@{E}", f"mysql:8@{D}", f"mysql:8@{E}"]},
        "testcontainers": {"images": [f"postgres:17-alpine@{D}"]},
        "shop": {
            "images": [f"eclipse-temurin:25-jdk@{D}"],
            "builds": ["shop-server:local", "shop-relay:local"],
        },
    }.items()
}
CONTEXT = CreateContext(agent_session(Path("/work")), INSTALL_ID, PROFILES, CEILING)


def check(body: object) -> CreatePlan | Refusal:
    return check_create(body if isinstance(body, bytes) else json.dumps(body).encode(), CONTEXT)


def accepted(image: str = "alpine:3.22", **body: object) -> CreatePlan:
    plan = check({"Image": image, **body})
    assert isinstance(plan, CreatePlan), plan
    return plan


def refused(image: str = "alpine:3.22", **body: object) -> str:
    refusal = check({"Image": image, **body})
    assert isinstance(refusal, Refusal)
    assert refusal.status == 403
    return str(refusal)


def host(plan: CreatePlan) -> dict[str, Any]:
    value: Any = plan.body["HostConfig"]
    return value


# --- what the proxy adds -------------------------------------------------------------------------


def test_a_minimal_body() -> None:
    plan = accepted()
    assert re.fullmatch(r"w-[0-9a-f]{12}", plan.alias)
    network = host(plan)["NetworkMode"]
    assert re.fullmatch(r"modgudr-[0-9a-f]{12}-web", network)
    assert plan.body == {
        "Image": f"docker.io/library/alpine@{D}",
        "Labels": {
            "modgudr.broker": INSTALL_ID,
            "modgudr.owner": "key-a",
            "modgudr.session": "s-a",
            "modgudr.profile": "web",
            "modgudr.alias": plan.alias,
            "modgudr.role": "workload",
        },
        "HostConfig": {
            "NetworkMode": network,
            "Memory": 4 * GIB,
            "MemorySwap": 4 * GIB,
            "NanoCpus": 2 * 10**9,
        },
        "NetworkingConfig": {"EndpointsConfig": {network: {"Aliases": [plan.alias]}}},
    }
    assert (plan.profile_name, plan.profile, plan.ports) == ("web", PROFILES["web"], {})
    assert accepted().alias != plan.alias


def test_a_docker_java_body() -> None:
    """Every host key is null, and the lists are empty."""
    nulls = {**dict.fromkeys(HOST_CONFIG_KEYS), "Binds": []}
    assert "LxcConf" in nulls
    plan = accepted(Cmd=[], Env=[], Volumes={}, Entrypoint=None, HostConfig=nulls)
    assert host(plan).keys() == {"NetworkMode", "Memory", "MemorySwap", "NanoCpus"}


def test_the_testcontainers_postgresql_body() -> None:
    """The live test compares this fixture with what Testcontainers really sends."""
    plan = check(TESTCONTAINERS.read_bytes())
    assert isinstance(plan, CreatePlan), plan
    assert plan.body["Cmd"] == ["postgres", "-c", "fsync=off"]
    assert plan.ports == {"5432/tcp": [{"HostIp": "", "HostPort": ""}]}
    assert host(plan).keys() == {"NetworkMode", "Memory", "MemorySwap", "NanoCpus"}


#: One `EndpointSettings` as the Docker CLI writes it when the user names no network.
CLI_ENDPOINT: dict[str, object] = {
    "IPAMConfig": None,
    "Links": None,
    "Aliases": None,
    "DriverOpts": None,
    "GwPriority": 0,
    "NetworkID": "",
    "EndpointID": "",
    "Gateway": "",
    "IPAddress": "",
    "MacAddress": "",
    "IPPrefixLen": 0,
    "IPv6Gateway": "",
    "GlobalIPv6Address": "",
    "GlobalIPv6PrefixLen": 0,
    "DNSNames": None,
}


@pytest.mark.parametrize("endpoint", [None, {}, CLI_ENDPOINT])
def test_the_docker_cli_defaults_are_not_forwarded(endpoint: object) -> None:
    plan = accepted(
        HostConfig={"NetworkMode": "default", "MemorySwappiness": -1},
        NetworkingConfig={"EndpointsConfig": {"default": endpoint}},
    )
    network = host(plan)["NetworkMode"]
    assert host(plan).keys() == {"NetworkMode", "Memory", "MemorySwap", "NanoCpus"}
    assert plan.body["NetworkingConfig"] == {
        "EndpointsConfig": {network: {"Aliases": [plan.alias]}}
    }


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("IPAMConfig", {"IPv4Address": "192.0.2.1"}),
        ("Links", ["other:db"]),
        ("Aliases", ["db"]),
        ("DriverOpts", {"a": "b"}),
        ("GwPriority", 1),
        ("GwPriority", -1),
        ("NetworkID", "x"),
        ("MacAddress", "02:0:0:0:0:1"),
        ("Foo", None),
    ],
)
def test_a_setting_of_the_default_endpoint_is_refused(key: str, value: object) -> None:
    endpoints = {"default": {**CLI_ENDPOINT, key: value}}
    path = f"NetworkingConfig.EndpointsConfig.default.{key} is not"
    assert path in refused(NetworkingConfig={"EndpointsConfig": endpoints})


# --- values that are forwarded as they are -------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("Hostname", "db"),
        ("Domainname", "example.com"),
        ("User", "1000:1000"),
        ("WorkingDir", "/work"),
        ("StopSignal", "SIGINT"),
        ("StopTimeout", 5),
        ("Tty", True),
        ("OpenStdin", True),
        ("StdinOnce", True),
        ("AttachStdin", True),
        ("AttachStdout", False),
        ("AttachStderr", True),
        ("NetworkDisabled", True),
        ("ExposedPorts", {"80/tcp": {}, "65535/tcp": {}}),
        ("Env", ["A=b", "C"]),
        ("Cmd", ["sh", "-c", "true"]),
        ("Cmd", []),
        ("Entrypoint", [""]),
        # The daemon then drops the image's entrypoint.
        ("Entrypoint", []),
        ("Healthcheck", {"Test": ["NONE"]}),
        ("Healthcheck", {"Interval": 1, "Timeout": 2, "Retries": 3, "StartPeriod": 4}),
        ("Healthcheck", {"StartInterval": 5}),
        ("Volumes", {"/data": {}}),
    ],
)
def test_allowed_values(key: str, value: object) -> None:
    assert accepted(**{key: value}).body[key] == value


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("AutoRemove", True),
        ("ReadonlyRootfs", True),
        ("Init", False),
        ("ConsoleSize", [24, 80]),
        ("CapDrop", ["ALL"]),
        ("Umask", 18),
        ("RestartPolicy", {"Name": "no"}),
        ("RestartPolicy", {"Name": ""}),
        ("LogConfig", {"Type": "", "Config": {}}),
        ("LogConfig", {"Type": "local", "Config": {"max-size": "1m", "max-file": "2"}}),
        ("LogConfig", {"Type": "json-file"}),
        ("LogConfig", {"Type": "none"}),
        ("Tmpfs", {"/run": "", "/tmp": "size=64m,mode=1777,rw,noexec,nosuid,nodev", "/r": "ro"}),
        ("ShmSize", 4 * GIB),
        ("IpcMode", "private"),
        ("IpcMode", "shareable"),
        ("IpcMode", "none"),
        ("CgroupnsMode", "private"),
        ("OomScoreAdj", 500),
    ],
)
def test_allowed_host_values(key: str, value: object) -> None:
    assert host(accepted(HostConfig={key: value}))[key] == value


def test_labels_are_kept() -> None:
    plan = accepted(Labels={"org.testcontainers": "true", "modgudr.profile": "web"})
    labels: Any = plan.body["Labels"]
    assert (labels["org.testcontainers"], labels["modgudr.profile"]) == ("true", "web")


@pytest.mark.parametrize("value", [None, {}, {"EndpointsConfig": None}, {"EndpointsConfig": {}}])
def test_an_empty_networking_config_is_replaced(value: object) -> None:
    plan = accepted(NetworkingConfig=value, HostConfig=None)
    network = host(plan)["NetworkMode"]
    assert plan.body["NetworkingConfig"] == {
        "EndpointsConfig": {network: {"Aliases": [plan.alias]}}
    }


@pytest.mark.parametrize("mode", [None, "", "default", "bridge"])
def test_the_network_mode_is_replaced(mode: str | None) -> None:
    assert host(accepted(HostConfig={"NetworkMode": mode}))["NetworkMode"].endswith("-web")


# --- keys that must be empty ---------------------------------------------------------------------

EMPTY_ONLY: dict[str, object] = {
    "Binds": ["/:/h"],
    "Mounts": [{"Type": "bind", "Source": "/", "Target": "/h"}],
    "VolumesFrom": ["other"],
    "VolumeDriver": "local",
    "Privileged": True,
    "CapAdd": ["SYS_ADMIN"],
    "Devices": [{"PathOnHost": "/dev/null", "PathInContainer": "/dev/null"}],
    "DeviceRequests": [{"Driver": "nvidia"}],
    "DeviceCgroupRules": ["c 13:* rwm"],
    "PidMode": "host",
    "UTSMode": "host",
    "UsernsMode": "host",
    "Cgroup": "x",
    "CgroupParent": "/x",
    "SecurityOpt": ["seccomp=unconfined"],
    "Sysctls": {"net.ipv4.ip_forward": "1"},
    "Runtime": "runc",
    "Isolation": "default",
    "ExtraHosts": ["h:host-gateway"],
    "Dns": ["192.0.2.1"],
    "DnsOptions": ["ndots:1"],
    "DnsSearch": ["example.com"],
    "Links": ["other:db"],
    "GroupAdd": ["docker"],
    "StorageOpt": {"size": "120G"},
    "Annotations": {"a": "b"},
    "PublishAllPorts": True,
    "ContainerIDFile": "/x",
    "OomKillDisable": True,
    "Ulimits": [{"Name": "nofile", "Soft": 1, "Hard": 1}],
    "PidsLimit": -1,
    "CpuShares": 1,
    "CpuPeriod": 1,
    "CpuQuota": -1,
    "CpuRealtimePeriod": 1,
    "CpuRealtimeRuntime": 1,
    "CpusetCpus": "0",
    "CpusetMems": "0",
    "MemoryReservation": 1,
    "MemorySwappiness": 60,
    "BlkioWeight": 10,
    "BlkioWeightDevice": [{}],
    "BlkioDeviceReadBps": [{}],
    "BlkioDeviceWriteBps": [{}],
    "BlkioDeviceReadIOps": [{}],
    "BlkioDeviceWriteIOps": [{}],
    "CpuCount": 1,
    "CpuPercent": 1,
    "IOMaximumIOps": 1,
    "IOMaximumBandwidth": 1,
    "KernelMemory": 1024,
    "KernelMemoryTCP": 1024,
    "LxcConf": [{"Key": "a", "Value": "b"}],
    "DiskQuota": 1,
    "Capabilities": ["ALL"],
}


@pytest.mark.parametrize("key", EMPTY_ONLY)
def test_a_host_key_that_must_be_empty(key: str) -> None:
    value = EMPTY_ONLY[key]
    assert refused(HostConfig={key: value}) == f"modgudr: HostConfig.{key} is not allowed"
    # `false`, 0, "", [] or {}, and null. None of them is forwarded.
    for empty in (type(value)(), None):
        assert key not in host(accepted(HostConfig={key: empty}))


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("ArgsEscaped", True),
        ("OnBuild", ["x"]),
        ("Shell", ["sh"]),
        ("MacAddress", "02:0:0:0:0:1"),
        ("PortSpecs", ["80"]),
    ],
)
def test_a_key_that_must_be_empty(key: str, value: object) -> None:
    assert refused(**{key: value}) == f"modgudr: {key} is not allowed"
    for empty in (type(value)(), None):
        assert key not in accepted(**{key: empty}).body


def test_a_volume_that_is_a_bind_mount() -> None:
    options = {"type": "none", "o": "bind", "device": "/"}
    mount = {"Type": "volume", "Target": "/d", "VolumeOptions": {"DriverConfig": options}}
    assert "HostConfig.Mounts is not allowed" in refused(HostConfig={"Mounts": [mount]})


@pytest.mark.parametrize("key", ["MaskedPaths", "ReadonlyPaths"])
def test_masks_are_null_only(key: str) -> None:
    assert key not in host(accepted(HostConfig={key: None}))
    for value in ([], ["/proc/kcore"]):
        assert f"HostConfig.{key} is not allowed" in refused(HostConfig={key: value})


# --- refused values ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "path"),
    [
        ({"privileged": True}, "privileged is not a known key"),
        ({"Foo": None}, "Foo is not a known key"),
        ({"hostConfig": {}}, "hostConfig is not a known key"),
        ({"Hostname": 1}, "Hostname"),
        ({"StopTimeout": True}, "StopTimeout"),
        ({"StopTimeout": 1.0}, "StopTimeout"),
        ({"Tty": 1}, "Tty"),
        ({"ExposedPorts": {"53/udp": {}}}, "ExposedPorts['53/udp']"),
        ({"ExposedPorts": {"80": {}}}, "ExposedPorts['80']"),
        ({"ExposedPorts": {"65536/tcp": {}}}, "ExposedPorts['65536/tcp']"),
        ({"ExposedPorts": {"80/tcp": {"a": 1}}}, "ExposedPorts['80/tcp']"),
        ({"Cmd": "sh"}, "Cmd"),
        ({"Cmd": [1]}, "Cmd[0]"),
        ({"Healthcheck": {"Foo": 1}}, "Healthcheck.Foo is not a known key"),
        ({"Healthcheck": {"Test": "x"}}, "Healthcheck.Test"),
        ({"Labels": {"modgudr.owner": "x"}}, "Labels['modgudr.owner']"),
        ({"Labels": {"modgudr.new": "x"}}, "Labels['modgudr.new']"),
        ({"Labels": {"a": 1}}, "Labels['a']"),
        ({"Labels": ["a"]}, "Labels"),
        ({"Volumes": {"/data": {"a": 1}}}, "Volumes['/data']"),
        ({"Volumes": {"/data": None}}, "Volumes['/data']"),
        ({"HostConfig": []}, "HostConfig"),
        ({"NetworkingConfig": {"EndpointsConfig": {"bridge": {}}}}, "EndpointsConfig.bridge"),
        (
            {"NetworkingConfig": {"EndpointsConfig": {"default": {}, "other": None}}},
            "EndpointsConfig.other",
        ),
        ({"NetworkingConfig": {"Foo": 1}}, "NetworkingConfig.Foo is not a known key"),
    ],
)
def test_refused_values(body: dict[str, object], path: str) -> None:
    assert path in refused(**body)


@pytest.mark.parametrize(
    ("key", "value", "path"),
    [
        ("Foo", 1, "Foo is not a known key"),
        ("privileged", False, "privileged is not a known key"),
        ("NetworkMode", "host", "NetworkMode"),
        ("NetworkMode", "none", "NetworkMode"),
        ("NetworkMode", "container:x", "NetworkMode"),
        ("NetworkMode", "other", "NetworkMode"),
        ("MemorySwappiness", -2, "MemorySwappiness"),
        ("MemorySwappiness", -1.0, "MemorySwappiness"),
        ("MemorySwappiness", "-1", "MemorySwappiness"),
        ("AutoRemove", 1, "AutoRemove"),
        ("ConsoleSize", [1], "ConsoleSize"),
        ("ConsoleSize", [1, -1], "ConsoleSize[1]"),
        ("CapDrop", "ALL", "CapDrop"),
        ("Umask", -1, "Umask"),
        ("RestartPolicy", {"Name": "always"}, "RestartPolicy.Name"),
        ("RestartPolicy", {"Name": "no", "MaximumRetryCount": 1}, "MaximumRetryCount"),
        ("LogConfig", {"Type": "syslog"}, "LogConfig.Type"),
        ("LogConfig", {"Config": {"syslog-address": "x"}}, "LogConfig.Config.syslog-address"),
        ("LogConfig", {"Config": {"max-size": 1}}, "LogConfig.Config.max-size"),
        ("Tmpfs", {"/x": "exec"}, "Tmpfs['/x']"),
        ("Tmpfs", {"/x": "size=1m,suid"}, "Tmpfs['/x']"),
        ("Tmpfs", {"/x": None}, "Tmpfs['/x']"),
        ("ShmSize", 4 * GIB + 1, "ShmSize"),
        ("ShmSize", -1, "ShmSize"),
        ("IpcMode", "host", "IpcMode"),
        ("IpcMode", "container:x", "IpcMode"),
        ("CgroupnsMode", "host", "CgroupnsMode"),
        ("OomScoreAdj", -1, "OomScoreAdj"),
        ("Memory", 4 * GIB + 1, "Memory"),
        ("Memory", -1, "Memory"),
        ("Memory", 1e9, "Memory"),
        ("MemorySwap", 4 * GIB + 1, "MemorySwap"),
        ("MemorySwap", -1, "MemorySwap"),
        ("NanoCpus", 2 * 10**9 + 1, "NanoCpus"),
    ],
)
def test_refused_host_values(key: str, value: object, path: str) -> None:
    message = refused(HostConfig={key: value})
    assert message.startswith("modgudr: HostConfig.")
    assert path in message


def test_every_problem_is_named() -> None:
    message = refused(Foo=1, Shell=["sh"], HostConfig={"Privileged": True, "PidMode": "host"})
    assert message == (
        "modgudr: Foo is not a known key; Shell is not allowed; "
        "HostConfig.Privileged is not allowed; HostConfig.PidMode is not allowed"
    )


def test_an_env_value_is_never_in_a_message() -> None:
    assert "s3cret" not in refused(Env=["A=s3cret", 1])
    assert "s3cret" not in refused("busybox:1", Env=["A=s3cret"])
    for body in (b'{"Env": ["A=s3cret" 1]}', b'{"Env": ["A=s3cret\xff"]}'):
        refusal = check(body)
        assert isinstance(refusal, Refusal)
        assert "s3cret" not in str(refusal)


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"[]",
        b"{",
        b"{} {}",
        b"\xff",
        b'{"Image": "alpine:3.22", "StopTimeout": NaN}',
        b'{"Image": "alpine:3.22", "StopTimeout": -Infinity}',
        b'{"Image": "alpine:3.22", "HostConfig": {"Privileged": false, "Privileged": true}}',
        b'{"Image": "alpine:3.22", "Image": "alpine:3.22"}',
        b"{}",
        b'{"Image": null}',
        b'{"Image": 1}',
        b"[" * 100_000,
    ],
    ids=lambda body: body[:60].decode("latin-1"),
)
def test_a_malformed_body(body: bytes) -> None:
    refusal = check(body)
    assert isinstance(refusal, Refusal)
    assert (refusal.status, refusal.rule) == (400, "create")


def test_a_number_too_large_for_a_float_is_refused() -> None:
    refusal = check(b'{"Image": "alpine:3.22", "StopTimeout": 1e999}')
    assert isinstance(refusal, Refusal)


# --- limits --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("image", "given", "memory", "cpus"),
    [
        ("alpine:3.22", {"Memory": 0, "MemorySwap": 0, "NanoCpus": 0}, 4 * GIB, 2.0),
        ("alpine:3.22", {"Memory": GIB, "MemorySwap": 2 * GIB, "NanoCpus": 10**9}, GIB, 1.0),
        ("redis:7", {}, GIB, 0.5),
        ("redis:7", {"Memory": GIB // 2, "ShmSize": GIB // 2}, GIB // 2, 0.5),
    ],
)
def test_limits(image: str, given: dict[str, int], memory: int, cpus: float) -> None:
    config = host(accepted(image, HostConfig=given))
    assert (config["Memory"], config["MemorySwap"]) == (memory, memory)
    assert config["NanoCpus"] == cpus * 10**9


DEFAULT_LIMITS_CASES = [
    ("the-company's", "web", (4 * GIB, 2.0)),
    ("the-profile's-own", "small", (GIB, 0.5)),
    ("own-cpus-only", "cpus", (4 * GIB, 1.5)),
    ("own-memory-only", "memory", (GIB // 2, 2.0)),
]


@pytest.mark.parametrize(
    ("profile", "expected"),
    [case[1:] for case in DEFAULT_LIMITS_CASES],
    ids=[case[0] for case in DEFAULT_LIMITS_CASES],
)
def test_the_default_limits_of_creates_and_builds(
    profile: str, expected: tuple[int, float]
) -> None:
    profiles = {
        **PROFILES,
        "cpus": Profile.model_validate({"images": [f"alpine:3.22@{D}"], "cpus": 1.5}),
        "memory": Profile.model_validate({"images": [f"alpine:3.22@{D}"], "memory": "512MiB"}),
    }
    assert default_limits(profiles[profile], CEILING) == expected


def test_limits_above_the_profiles_own() -> None:
    assert "HostConfig.Memory" in refused("redis:7", HostConfig={"Memory": 2 * GIB})
    assert "HostConfig.NanoCpus" in refused("redis:7", HostConfig={"NanoCpus": 10**9})
    given = {"Memory": GIB // 2, "ShmSize": GIB}
    assert "HostConfig.ShmSize" in refused("redis:7", HostConfig=given)


# --- sealed profiles -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("Cmd", ["sh"]),
        ("Env", ["A=b"]),
        ("Entrypoint", ["sh"]),
        ("Entrypoint", [""]),
        ("Healthcheck", {"Test": ["CMD", "sh"]}),
    ],
)
def test_a_sealed_profile(key: str, value: object) -> None:
    assert f"{key} is not allowed in a sealed profile" in refused("busybox:1", **{key: value})
    # An empty entrypoint would also replace the image's.
    for empty in (type(value)(), None):
        assert key not in accepted("busybox:1", **{key: empty}).body


# --- images --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("image", "message"),
    [
        ("alpine:3.21", "no profile lists the image"),
        (D, "no profile lists the image"),
        ("d" * 64, "an image id is not a name"),
        (f"alpine@{E}", "no profile lists the image"),
        ("postgres:17", "choose one with the label modgudr.profile"),
        ("mysql:8", "does not give one digest"),
    ],
)
def test_refused_images(image: str, message: str) -> None:
    refusal = check({"Image": image})
    assert isinstance(refusal, Refusal)
    assert (refusal.status, refusal.rule) == (403, "image")
    assert message in str(refusal)


def test_the_label_chooses_the_profile_and_its_digest() -> None:
    plan = accepted("postgres:17", Labels={"modgudr.profile": "two"})
    assert (plan.profile_name, plan.body["Image"]) == ("two", f"docker.io/library/postgres@{E}")
    assert accepted(f"mysql:8@{E}").body["Image"] == f"docker.io/library/mysql@{E}"


# --- build names ---------------------------------------------------------------------------------

BUILT = "sha256:" + "b" * 64


def built(image: str, *, found: str | None = BUILT, **body: object) -> CreatePlan | Refusal:
    context = CreateContext(CONTEXT.session, INSTALL_ID, PROFILES, CEILING, found)
    return check_create(json.dumps({"Image": image, **body}).encode(), context)


@pytest.mark.parametrize("image", ["shop-server:local", "docker.io/library/shop-relay:local"])
@pytest.mark.parametrize("labels", [{}, {"modgudr.profile": "shop"}], ids=["no-label", "label"])
def test_a_build_name_is_created_from_the_id_that_was_looked_up(
    image: str, labels: dict[str, str]
) -> None:
    plan = built(image, Labels=labels)
    assert isinstance(plan, CreatePlan), plan
    assert (plan.profile_name, plan.body["Image"]) == ("shop", BUILT)
    # The rest is a create like any other.
    assert plan.body["Labels"]["modgudr.profile"] == "shop"  # pyright: ignore[reportIndexIssue]
    assert host(plan)["NetworkMode"].startswith("modgudr-")
    assert host(plan)["Memory"] == 4 * GIB


BUILT_CASES = [
    pytest.param(
        "shop-server:local",
        {"Labels": {"modgudr.profile": "web"}},
        BUILT,
        "names no profile that builds",
        id="label-of-another-profile",
    ),
    pytest.param(BUILT, {}, BUILT, "no profile lists the image", id="image-id-with-prefix"),
    pytest.param("b" * 64, {}, BUILT, "an image id is not a name", id="image-id"),
    pytest.param(
        f"shop-server:local@{D}", {}, BUILT, "no profile lists the image", id="build-name-by-digest"
    ),
]


@pytest.mark.parametrize(("image", "body", "found", "message"), BUILT_CASES)
def test_a_create_that_is_refused_for_a_build_name(
    image: str, body: dict[str, object], found: str, message: str
) -> None:
    refusal = built(image, found=found, **body)
    assert isinstance(refusal, Refusal)
    assert refusal.status == 403
    assert message in str(refusal)


def test_the_limits_are_those_of_any_create() -> None:
    refusal = built("shop-server:local", HostConfig={"Memory": 10 * GIB})
    assert isinstance(refusal, Refusal)
    assert (refusal.status, refusal.rule) == (403, "create")
    assert "HostConfig.Memory" in str(refusal)


def test_a_build_name_that_is_not_built_is_not_found() -> None:
    refusal = built("shop-server:local", found=None)
    assert isinstance(refusal, Refusal)
    assert (refusal.status, str(refusal)) == (404, "No such image: shop-server:local")


def test_an_id_from_the_front_is_for_build_names_only() -> None:
    plan = built("alpine:3.22")
    assert isinstance(plan, CreatePlan)
    assert plan.body["Image"] == f"docker.io/library/alpine@{D}"


# --- ports ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("image", "binding", "stored"),
    [
        ("alpine:3.22", {"HostPort": ""}, ("", "")),
        ("alpine:3.22", {"HostIp": None, "HostPort": None}, ("", "")),
        ("alpine:3.22", {"HostIp": "127.0.0.1", "HostPort": "8080"}, ("127.0.0.1", "8080")),
        ("nginx:1", {"HostIp": "0.0.0.0", "HostPort": ""}, ("0.0.0.0", "")),
    ],
)
def test_ports_are_kept_apart(
    image: str, binding: dict[str, str | None], stored: tuple[str, str]
) -> None:
    plan = accepted(image, HostConfig={"PortBindings": {"80/tcp": [binding]}})
    assert plan.ports == {"80/tcp": [{"HostIp": stored[0], "HostPort": stored[1]}]}
    assert "PortBindings" not in host(plan)


@pytest.mark.parametrize(
    ("key", "bindings"),
    [
        ("80/tcp", [{"HostPort": "8081"}]),
        ("80/tcp", [{"HostPort": "08080"}]),
        ("80/tcp", [{"HostPort": "8080-8081"}]),
        ("80/tcp", [{"HostPort": "0"}]),
        ("80/tcp", [{"HostPort": 8080}]),
        ("80/tcp", [{"HostIp": "0.0.0.0"}]),
        ("80/tcp", [{"HostIp": "::"}]),
        ("80/tcp", [{"HostPort": ""}, {"HostPort": "8081"}]),
        ("80/tcp", [{"Foo": ""}]),
        ("80/tcp", []),
        ("80/tcp", None),
        ("53/udp", [{"HostPort": ""}]),
        ("80", [{"HostPort": ""}]),
    ],
)
def test_refused_ports(key: str, bindings: object) -> None:
    message = refused(HostConfig={"PortBindings": {key: bindings}})
    assert f"HostConfig.PortBindings[{key!r}]" in message


# --- the query -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "query",
    [
        [],
        [("name", "db")],
        [("name", "/my_db-1.x"), ("platform", "linux/amd64")],
        [("platform", "linux/arm64")],
    ],
)
def test_an_allowed_query(query: list[tuple[str, str]]) -> None:
    assert check_query(query) is None


@pytest.mark.parametrize(
    ("query", "status"),
    [
        ([("name", "a b")], 400),
        ([("name", "../x")], 400),
        ([("name", "db\n")], 400),
        ([("name", "")], 400),
        ([("name", "db"), ("name", "db")], 400),
        ([("platform", "windows/amd64")], 403),
        ([("platform", "linux/arm64/v8")], 403),
        ([("Name", "db")], 403),
        ([("x", "")], 403),
    ],
)
def test_a_refused_query(query: list[tuple[str, str]], status: int) -> None:
    refusal = check_query(query)
    assert refusal is not None
    assert (refusal.status, refusal.rule) == (status, "create")
