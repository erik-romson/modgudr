"""The body and query of `POST /containers/create`.

`_BODY` names every key a client may send and what its value may be, with the checks of
`jsonbody.py`.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import cast

from . import labels
from .identity import AgentSession
from .jsonbody import (
    BodyError,
    Check,
    boolean,
    console_size,
    empty,
    integer,
    list_of,
    mapping,
    natural,
    object_of,
    one_of,
    parse_object,
    string,
    strings,
)
from .model import DockerCeiling, Profile
from .profiles import PROFILE_LABEL, ProfileRefused, build_name, pinned_image, select_profile
from .refusal import Refusal

RULE = "create"

_NAME = re.compile(r"/?[a-zA-Z0-9][a-zA-Z0-9_.-]+")
_PLATFORMS = ("linux/amd64", "linux/arm64")
_PORT = re.compile(r"([1-9][0-9]{0,4})/tcp")
_TMPFS_FLAGS = frozenset({"rw", "ro", "noexec", "nosuid", "nodev"})

#: Docker's `PortMap`: `<port>/tcp` to bindings with `HostIp` and `HostPort`, each possibly "".
PortMap = Mapping[str, list[dict[str, str]]]


@dataclass(frozen=True)
class CreateContext:
    """Who creates, and what applies to them."""

    session: AgentSession
    install_id: str
    profiles: Mapping[str, Profile]
    ceiling: DockerCeiling
    #: The id of the newest image that the session built under the build name that `Image` is.
    #: None when `Image` is no build name, or the session has not built it.
    built: str | None = None


@dataclass(frozen=True)
class CreatePlan:
    """An allowed create."""

    profile_name: str
    profile: Profile
    #: The container's name on the profile network.
    alias: str
    #: The bindings the client asked for. They are not in `body`.
    ports: PortMap
    #: What the daemon gets.
    body: Mapping[str, object]


@dataclass(frozen=True)
class _Limits:
    profile: Profile
    memory: int
    nano_cpus: int


def _unset(value: object, path: str, limits: _Limits) -> None:
    """Empty, or the -1 that the Docker CLI sends for "not set"."""
    if type(value) is not int or value != -1:
        empty(value, path, limits)


def _null(value: object, path: str, limits: _Limits) -> None:
    raise BodyError(f"{path} is not allowed, not even empty")


def _at_most(limit_of: Callable[[_Limits], int]) -> Check:
    """A limit of the container. 0 is no value; a negative number would lift the limit."""

    def check(value: object, path: str, limits: _Limits) -> int | None:
        limit = limit_of(limits)
        if not 0 <= integer(value, path, limits) <= limit:
            raise BodyError(f"{path}: at most {limit} is allowed")
        return cast("int", value) or None

    return check


def _sealable(inner: Check) -> Check:
    """What a sealed profile leaves to the image. An empty value is not forwarded then: the daemon
    takes an empty `Entrypoint` as a wish to drop the image's."""

    def check(value: object, path: str, limits: _Limits) -> object:
        if not limits.profile.sealed:
            return inner(value, path, limits)
        if value:
            raise BodyError(f"{path} is not allowed in a sealed profile")
        return None

    return check


def _port_key(key: str, path: str) -> None:
    match = _PORT.fullmatch(key)
    if match is None or int(match[1]) > 65535:
        raise BodyError(f"{path}[{key!r}]: expected <port>/tcp")


def _empty_objects(value: object, path: str, limits: _Limits) -> dict[str, object]:
    entries = mapping(value, path)
    for key, entry in entries.items():
        if entry != {}:
            raise BodyError(f"{path}[{key!r}]: only {{}} is allowed")
    return entries


def _exposed_ports(value: object, path: str, limits: _Limits) -> dict[str, object]:
    for key in mapping(value, path):
        _port_key(key, path)
    return _empty_objects(value, path, limits)


def _client_labels(value: object, path: str, limits: _Limits) -> dict[str, object]:
    entries = mapping(value, path)
    for key, entry in entries.items():
        if key.startswith(labels.PREFIX) and key != PROFILE_LABEL:
            raise BodyError(f"{path}[{key!r}] is not allowed: the broker sets it")
        string(entry, f"{path}[{key!r}]", limits)
    return entries


def _host_ip(value: object, path: str, limits: _Limits) -> str:
    if value == "0.0.0.0" and limits.profile.publish != "lan":
        raise BodyError(f'{path}: "0.0.0.0" needs a profile with `publish: lan`')
    return cast("str", one_of("", "127.0.0.1", "0.0.0.0")(value, path, limits))


def _host_port(value: object, path: str, limits: _Limits) -> str:
    port = string(value, path, limits)
    if port and port not in {str(listed) for listed in limits.profile.ports}:
        raise BodyError(f"{path}: the profile does not list the port {port!r}")
    return port


_port_binding = object_of({"HostIp": _host_ip, "HostPort": _host_port})


def _port_bindings(value: object, path: str, limits: _Limits) -> PortMap:
    ports: dict[str, list[dict[str, str]]] = {}
    for key, entry in mapping(value, path).items():
        _port_key(key, path)
        # Docker is dropping its old meaning of no bindings, "any port".
        if not entry:
            raise BodyError(f"{path}[{key!r}]: expected at least one binding")
        bindings = cast(
            "list[dict[str, str]]", list_of(_port_binding)(entry, f"{path}[{key!r}]", limits)
        )
        ports[key] = [{"HostIp": "", "HostPort": "", **binding} for binding in bindings]
    return ports


def _tmpfs(value: object, path: str, limits: _Limits) -> dict[str, object]:
    entries = mapping(value, path)
    for key, entry in entries.items():
        options = string(entry, f"{path}[{key!r}]", limits)
        for option in options.split(",") if options else ():
            if option not in _TMPFS_FLAGS and not option.startswith(("size=", "mode=")):
                raise BodyError(f"{path}[{key!r}]: the option {option!r} is not allowed")
    return entries


_HOST_CONFIG: Mapping[str, Check] = {
    # Replaced by the profile network.
    "NetworkMode": one_of("", "default", "bridge"),
    # Kept out of the forwarded body.
    "PortBindings": _port_bindings,
    "AutoRemove": boolean,
    "ReadonlyRootfs": boolean,
    "Init": boolean,
    "ConsoleSize": console_size,
    "CapDrop": strings,
    "Umask": natural,
    "RestartPolicy": object_of({"Name": one_of("", "no"), "MaximumRetryCount": empty}),
    "LogConfig": object_of(
        {
            "Type": one_of("", "json-file", "local", "none"),
            "Config": object_of({"max-size": string, "max-file": string}),
        }
    ),
    "Tmpfs": _tmpfs,
    "ShmSize": natural,
    "IpcMode": one_of("", "private", "shareable", "none"),
    "CgroupnsMode": one_of("", "private"),
    "OomScoreAdj": natural,
    "Memory": _at_most(lambda limits: limits.memory),
    "MemorySwap": _at_most(lambda limits: limits.memory),
    "NanoCpus": _at_most(lambda limits: limits.nano_cpus),
    "MemorySwappiness": _unset,
    # An empty list would remove the daemon's default masks.
    "MaskedPaths": _null,
    "ReadonlyPaths": _null,
    **dict.fromkeys(
        (
            "Binds",
            "Mounts",
            "VolumesFrom",
            "VolumeDriver",
            "Privileged",
            "CapAdd",
            "Devices",
            "DeviceRequests",
            "DeviceCgroupRules",
            "PidMode",
            "UTSMode",
            "UsernsMode",
            "Cgroup",
            "CgroupParent",
            "SecurityOpt",
            "Sysctls",
            "Runtime",
            "Isolation",
            "ExtraHosts",
            "Dns",
            "DnsOptions",
            "DnsSearch",
            "Links",
            "GroupAdd",
            "StorageOpt",
            "Annotations",
            "PublishAllPorts",
            "ContainerIDFile",
            "OomKillDisable",
            "Ulimits",
            "PidsLimit",
            "CpuShares",
            "CpuPeriod",
            "CpuQuota",
            "CpuRealtimePeriod",
            "CpuRealtimeRuntime",
            "CpusetCpus",
            "CpusetMems",
            "MemoryReservation",
            "BlkioWeight",
            "BlkioWeightDevice",
            "BlkioDeviceReadBps",
            "BlkioDeviceWriteBps",
            "BlkioDeviceReadIOps",
            "BlkioDeviceWriteIOps",
            "CpuCount",
            "CpuPercent",
            "IOMaximumIOps",
            "IOMaximumBandwidth",
            # No longer in the daemon's schema, but still sent by older client libraries.
            "KernelMemory",
            "KernelMemoryTCP",
            "LxcConf",
            "DiskQuota",
            "Capabilities",
        ),
        empty,
    ),
}

_HEALTHCHECK: Mapping[str, Check] = {
    "Test": strings,
    "Interval": integer,
    "Timeout": integer,
    "Retries": integer,
    "StartPeriod": integer,
    "StartInterval": integer,
}

#: The settings of the one endpoint a client may name, `default`. The Docker CLI sends it without
#: any of them set when the user names no network.
_ENDPOINT: Mapping[str, Check] = dict.fromkeys(
    (
        "IPAMConfig",
        "Links",
        "MacAddress",
        "Aliases",
        "DriverOpts",
        "GwPriority",
        "NetworkID",
        "EndpointID",
        "Gateway",
        "IPAddress",
        "IPPrefixLen",
        "IPv6Gateway",
        "GlobalIPv6Address",
        "GlobalIPv6PrefixLen",
        "DNSNames",
    ),
    empty,
)

_BODY: Mapping[str, Check] = {
    **dict.fromkeys(("Hostname", "Domainname", "User", "WorkingDir", "StopSignal"), string),
    **dict.fromkeys(
        (
            "Tty",
            "OpenStdin",
            "StdinOnce",
            "AttachStdin",
            "AttachStdout",
            "AttachStderr",
            "NetworkDisabled",
        ),
        boolean,
    ),
    "StopTimeout": integer,
    "ExposedPorts": _exposed_ports,
    "Env": _sealable(strings),
    "Cmd": _sealable(strings),
    "Entrypoint": _sealable(strings),
    "Healthcheck": _sealable(object_of(_HEALTHCHECK)),
    # Replaced by the profile's image.
    "Image": string,
    "Labels": _client_labels,
    # Anonymous volumes.
    "Volumes": _empty_objects,
    **dict.fromkeys(("ArgsEscaped", "OnBuild", "Shell", "MacAddress"), empty),
    # No longer in the daemon's schema, but docker-java still sends it.
    "PortSpecs": empty,
    "HostConfig": object_of(_HOST_CONFIG),
    # Replaced by the profile network.
    "NetworkingConfig": object_of(
        {"EndpointsConfig": object_of({"default": object_of(_ENDPOINT)})}
    ),
}

#: The keys the rules name, for the test against the daemon's schema.
BODY_KEYS = frozenset(_BODY)
HOST_CONFIG_KEYS = frozenset(_HOST_CONFIG)


def check_query(query: Iterable[tuple[str, str]]) -> Refusal | None:
    seen: set[str] = set()
    for key, value in query:
        if key in seen:
            return Refusal(400, RULE, f"modgudr: the query key {key!r} is given twice")
        seen.add(key)
        if key == "name":
            if not _NAME.fullmatch(value):
                return Refusal(400, RULE, f"modgudr: invalid container name {value!r}")
        elif key == "platform":
            if value not in _PLATFORMS:
                allowed = " and ".join(_PLATFORMS)
                message = f"the platform {value!r} is not allowed, only {allowed}"
                return Refusal(403, RULE, f"modgudr: {message}")
        else:
            return Refusal(403, RULE, f"modgudr: the query key {key!r} is not allowed")
    return None


def default_limits(profile: Profile, ceiling: DockerCeiling) -> tuple[int, float]:
    """The memory in bytes and the CPUs of a profile's containers and builds: the profile's own, or
    the company's where it has none."""
    memory = ceiling.memory if profile.memory is None else profile.memory
    cpus = ceiling.cpus if profile.cpus is None else profile.cpus
    return memory, cpus


def check_create(body: bytes, ctx: CreateContext) -> CreatePlan | Refusal:
    """What the daemon gets for the client's `body`, or why it gets nothing."""
    try:
        given = parse_object(body)
    except (ValueError, RecursionError) as exc:
        return Refusal(400, RULE, f"modgudr: the body is not usable: {exc}")
    image = given.get("Image")
    if not isinstance(image, str):
        return Refusal(400, RULE, "modgudr: Image: expected an image reference")
    try:
        found = build_name(ctx.profiles, image)
        if found is None:
            name, profile = select_profile(ctx.profiles, image, _profile_label(given))
            pinned = pinned_image(profile, image).pinned
        else:
            name = found[0]
            profile = ctx.profiles[name]
            label = _profile_label(given)
            if label is not None and label != name:
                message = (
                    f"the label {PROFILE_LABEL}={label!r} names no profile that builds {image}"
                )
                raise ProfileRefused(message)
            if ctx.built is None:
                return Refusal(404, "image", f"No such image: {image}")
            pinned = ctx.built
    except ProfileRefused as exc:
        return Refusal(403, "image", f"modgudr: {exc}")
    memory, cpus = default_limits(profile, ctx.ceiling)
    limits = _Limits(profile, memory, round(cpus * 10**9))
    try:
        forwarded = cast("dict[str, object]", object_of(_BODY)(given, "", limits))
        host = cast("dict[str, object]", forwarded.get("HostConfig", {}))
        memory = cast("int", host.get("Memory", limits.memory))
        if cast("int", host.get("ShmSize", 0)) > memory:
            raise BodyError(f"HostConfig.ShmSize: at most {memory} is allowed")
    except BodyError as exc:
        return Refusal(403, RULE, f"modgudr: {exc}")

    alias = f"w-{secrets.token_hex(6)}"
    network = labels.network_name(ctx.session, name)
    ports = cast("PortMap", host.pop("PortBindings", {}))
    host.update(
        NetworkMode=network,
        Memory=memory,
        MemorySwap=memory,
        NanoCpus=host.get("NanoCpus", limits.nano_cpus),
    )
    forwarded.update(
        Image=pinned,
        Labels={
            **cast("dict[str, str]", forwarded.get("Labels", {})),
            **labels.profile_labels(ctx.install_id, ctx.session, name),
            labels.ALIAS: alias,
            labels.ROLE: labels.WORKLOAD,
        },
        HostConfig=host,
        NetworkingConfig={"EndpointsConfig": {network: {"Aliases": [alias]}}},
    )
    return CreatePlan(name, profile, alias, ports, forwarded)


def _profile_label(given: Mapping[str, object]) -> str | None:
    """The client's choice of profile. A label of the wrong type is refused with the body."""
    given_labels = given.get("Labels")
    if not isinstance(given_labels, dict):
        return None
    label = cast("dict[str, object]", given_labels).get(PROFILE_LABEL)
    return label if isinstance(label, str) else None
