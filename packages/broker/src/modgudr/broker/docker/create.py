"""The body and query of `POST /containers/create`.

`_BODY` names every key a client may send and what its value may be; any other key is refused. The
daemon gets a body built from the checked values, never the client's bytes: it matches keys
case-insensitively and takes the last of two equal keys, so the same bytes could mean something
else to it.
"""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import cast

from . import labels
from .identity import AgentSession
from .model import DockerCeiling, Profile
from .profiles import PROFILE_LABEL, ProfileRefused, pinned_image, select_profile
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


class _Refused(Exception):
    """What is wrong with a value, with its path. Never holds the value of an `Env` entry."""


@dataclass(frozen=True)
class _Limits:
    profile: Profile
    memory: int
    nano_cpus: int


#: Checks a value that is not null, given its path. Returns what is forwarded, None for nothing.
_Check = Callable[[object, str, _Limits], object]


def _empty(value: object, path: str, limits: _Limits) -> None:
    """Only `false`, `0`, `""`, `[]` or `{}`, which are the same as no value."""
    if value:
        raise _Refused(f"{path} is not allowed")


def _unset(value: object, path: str, limits: _Limits) -> None:
    """Empty, or the -1 that the Docker CLI sends for "not set"."""
    if type(value) is not int or value != -1:
        _empty(value, path, limits)


def _null(value: object, path: str, limits: _Limits) -> None:
    raise _Refused(f"{path} is not allowed, not even empty")


def _string(value: object, path: str, limits: _Limits) -> str:
    if not isinstance(value, str):
        raise _Refused(f"{path}: expected a string")
    return value


def _boolean(value: object, path: str, limits: _Limits) -> bool:
    if not isinstance(value, bool):
        raise _Refused(f"{path}: expected true or false")
    return value


def _integer(value: object, path: str, limits: _Limits) -> int:
    if type(value) is not int:
        raise _Refused(f"{path}: expected an integer")
    return value


def _natural(value: object, path: str, limits: _Limits) -> int:
    number = _integer(value, path, limits)
    if number < 0:
        raise _Refused(f"{path}: expected 0 or more")
    return number


def _list(item: _Check) -> _Check:
    def check(value: object, path: str, limits: _Limits) -> list[object]:
        if not isinstance(value, list):
            raise _Refused(f"{path}: expected a list")
        items = cast("list[object]", value)
        return [item(entry, f"{path}[{index}]", limits) for index, entry in enumerate(items)]

    return check


_strings = _list(_string)


def _one_of(*allowed: str) -> _Check:
    def check(value: object, path: str, limits: _Limits) -> str:
        if value not in allowed:
            names = ", ".join(json.dumps(name) for name in allowed)
            raise _Refused(f"{path}: expected one of {names}")
        return cast("str", value)

    return check


def _at_most(limit_of: Callable[[_Limits], int]) -> _Check:
    """A limit of the container. 0 is no value; a negative number would lift the limit."""

    def check(value: object, path: str, limits: _Limits) -> int | None:
        limit = limit_of(limits)
        if not 0 <= _integer(value, path, limits) <= limit:
            raise _Refused(f"{path}: at most {limit} is allowed")
        return cast("int", value) or None

    return check


def _map(value: object, path: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise _Refused(f"{path}: expected an object")
    return cast("dict[str, object]", value)


def _object(fields: Mapping[str, _Check]) -> _Check:
    """An object with only these keys. Every problem in it is reported."""

    def check(value: object, path: str, limits: _Limits) -> dict[str, object]:
        kept: dict[str, object] = {}
        problems: list[str] = []
        for key, entry in _map(value, path).items():
            where = f"{path}.{key}" if path else key
            field = fields.get(key)
            if field is None:
                problems.append(f"{where} is not a known key")
            elif entry is not None:
                try:
                    checked = field(entry, where, limits)
                except _Refused as exc:
                    problems.append(str(exc))
                else:
                    if checked is not None:
                        kept[key] = checked
        if problems:
            raise _Refused("; ".join(problems))
        return kept

    return check


def _sealable(inner: _Check) -> _Check:
    """What a sealed profile leaves to the image. An empty value is not forwarded then: the daemon
    takes an empty `Entrypoint` as a wish to drop the image's."""

    def check(value: object, path: str, limits: _Limits) -> object:
        if not limits.profile.sealed:
            return inner(value, path, limits)
        if value:
            raise _Refused(f"{path} is not allowed in a sealed profile")
        return None

    return check


def _port_key(key: str, path: str) -> None:
    match = _PORT.fullmatch(key)
    if match is None or int(match[1]) > 65535:
        raise _Refused(f"{path}[{key!r}]: expected <port>/tcp")


def _empty_objects(value: object, path: str, limits: _Limits) -> dict[str, object]:
    entries = _map(value, path)
    for key, entry in entries.items():
        if entry != {}:
            raise _Refused(f"{path}[{key!r}]: only {{}} is allowed")
    return entries


def _exposed_ports(value: object, path: str, limits: _Limits) -> dict[str, object]:
    for key in _map(value, path):
        _port_key(key, path)
    return _empty_objects(value, path, limits)


def _client_labels(value: object, path: str, limits: _Limits) -> dict[str, object]:
    entries = _map(value, path)
    for key, entry in entries.items():
        if key.startswith(labels.PREFIX) and key != PROFILE_LABEL:
            raise _Refused(f"{path}[{key!r}] is not allowed: the broker sets it")
        _string(entry, f"{path}[{key!r}]", limits)
    return entries


def _host_ip(value: object, path: str, limits: _Limits) -> str:
    if value == "0.0.0.0" and limits.profile.publish != "lan":
        raise _Refused(f'{path}: "0.0.0.0" needs a profile with `publish: lan`')
    return cast("str", _one_of("", "127.0.0.1", "0.0.0.0")(value, path, limits))


def _host_port(value: object, path: str, limits: _Limits) -> str:
    port = _string(value, path, limits)
    if port and port not in {str(listed) for listed in limits.profile.ports}:
        raise _Refused(f"{path}: the profile does not list the port {port!r}")
    return port


_port_binding = _object({"HostIp": _host_ip, "HostPort": _host_port})


def _port_bindings(value: object, path: str, limits: _Limits) -> PortMap:
    ports: dict[str, list[dict[str, str]]] = {}
    for key, entry in _map(value, path).items():
        _port_key(key, path)
        # Docker is dropping its old meaning of no bindings, "any port".
        if not entry:
            raise _Refused(f"{path}[{key!r}]: expected at least one binding")
        bindings = cast(
            "list[dict[str, str]]", _list(_port_binding)(entry, f"{path}[{key!r}]", limits)
        )
        ports[key] = [{"HostIp": "", "HostPort": "", **binding} for binding in bindings]
    return ports


def _tmpfs(value: object, path: str, limits: _Limits) -> dict[str, object]:
    entries = _map(value, path)
    for key, entry in entries.items():
        options = _string(entry, f"{path}[{key!r}]", limits)
        for option in options.split(",") if options else ():
            if option not in _TMPFS_FLAGS and not option.startswith(("size=", "mode=")):
                raise _Refused(f"{path}[{key!r}]: the option {option!r} is not allowed")
    return entries


def _console_size(value: object, path: str, limits: _Limits) -> object:
    size = cast("list[object]", _list(_natural)(value, path, limits))
    if len(size) != 2:
        raise _Refused(f"{path}: expected a height and a width")
    return size


_HOST_CONFIG: Mapping[str, _Check] = {
    # Replaced by the profile network.
    "NetworkMode": _one_of("", "default", "bridge"),
    # Kept out of the forwarded body.
    "PortBindings": _port_bindings,
    "AutoRemove": _boolean,
    "ReadonlyRootfs": _boolean,
    "Init": _boolean,
    "ConsoleSize": _console_size,
    "CapDrop": _strings,
    "Umask": _natural,
    "RestartPolicy": _object({"Name": _one_of("", "no"), "MaximumRetryCount": _empty}),
    "LogConfig": _object(
        {
            "Type": _one_of("", "json-file", "local", "none"),
            "Config": _object({"max-size": _string, "max-file": _string}),
        }
    ),
    "Tmpfs": _tmpfs,
    "ShmSize": _natural,
    "IpcMode": _one_of("", "private", "shareable", "none"),
    "CgroupnsMode": _one_of("", "private"),
    "OomScoreAdj": _natural,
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
        _empty,
    ),
}

_HEALTHCHECK: Mapping[str, _Check] = {
    "Test": _strings,
    "Interval": _integer,
    "Timeout": _integer,
    "Retries": _integer,
    "StartPeriod": _integer,
    "StartInterval": _integer,
}

#: The settings of the one endpoint a client may name, `default`. The Docker CLI sends it without
#: any of them set when the user names no network.
_ENDPOINT: Mapping[str, _Check] = dict.fromkeys(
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
    _empty,
)

_BODY: Mapping[str, _Check] = {
    **dict.fromkeys(("Hostname", "Domainname", "User", "WorkingDir", "StopSignal"), _string),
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
        _boolean,
    ),
    "StopTimeout": _integer,
    "ExposedPorts": _exposed_ports,
    "Env": _sealable(_strings),
    "Cmd": _sealable(_strings),
    "Entrypoint": _sealable(_strings),
    "Healthcheck": _sealable(_object(_HEALTHCHECK)),
    # Replaced by the profile's image.
    "Image": _string,
    "Labels": _client_labels,
    # Anonymous volumes.
    "Volumes": _empty_objects,
    **dict.fromkeys(("ArgsEscaped", "OnBuild", "Shell", "MacAddress"), _empty),
    "HostConfig": _object(_HOST_CONFIG),
    # Replaced by the profile network.
    "NetworkingConfig": _object({"EndpointsConfig": _object({"default": _object(_ENDPOINT)})}),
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


def check_create(body: bytes, ctx: CreateContext) -> CreatePlan | Refusal:
    """What the daemon gets for the client's `body`, or why it gets nothing."""
    try:
        given = _parse(body)
    except (ValueError, RecursionError) as exc:
        return Refusal(400, RULE, f"modgudr: the body is not usable: {exc}")
    image = given.get("Image")
    if not isinstance(image, str):
        return Refusal(400, RULE, "modgudr: Image: expected an image reference")
    try:
        name, profile = select_profile(ctx.profiles, image, _profile_label(given))
        pinned = pinned_image(profile, image).pinned
    except ProfileRefused as exc:
        return Refusal(403, "image", f"modgudr: {exc}")
    cpus = ctx.ceiling.cpus if profile.cpus is None else profile.cpus
    memory = ctx.ceiling.memory if profile.memory is None else profile.memory
    limits = _Limits(profile, memory, round(cpus * 10**9))
    try:
        forwarded = cast("dict[str, object]", _object(_BODY)(given, "", limits))
        host = cast("dict[str, object]", forwarded.get("HostConfig", {}))
        memory = cast("int", host.get("Memory", limits.memory))
        if cast("int", host.get("ShmSize", 0)) > memory:
            raise _Refused(f"HostConfig.ShmSize: at most {memory} is allowed")
    except _Refused as exc:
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


def _parse(body: bytes) -> dict[str, object]:
    """The body as an object. Raises ValueError, and RecursionError when it is nested too deeply."""
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        # The exception's own text shows bytes of the body.
        raise ValueError("it is not UTF-8") from None
    value: object = json.loads(
        text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant
    )
    if not isinstance(value, dict):
        raise ValueError("expected an object")
    return cast("dict[str, object]", value)


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _reject_constant(name: str) -> object:
    raise ValueError(f"{name} is not valid JSON")


def _profile_label(given: Mapping[str, object]) -> str | None:
    """The client's choice of profile. A label of the wrong type is refused with the body."""
    given_labels = given.get("Labels")
    if not isinstance(given_labels, dict):
        return None
    label = cast("dict[str, object]", given_labels).get(PROFILE_LABEL)
    return label if isinstance(label, str) else None
