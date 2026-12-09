"""The `docker:` policy models: the company ceiling, the user's section, scopes, profiles and the
project file, and `check_profile`, the one place for the ceiling rules.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from ipaddress import IPv4Network
from pathlib import Path
from typing import Annotated, Literal

from pydantic import AfterValidator, BeforeValidator, Field, field_validator

from ..policy.model import (
    Name,
    PosInt,
    SecretRef,
    _Model,  # pyright: ignore[reportPrivateUsage]
    parse_size,
)
from .addresses import PRIVATE_RANGES
from .images import DEFAULT_REGISTRY, ImageRef, is_registry, parse_image

_DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DNS_RE = re.compile(rf"{_DNS_LABEL}(?:\.{_DNS_LABEL})*")
#: A name whose last label is a number is read as an IPv4 address by resolvers.
_NUMBER_RE = re.compile(r"[0-9]+|0x[0-9a-f]*")
_DNS_MAX = 253
_EGRESS_PORT_RE = re.compile(r"[0-9]{1,5}")
_WILDCARD = "*."


def _dns_name(value: str) -> str:
    """A DNS name in lowercase: no IP literal and no wildcard."""
    name = value.lower()
    if (
        len(name) > _DNS_MAX
        or not _DNS_RE.fullmatch(name)
        or _NUMBER_RE.fullmatch(name.rsplit(".", 1)[-1])
    ):
        raise ValueError(f"{value!r} is not a DNS name (no IP address and no wildcard)")
    return name


def _host_pattern(value: str) -> str:
    """A `deniedHosts` entry: a DNS name, or `*.` and a DNS name for its subdomains."""
    if value.startswith(_WILDCARD):
        return _WILDCARD + _dns_name(value.removeprefix(_WILDCARD))
    return _dns_name(value)


@dataclass(frozen=True)
class Egress:
    host: str
    port: int

    def __str__(self) -> str:
        return f"{self.host}:{self.port}"


def _egress(value: object) -> Egress:
    if not isinstance(value, str):
        raise ValueError("expected host:port")
    host, colon, port = value.rpartition(":")
    if not colon or not _EGRESS_PORT_RE.fullmatch(port) or not 1 <= int(port) <= 65535:
        raise ValueError(f"{value!r}: expected host:port with a port from 1 to 65535")
    return Egress(_dns_name(host), int(port))


def _cidr(value: object) -> IPv4Network:
    if not isinstance(value, str):
        raise ValueError("expected an IPv4 network such as 203.0.113.0/24")
    if ":" in value:
        raise ValueError(f"{value!r}: IPv6 is refused, egress is IPv4 only")
    try:
        return IPv4Network(value)
    except ValueError as exc:
        raise ValueError(f"{value!r} is not an IPv4 network: {exc}") from exc


def _private_cidr(value: IPv4Network) -> IPv4Network:
    if not any(value.subnet_of(private) for private in PRIVATE_RANGES):
        ranges = ", ".join(str(private) for private in PRIVATE_RANGES)
        raise ValueError(f"{value} is not inside one of the private ranges {ranges}")
    return value


def _pinned_image(value: object) -> ImageRef:
    if not isinstance(value, str):
        raise ValueError("expected an image reference")
    image = parse_image(value)
    if image.digest is None:
        raise ValueError(f"{value!r} has no digest; add @sha256:<64 hex>")
    return image


def _build_name(value: object) -> str:
    """`name:tag` as Docker shows it: no registry, no digest."""
    if not isinstance(value, str):
        raise ValueError("expected a build name such as shop-server:local")
    image = parse_image(value)
    if (
        image.tag is None
        or image.digest is not None
        or image.registry != DEFAULT_REGISTRY
        # `parse_image` gives one value for `shop:local` and `docker.io/library/shop:local`.
        or f"{image.familiar}:{image.tag}" != value
    ):
        raise ValueError(
            f"{value!r} is not a build name: write it as name:tag, with no registry and no digest"
        )
    return value


def _registry(value: str) -> str:
    if not is_registry(value):
        raise ValueError(f"invalid registry {value!r}: expected host[:port]")
    return value


def _user_path(value: str) -> str:
    """An absolute path, or one under the user's home written with `~`."""
    if "\0" in value or not (value == "~" or value.startswith(("/", "~/"))):
        raise ValueError(f"{value!r}: expected an absolute path or one starting with ~/")
    return value


DnsPattern = Annotated[str, AfterValidator(_host_pattern)]
EgressEntry = Annotated[Egress, BeforeValidator(_egress)]
Cidr = Annotated[IPv4Network, BeforeValidator(_cidr)]
PrivateCidr = Annotated[IPv4Network, BeforeValidator(_cidr), AfterValidator(_private_cidr)]
PinnedImage = Annotated[ImageRef, BeforeValidator(_pinned_image)]
Registry = Annotated[str, AfterValidator(_registry)]
BuildName = Annotated[str, BeforeValidator(_build_name)]
UserPath = Annotated[str, AfterValidator(_user_path)]
HostPort = Annotated[int, Field(strict=True, ge=1024, le=65535)]
Cpus = Annotated[float, Field(strict=True, gt=0, allow_inf_nan=False)]
Flag = Annotated[bool, Field(strict=True)]


class DockerBuilds(_Model):
    """The company file's `docker.builds`: the limits of one build. All keys are required."""

    maxContext: int
    timeoutMinutes: PosInt
    maxImages: PosInt

    @field_validator("maxContext", mode="before")
    @classmethod
    def _size(cls, value: object) -> int:
        return parse_size(value)


class DockerCeiling(_Model):
    """The company file's `docker:` section; every profile must fit it."""

    registries: tuple[Registry, ...] = Field(min_length=1)
    deniedHosts: tuple[DnsPattern, ...] = ()
    deniedCidrs: tuple[Cidr, ...] = ()
    allowedPrivateCidrs: tuple[PrivateCidr, ...] = ()
    maxContainers: PosInt
    memory: int
    cpus: Cpus
    publishLan: Flag = False
    egressToTargets: Flag = False
    forwarderImage: PinnedImage
    #: None: every build is refused.
    builds: DockerBuilds | None = None

    @field_validator("memory", mode="before")
    @classmethod
    def _size(cls, value: object) -> int:
        return parse_size(value)


class Profile(_Model):
    """The images a session may run, with their egress, ports, publish mode and limits."""

    images: tuple[PinnedImage, ...] = Field(min_length=1)
    egress: tuple[EgressEntry, ...] = ()
    ports: tuple[HostPort, ...] = ()
    publish: Literal["loopback", "lan"] = "loopback"
    sealed: Flag = False
    builds: tuple[BuildName, ...] = ()
    memory: int | None = None
    cpus: Cpus | None = None

    @field_validator("memory", mode="before")
    @classmethod
    def _size(cls, value: object) -> int | None:
        return None if value is None else parse_size(value)


class ProfileSet(_Model):
    """`profiles:` by name: a scope's `docker:` section, and the whole project file."""

    profiles: dict[Name, Profile]


class ScopeConfig(_Model):
    """A scope: `paths` (start directories) select its profiles."""

    paths: tuple[UserPath, ...] = Field(min_length=1)
    docker: ProfileSet


class RegistryCredential(_Model):
    username: str = Field(min_length=1)
    secret: SecretRef


class UserDocker(_Model):
    """The `docker:` section of one 5x file."""

    daemon: UserPath | None = None
    registries: dict[Registry, RegistryCredential] = Field(
        default_factory=dict[str, RegistryCredential]
    )


@dataclass(frozen=True)
class DockerPolicy:
    ceiling: DockerCeiling
    #: The daemon's socket, with `~` expanded.
    daemon: Path
    registries: Mapping[str, RegistryCredential]
    #: By scope name; each scope's `paths` are real paths.
    scopes: Mapping[str, ScopeConfig]


def _host_matches(pattern: str, host: str) -> bool:
    if pattern.startswith(_WILDCARD):
        return host.endswith(pattern.removeprefix("*"))
    return host == pattern


def check_profile(
    profile: Profile, ceiling: DockerCeiling, target_hosts: Collection[str] | None
) -> list[str]:
    """What in `profile` exceeds the ceiling, each as `<profile key>: <message>`.

    `target_hosts=None` skips the target rule (offline lint knows no destinations).
    """
    problems: list[str] = []
    for image in profile.images:
        if image.registry not in ceiling.registries:
            problems.append(
                f"images: the registry {image.registry!r} of {image.name} is not in the "
                "company's docker.registries"
            )
    targets: set[str] = set()
    if target_hosts is not None and not ceiling.egressToTargets:
        targets = {host.lower().rstrip(".") for host in target_hosts}
    for entry in profile.egress:
        for pattern in ceiling.deniedHosts:
            if _host_matches(pattern, entry.host):
                problems.append(f"egress: {entry} is denied by the company's {pattern!r}")
        if any(_host_matches(target, entry.host) for target in targets):
            problems.append(
                f"egress: {entry} is the host of a target; "
                "the company's docker.egressToTargets is false"
            )
    if profile.builds and profile.sealed:
        problems.append("builds: a sealed profile may not build images")
    if profile.builds and ceiling.builds is None:
        problems.append("builds: needs the company's docker.builds")
    for name in profile.builds:
        if any(f"{image.familiar}:{image.tag}" == name for image in profile.images):
            problems.append(f"builds: {name} is the name and tag of one of the profile's images")
    if profile.memory is not None and profile.memory > ceiling.memory:
        problems.append(
            f"memory: {profile.memory} bytes is over the company's limit of {ceiling.memory} bytes"
        )
    if profile.cpus is not None and profile.cpus > ceiling.cpus:
        problems.append(f"cpus: {profile.cpus:g} is over the company's limit of {ceiling.cpus:g}")
    if profile.publish == "lan" and not ceiling.publishLan:
        problems.append("publish: 'lan' needs the company's docker.publishLan: true")
    return problems
