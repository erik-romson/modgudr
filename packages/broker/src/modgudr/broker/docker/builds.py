"""A build through the classic builder: the query of `POST /build`, the work of a build, and the
images that a session built.

The query is read by a table of the keys that the Docker CLI sends. The daemon never gets it: the
broker writes the query of its own build from the checked values.

A built image has no tag. Its marks (`labels.py`) say whose it is, and the highest
`modgudr.image.build` of a name is its newest. That highest number is also kept in a file, so that
an older image never becomes the newest again when the newer one is removed.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from time import time_ns
from typing import Annotated, cast

from pydantic import BaseModel, ConfigDict, Field, StrictInt, TypeAdapter, ValidationError

from ..policy.model import format_validation_error
from . import labels
from .context import DOCKERFILE
from .create import default_limits
from .credentials import RegistryCredentials
from .daemon import Daemon, DaemonError, error_answer, parse_answer
from .dockerfile import Dockerfile
from .images import ImageRef
from .jsonbody import parse_object
from .model import DockerBuilds, DockerCeiling, Profile
from .ownership import Listed, labelled_images
from .profiles import ProfileRefused, build_name
from .pulls import ensure_image
from .refusal import Refusal
from .resources import ImageRemoval, Resources

RULE = "build"
#: What a client that asks for BuildKit, or for no builder, is told.
CLASSIC = "builds need the classic builder: set DOCKER_BUILDKIT=0"
#: The Dockerfile's path in the context when the query names none.
DEFAULT_DOCKERFILE = "Dockerfile"

#: The keys a build's query may hold. `rm`, `forcerm` and `pull` have no effect: the broker's own
#: build always removes its containers, and the daemon pulls nothing for it.
_KEYS = frozenset(
    {
        "t",
        "version",
        "dockerfile",
        "target",
        "buildargs",
        "q",
        "nocache",
        "platform",
        "networkmode",
        "rm",
        "forcerm",
        "pull",
    }
)
_TRUE = frozenset({"1", "true"})
_FALSE = frozenset({"", "0", "false"})


@dataclass(frozen=True)
class BuildQuery:
    """What a build's query asks for, checked."""

    #: The profile that `t` selects, by its name.
    profile_name: str
    profile: Profile
    #: The build name, as the profile writes it.
    name: str
    #: The Dockerfile's path in the build context.
    dockerfile: str
    #: The stage to build; None for the last one.
    target: str | None
    #: The client's build arguments; null means "not given".
    buildargs: Mapping[str, str | None]
    quiet: bool
    nocache: bool


def check_build_query(
    query: Iterable[tuple[str, str]],
    profiles: Mapping[str, Profile],
    daemon_os: str,
    daemon_arch: str,
) -> BuildQuery:
    """Check the query of a build. `daemon_os` and `daemon_arch` are the `Os` and `Arch` of the
    daemon's `GET /version`. Raises Refusal."""
    given: dict[str, str] = {}
    for key, value in query:
        if key not in _KEYS:
            raise Refusal(403, RULE, f"modgudr: the query key {key!r} is not allowed")
        if key in given:
            raise Refusal(400, RULE, f"modgudr: the query key {key!r} is given twice")
        given[key] = value
    if given.get("version") != "1":
        raise Refusal(403, RULE, f"modgudr: {CLASSIC}")
    own = f"{daemon_os}/{daemon_arch}"
    platform = given.get("platform", "")
    if platform not in ("", own):
        message = f"the platform {platform!r} is not allowed, only the daemon's own, {own}"
        raise Refusal(403, RULE, f"modgudr: {message}")
    network = given.get("networkmode", "")
    if network not in ("", "default"):
        message = f"networkmode {network!r} is not allowed: RUN uses the profile's network"
        raise Refusal(403, RULE, f"modgudr: {message}")
    profile_name, name = _name(given.get("t"), profiles)
    return BuildQuery(
        profile_name=profile_name,
        profile=profiles[profile_name],
        name=name,
        dockerfile=_dockerfile(given.get("dockerfile", DEFAULT_DOCKERFILE)),
        target=given.get("target") or None,
        buildargs=_buildargs(given.get("buildargs", "{}")),
        quiet=_flag("q", given.get("q", "")),
        nocache=_flag("nocache", given.get("nocache", "")),
    )


def _name(ref: str | None, profiles: Mapping[str, Profile]) -> tuple[str, str]:
    """The profile's name and the build name that `t` gives. Raises Refusal."""
    if ref is None:
        message = "a build needs a name: give -t and a name from the profile's builds"
        raise Refusal(403, RULE, f"modgudr: {message}")
    try:
        found = build_name(profiles, ref)
    except ProfileRefused as exc:
        raise Refusal(403, RULE, f"modgudr: {exc}") from exc
    if found is None:
        raise Refusal(403, RULE, f"modgudr: no profile has {ref} in its builds")
    return found


def _dockerfile(path: str) -> str:
    if not path or path.startswith("/") or ".." in path.split("/"):
        message = f"dockerfile {path!r}: expected a path in the build context, without .."
        raise Refusal(400, RULE, f"modgudr: {message}")
    return path


def _buildargs(text: str) -> dict[str, str | None]:
    invalid = Refusal(400, RULE, "modgudr: buildargs: expected a JSON object of strings or null")
    try:
        given = parse_object(text.encode())
    except (ValueError, RecursionError) as exc:
        raise invalid from exc
    if not all(value is None or isinstance(value, str) for value in given.values()):
        raise invalid
    return cast("dict[str, str | None]", given)


def _flag(key: str, value: str) -> bool:
    if value in _TRUE:
        return True
    if value not in _FALSE:
        message = f"{key}: expected 1, true, 0, false or nothing, not {value!r}"
        raise Refusal(400, RULE, f"modgudr: {message}")
    return False


# --- one build -----------------------------------------------------------------------------------

#: The CPU period of a build's containers, in microseconds.
CPU_PERIOD = 100_000
#: The smallest CPU quota that the daemon accepts. It reads 0 as no limit.
MIN_QUOTA = 1_000
#: Before every this many builds of a session, failed ones counted, its old stages go.
STAGE_ROUND = 10
STAGES_REMOVED = "old build stages were removed, so steps may run again"
#: More than one message of a build's output, so that its last one is whole.
TAIL = 64 * 1024
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")


class _Platform(BaseModel):
    Os: str
    Arch: str


class _ImageConfig(BaseModel):
    """What a build needs of an image's `Config`. From API 1.52 on the daemon leaves out an empty
    field, so missing, null and empty all mean none."""

    OnBuild: list[str] | None = None
    Shell: list[str] | None = None
    Volumes: dict[str, object] | None = None


class _Image(BaseModel):
    Id: str
    Config: _ImageConfig | None = None


_PLATFORM = TypeAdapter(_Platform)
_IMAGE = TypeAdapter(_Image)


@dataclass(frozen=True)
class BuildPlan:
    """A build that passed the checks that come before its body."""

    query: BuildQuery
    #: The daemon's architecture.
    arch: str
    #: The memory of `RUN` in bytes, which is also its memory with swap.
    memory: int
    #: The CPU time of `RUN` in each `CPU_PERIOD`, in microseconds.
    cpu_quota: int
    #: The build name's last number; None when the session has not built it.
    last: int | None


async def check_build(
    daemon: Daemon,
    numbers: LastNumbers,
    install_id: str,
    key: str,
    query: Iterable[tuple[str, str]],
    profiles: Mapping[str, Profile],
    ceiling: DockerCeiling,
    builds: DockerBuilds,
) -> BuildPlan:
    """Check a build of the session with this key before its body is read: the query, the limits
    of `RUN`, and `maxImages`. Raises Refusal and DaemonError."""
    platform = parse_answer(_PLATFORM, await daemon.call("GET", "/version"))
    checked = check_build_query(query, profiles, platform.Os, platform.Arch)
    memory, cpus = default_limits(checked.profile, ceiling)
    quota = round(cpus * CPU_PERIOD)
    if quota < MIN_QUOTA:
        least = MIN_QUOTA / CPU_PERIOD
        message = f"cpus {cpus:g} is too little for a build: the daemon needs at least {least:g}"
        raise Refusal(403, RULE, f"modgudr: {message}")
    found = await session_builds(daemon, numbers, install_id, key)
    name = (checked.profile_name, checked.name)
    if name not in found.newest and len(found.newest) >= builds.maxImages:
        message = (
            f"this session has built images of {len(found.newest)} names, the most that "
            "docker.builds.maxImages allows; remove one with docker rmi"
        )
        raise Refusal(403, RULE, f"modgudr: {message}")
    return BuildPlan(checked, platform.Arch, memory, quota, found.last.get(name))


def decision_fields(
    plan: BuildPlan, dockerfile: Dockerfile, size: int, sha256: str
) -> dict[str, object]:
    """What the decision record of a build holds. Never a build argument's value."""
    images = dict.fromkeys((*dockerfile.bases, *dockerfile.copies))
    return {
        "buildName": plan.query.name,
        "profile": plan.query.profile_name,
        "target": plan.query.target,
        # A list: the audit cuts each string at 1,024 characters.
        "images": [image.pinned for image in images],
        "contextBytes": size,
        "contextSha256": sha256,
    }


@dataclass(frozen=True)
class BaseImages:
    """The images that a build uses, on the daemon."""

    #: Their ids, `sha256:<64 hex>`.
    ids: Mapping[ImageRef, str]
    #: The volumes of the `FROM` images, in order.
    volumes: tuple[str, ...]


async def base_images(
    daemon: Daemon, credentials: RegistryCredentials, dockerfile: Dockerfile
) -> BaseImages:
    """Pull the images that the Dockerfile names, where the daemon has not got them, with the
    broker's credentials, and then inspect each by its digest. Raises Refusal (403) for a `FROM`
    image with `ONBUILD` triggers or a shell of its own, and DaemonError."""
    images = tuple(dict.fromkeys((*dockerfile.bases, *dockerfile.copies)))
    for image in images:
        await ensure_image(daemon, image, credentials)
    ids: dict[ImageRef, str] = {}
    volumes: set[str] = set()
    for image in images:
        found = await _inspect(daemon, image)
        ids[image] = found.Id
        if image not in dockerfile.bases:
            continue
        config = found.Config or _ImageConfig()
        if config.OnBuild:
            message = f"the image {image} has ONBUILD triggers, which would run unchecked"
            raise Refusal(403, RULE, f"modgudr: {message}")
        if config.Shell:
            message = (
                f"the image {image} has a shell of its own; RUN, CMD and ENTRYPOINT use /bin/sh"
            )
            raise Refusal(403, RULE, f"modgudr: {message}")
        volumes.update(config.Volumes or {})
    return BaseImages(ids, tuple(sorted(volumes)))


async def _inspect(daemon: Daemon, image: ImageRef) -> _Image:
    """Raises DaemonError, also for an image that is gone again."""
    status, content = await daemon.ask("GET", f"/images/{image.pinned}/json")
    if status == 404:
        raise DaemonError(f"the image {image} is no longer on the Docker daemon")
    if status != 200:
        raise error_answer(status, content)
    found = parse_answer(_IMAGE, content)
    if not _IMAGE_ID.fullmatch(found.Id):
        raise DaemonError(f"the Docker daemon's id of the image {image} is not sha256:<64 hex>")
    return found


def next_number(last: int | None) -> int:
    """The `modgudr.image.build` of a new build: the time in nanoseconds, or one more than the
    last number when the clock is behind it."""
    return max(time_ns(), 0 if last is None else last + 1)


def daemon_query(
    plan: BuildPlan, dockerfile: Dockerfile, number: int, network: str
) -> list[tuple[str, str]]:
    """The query of the broker's build: only what the client asked for that the checks passed, and
    the broker's own values."""
    query = plan.query
    pairs = [("version", "1"), ("rm", "1"), ("forcerm", "1"), ("dockerfile", DOCKERFILE)]
    if query.target is not None:
        pairs.append(("target", query.target))
    if dockerfile.buildargs:
        pairs.append(("buildargs", json.dumps(dict(dockerfile.buildargs))))
    if query.nocache:
        pairs.append(("nocache", "1"))
    if query.quiet:
        pairs.append(("q", "1"))
    marks = labels.done_marks(query.name, number)
    return [
        *pairs,
        ("labels", json.dumps(marks, sort_keys=True)),
        ("networkmode", network),
        ("memory", str(plan.memory)),
        ("memswap", str(plan.memory)),
        ("cpuperiod", str(CPU_PERIOD)),
        ("cpuquota", str(plan.cpu_quota)),
    ]


def volume_line(path: str) -> str:
    return f"files that RUN writes to {path} are not kept (a volume of the base image)"


def stream_message(text: str) -> bytes:
    """A line of the broker's own in a build's output."""
    return json.dumps({"stream": f"modgudr: {text}\n"}).encode() + b"\r\n"


def error_message(message: str) -> bytes:
    """The last message of a build that failed: `docker build` prints it and exits 1."""
    return json.dumps({"errorDetail": {"message": message}, "error": message}).encode() + b"\r\n"


def output_failed(tail: bytes) -> bool:
    """Whether a build's output, of which `tail` is the end, says that the build failed: its last
    message holds `error` or `errorDetail`, or is not a whole JSON object."""
    last = tail.rstrip().rpartition(b"\n")[2]
    try:
        message: object = json.loads(last)
    except (ValueError, RecursionError):
        return True
    if not isinstance(message, dict):
        return True
    found = cast("dict[str, object]", message)
    return "error" in found or "errorDetail" in found


# --- the images a session built ------------------------------------------------------------------

#: The last numbers, in the broker's private run folder.
NUMBERS_FILE = "docker-builds.json"
_NUMBERS_VERSION = 1
#: A mark's number: decimal digits only, as `int` also reads signs, spaces and `_`.
_NUMBER = re.compile(r"[0-9]{1,30}")

#: A build name of a session: the profile's name and the name as the profile writes it.
NameKey = tuple[str, str]
#: The last numbers by session key, profile and name.
_Sessions = dict[str, dict[str, dict[str, int]]]


class _NumbersFile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int
    #: By session key, profile and build name.
    sessions: dict[str, dict[str, dict[str, Annotated[StrictInt, Field(ge=0)]]]]


class LastNumbers:
    """The highest `modgudr.image.build` that the broker has seen of each build name. Each read
    and write takes the whole file without an `await`, so no task of the broker sees half an
    update."""

    def __init__(self, run_dir: Path) -> None:
        self.path = run_dir / NUMBERS_FILE

    def raise_to(self, key: str, found: Mapping[NameKey, int]) -> dict[NameKey, int]:
        """Raise the last numbers of the session with this key to those `found` on the daemon.
        Returns the session's last numbers. Raises Refusal (500)."""
        sessions = self._read()
        own = sessions.setdefault(key, {})
        changed = False
        for (profile, name), number in found.items():
            names = own.setdefault(profile, {})
            if number > names.get(name, -1):
                names[name] = number
                changed = True
        if changed:
            self._write(sessions)
        return {(profile, name): n for profile, names in own.items() for name, n in names.items()}

    def keep_only(self, alive: Callable[[str], bool]) -> None:
        """Drop the last numbers of the sessions that have ended. Raises Refusal (500)."""
        sessions = self._read()
        kept = {key: profiles for key, profiles in sessions.items() if alive(key)}
        if len(kept) != len(sessions):
            self._write(kept)

    def _read(self) -> _Sessions:
        """No file means no builds yet. Raises Refusal (500)."""
        raw = self._bytes()
        if raw is None:
            return {}
        try:
            data: object = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise self._broken("read", f"it is not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise self._broken("read", "it is not a JSON object")
        version = cast("dict[str, object]", data).get("version")
        # `type`, not `==`: true and 1.0 equal 1.
        if type(version) is not int or version != _NUMBERS_VERSION:
            raise self._broken("read", f"unknown version {version!r}")
        try:
            sessions = _NumbersFile.model_validate(data).sessions
        except ValidationError as exc:
            key, message = format_validation_error(exc)[0]
            raise self._broken("read", f"{key}: {message}") from exc
        return {
            key: {profile: dict(names) for profile, names in profiles.items()}
            for key, profiles in sessions.items()
        }

    def _bytes(self) -> bytes | None:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise self._broken("read", str(exc.strerror)) from exc
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise self._broken("read", "it is not a regular file")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                return handle.read()
        except OSError as exc:
            raise self._broken("read", str(exc.strerror)) from exc
        finally:
            os.close(fd)

    def _write(self, sessions: _Sessions) -> None:
        """Write the file (0600) whole: a temporary file, `fsync`, `rename`, `fsync` the folder.
        Raises Refusal (500), and the file is then as it was."""
        content = {"version": _NUMBERS_VERSION, "sessions": sessions}
        encoded = json.dumps(content, indent=2, sort_keys=True).encode() + b"\n"
        folder = self.path.parent
        try:
            fd, temporary = tempfile.mkstemp(prefix=".tmp-", dir=folder)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(encoded)
                    handle.flush()
                    os.fsync(handle.fileno())
                Path(temporary).replace(self.path)
            finally:
                Path(temporary).unlink(missing_ok=True)
            directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError as exc:
            raise self._broken("written", str(exc.strerror)) from exc

    def _broken(self, done: str, reason: str) -> Refusal:
        message = f"the last numbers of the builds in {self.path} cannot be {done}: {reason}"
        return Refusal(500, RULE, f"modgudr: {message}")


@dataclass(frozen=True)
class Built:
    """The image of a finished build."""

    id: str
    #: The profile's name.
    profile: str
    #: The build name, as the profile writes it.
    name: str
    number: int


@dataclass(frozen=True)
class SessionBuilds:
    """A session's finished builds, after the last numbers were raised to theirs."""

    #: The image with the last number of each build name. A name whose image with the last number
    #: is gone has none: an older image never takes its place.
    newest: Mapping[NameKey, Built]
    #: The images below their name's last number.
    superseded: Sequence[Built]
    #: The last number of each build name of the session.
    last: Mapping[NameKey, int]


async def session_builds(
    daemon: Daemon, numbers: LastNumbers, install_id: str, key: str
) -> SessionBuilds:
    """List the `done` images of the session with this key, and first raise the last number of
    each name to the highest on the daemon. Raises Refusal (500) when the last numbers cannot be
    read or written, and DaemonError."""
    wanted = {**labels.image_owner(install_id, key), labels.IMAGE_STATE: labels.DONE}
    found = [
        built
        for image in await labelled_images(daemon, wanted)
        if (built := _built(image)) is not None
    ]
    highest: dict[NameKey, int] = {}
    for built in found:
        name = (built.profile, built.name)
        highest[name] = max(highest.get(name, built.number), built.number)
    last = numbers.raise_to(key, highest)
    return SessionBuilds(
        newest={(b.profile, b.name): b for b in found if b.number == last[(b.profile, b.name)]},
        superseded=[b for b in found if b.number < last[(b.profile, b.name)]],
        last=last,
    )


def _built(image: Listed) -> Built | None:
    """None for an image without a whole profile, name and number: it is never the newest, and
    goes when its session ends."""
    profile = image.label(labels.IMAGE_PROFILE)
    name = image.label(labels.IMAGE_NAME)
    number = image.label(labels.IMAGE_BUILD)
    if profile is None or name is None or number is None or not _NUMBER.fullmatch(number):
        return None
    return Built(image.Id, profile, name, int(number))


async def remove_superseded(builds: SessionBuilds, resources: Resources, audit_id: str) -> bool:
    """Remove the superseded images. Returns whether one stays, as one that a container uses."""
    stays = False
    for image in builds.superseded:
        if await resources.remove_image(image.id, audit_id) is not ImageRemoval.REMOVED:
            stays = True
    return stays


@dataclass(frozen=True)
class RemovedImages:
    """What the removal of all of a session's images did."""

    #: How many went.
    count: int
    #: Whether one stays because the daemon keeps it (409): a container uses it, or its child.
    used: bool
    #: Whether one stays for another reason.
    failed: bool


async def remove_all(
    daemon: Daemon, resources: Resources, install_id: str, key: str, audit_id: str
) -> RemovedImages:
    """Remove every image of the session with this key. Raises DaemonError."""
    return await _remove(daemon, resources, labels.image_owner(install_id, key), audit_id)


async def remove_stages(
    daemon: Daemon, resources: Resources, install_id: str, key: str, audit_id: str
) -> int:
    """Remove the `building` images of the session with this key that no `done` image needs.
    Returns how many went. Raises DaemonError."""
    wanted = {**labels.image_owner(install_id, key), labels.IMAGE_STATE: labels.BUILDING}
    return (await _remove(daemon, resources, wanted, audit_id)).count


async def _remove(
    daemon: Daemon, resources: Resources, wanted: Mapping[str, str], audit_id: str
) -> RemovedImages:
    """Remove the images with these labels, in passes until a pass removes none: a parent can only
    go after its children. Raises DaemonError."""
    gone: set[str] = set()
    while True:
        found = [
            image.Id for image in await labelled_images(daemon, wanted) if image.Id not in gone
        ]
        kept: list[ImageRemoval] = []
        for image_id in found:
            removal = await resources.remove_image(image_id, audit_id)
            if removal is ImageRemoval.REMOVED:
                gone.add(image_id)
            else:
                kept.append(removal)
        if len(kept) == len(found):
            used, failed = ImageRemoval.USED in kept, ImageRemoval.FAILED in kept
            return RemovedImages(len(gone), used, failed)
