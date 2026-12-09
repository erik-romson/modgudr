"""A build through the classic builder: the query of `POST /build`.

The query is read by a table of the keys that the Docker CLI sends. The daemon never gets it: the
broker writes the query of its own build from the checked values.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import cast

from .jsonbody import parse_object
from .model import Profile
from .profiles import ProfileRefused, build_name
from .refusal import Refusal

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
