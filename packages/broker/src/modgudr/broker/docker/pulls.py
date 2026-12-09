"""Pulls, image inspects, the image list and image removals: only images the session's profiles
list, and always by digest.

The daemon gets the profile's repository and digest, whatever the client wrote. A client's
`X-Registry-Auth` is never passed on; the broker sends its own (`credentials.py`).

A build name (`profiles.build_name`) means the newest image that the session built under it. It is
in no registry, so a pull of it is a 404, and only a removal of it is allowed.
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from typing import TYPE_CHECKING

from pydantic import BaseModel, TypeAdapter, ValidationError

from .containers import Allowed, Query
from .credentials import RegistryCredentials
from .daemon import Daemon, DaemonError, error_answer, own_request, parse_answer
from .http import Request
from .images import ImageRef, parse_image
from .model import Profile
from .profiles import ProfileRefused, build_name, listed_image
from .refusal import Refusal

if TYPE_CHECKING:
    # `builds` imports this module.
    from .builds import SessionBuilds

#: Looks up the session's finished builds. It is called only for a request that needs them.
type Lookup = Callable[[], Awaitable[SessionBuilds]]

RULE = "query"
PULL = "/images/create"
LIST = "/images/json"

_INSPECT = re.compile(r"/images/(.+)/json")
_REMOVE = re.compile(r"/images/(.+)")
_PULL_KEYS = frozenset({"fromImage", "tag", "platform"})
#: All but `filters` only ask for details that the list never gives, so they change nothing.
_LIST_KEYS = frozenset({"all", "digests", "shared-size", "manifests", "filters"})
#: Both forms of the daemon's `filters`, as in `containers.py`.
_FILTERS = TypeAdapter(dict[str, list[str] | dict[str, bool]])
#: More than one message of a pull's progress.
_TAIL = 64 * 1024


class _Detail(BaseModel):
    message: str


class _Progress(BaseModel):
    """A message of a pull's progress. The status was 200 before the pull could fail."""

    error: str | None = None
    errorDetail: _Detail | None = None


_PROGRESS = TypeAdapter(_Progress)
_OBJECT = TypeAdapter(dict[str, object])


class _Image(BaseModel):
    """What the list keeps of an image of the daemon."""

    Id: str
    Created: int
    Size: int
    RepoDigests: list[str] | None = None
    Labels: dict[str, str] | None = None


_IMAGES = TypeAdapter(list[_Image])


@dataclass(frozen=True)
class Route:
    #: The client's reference to the image of an inspect or a removal. None for a pull and the
    #: list.
    ref: str | None
    lists: bool = False
    removes: bool = False


def route(method: str, path: str) -> Route | None:
    """The endpoint of this module that a request is for, if any."""
    if (method, path) == ("POST", PULL):
        return Route(None)
    if (method, path) == ("GET", LIST):
        return Route(None, lists=True)
    if method == "DELETE":
        removal = _REMOVE.fullmatch(path)
        return None if removal is None else Route(removal[1], removes=True)
    match = _INSPECT.fullmatch(path)
    return Route(match[1]) if method == "GET" and match is not None else None


async def allow(
    found: Route,
    request: Request,
    *,
    profiles: Mapping[str, Profile],
    credentials: RegistryCredentials,
    builds: Lookup,
) -> Allowed:
    """Check a request of a route. Raises Refusal and DaemonError."""
    if found.ref is not None and found.removes:
        return await _remove(found.ref, request.query, profiles, builds)
    if found.ref is not None:
        return await _inspect(found.ref, request.query, profiles, builds)
    if found.lists:
        return await _list(request.query, profiles, builds)
    given, wanted = _wanted(request.query)
    named = _named(profiles, str(wanted))
    if named is not None:
        message = f"{named[1]} is not in a registry; build it with docker build"
        raise Refusal(404, "image", f"modgudr: {message}")
    image = _listed(profiles, wanted)
    if image is None:
        raise Refusal(403, "image", f"modgudr: no profile lists the image {wanted}")
    query = _pull_query(image)
    if "platform" in given:
        query = (*query, ("platform", given["platform"]))
    return Allowed(PULL, query, headers=await _auth_headers(image, credentials))


async def ensure_image(daemon: Daemon, image: ImageRef, credentials: RegistryCredentials) -> None:
    """Pull an image of the broker's own when the daemon does not have it. Raises DaemonError."""
    status, content = await daemon.ask("GET", f"/images/{image.pinned}/json")
    if status == 200:
        return
    if status != 404:
        raise error_answer(status, content)
    try:
        headers = await _auth_headers(image, credentials)
    except Refusal as exc:
        raise _not_pulled(image, str(exc).removeprefix("modgudr: ")) from exc
    encoded = own_request("POST", PULL, _pull_query(image), headers)
    tail = b""
    async with daemon.connect() as upstream:
        response = await upstream.request("POST", encoded)
        if response.status != 200:
            raise error_answer(response.status, await upstream.read(response))
        async for data in upstream.body(response):
            tail = (tail + data)[-_TAIL:]
    last = parse_answer(_PROGRESS, tail.rstrip().rpartition(b"\n")[2])
    error = last.errorDetail.message if last.errorDetail is not None else last.error
    if error is not None:
        raise _not_pulled(image, error)


def _not_pulled(image: ImageRef, reason: str) -> DaemonError:
    return DaemonError(f"the image {image} cannot be pulled: {reason}")


def _pull_query(image: ImageRef) -> Query:
    assert image.digest is not None
    return ("fromImage", image.name), ("tag", image.digest)


async def _auth_headers(
    image: ImageRef, credentials: RegistryCredentials
) -> tuple[tuple[str, str], ...]:
    """Raises Refusal."""
    auth = await credentials.header(image.registry)
    return () if auth is None else (("X-Registry-Auth", auth),)


def _named(profiles: Mapping[str, Profile], ref: str) -> tuple[str, str] | None:
    """The profile's name and the build name that `ref` means, if any."""
    try:
        return build_name(profiles, ref)
    except ProfileRefused as exc:
        raise Refusal(403, "image", f"modgudr: {exc}") from exc


def _tagged(content: bytes, *, name: str) -> bytes:
    """The daemon's inspect of a built image, which has no tag, with the build name as its tag."""
    found = parse_answer(_OBJECT, content)
    found["RepoTags"] = [name]
    return json.dumps(found, separators=(",", ":")).encode("ascii")


async def _remove(
    ref: str, query: Query, profiles: Mapping[str, Profile], builds: Lookup
) -> Allowed:
    """A removal of a build name: its `done` images, the oldest first and the newest last. The
    newest has to be there: an older one is never taken for the name."""
    if query:
        raise Refusal(403, RULE, f"modgudr: the query key {query[0][0]!r} is not allowed")
    named = _named(profiles, ref)
    if named is None:
        message = f"{ref} is not an image of docker build; only those can be removed"
        raise Refusal(403, "image", f"modgudr: {message}")
    found = await builds()
    newest = found.newest.get(named)
    if newest is None:
        raise Refusal(404, "image", f"No such image: {ref}")
    older = sorted(
        (built for built in found.superseded if (built.profile, built.name) == named),
        key=lambda built: built.number,
    )
    ids = (*(built.id for built in older), newest.id)
    return Allowed(f"/images/{newest.id}", (("noprune", "1"),), images=ids)


async def _inspect(
    ref: str, query: Query, profiles: Mapping[str, Profile], builds: Lookup
) -> Allowed:
    if query:
        raise Refusal(403, RULE, f"modgudr: the query key {query[0][0]!r} is not allowed")
    named = _named(profiles, ref)
    if named is not None:
        newest = (await builds()).newest.get(named)
        if newest is None:
            raise Refusal(404, "image", f"No such image: {ref}")
        return Allowed(f"/images/{newest.id}/json", (), rewrite=partial(_tagged, name=named[1]))
    try:
        image = _listed(profiles, parse_image(ref))
    except ValueError:
        # An image id, for one.
        image = None
    if image is None:
        raise Refusal(404, "image", f"No such image: {ref}")
    return Allowed(f"/images/{image.pinned}/json", ())


async def _list(query: Query, profiles: Mapping[str, Profile], builds: Lookup) -> Allowed:
    """The daemon is asked for everything; `_only_listed` makes the answer. The newest image of
    each build name is in it under that name, if the `reference` filter is for it."""
    given = _unique(query, _LIST_KEYS)
    try:
        filters = _FILTERS.validate_json(given.get("filters", "{}"), strict=True)
    except ValidationError:
        message = "modgudr: filters: expected a JSON object of names and their values"
        raise Refusal(400, RULE, message) from None
    for name in filters:
        if name != "reference":
            raise Refusal(403, RULE, f"modgudr: the filter {name!r} is not allowed")
    try:
        wanted = [parse_image(text) for text in filters.get("reference", ())]
    except ValueError as exc:
        raise Refusal(400, RULE, f"modgudr: {exc}") from exc
    images = {
        image
        for profile in profiles.values()
        for image in profile.images
        if not wanted or any(_means(ref, image) for ref in wanted)
    }
    in_order = sorted(images, key=str)
    built: dict[str, str] = {}
    if any(profile.builds for profile in profiles.values()):
        for named, newest in (await builds()).newest.items():
            if _named(profiles, named[1]) == named and (
                not wanted or any(_means(ref, parse_image(named[1])) for ref in wanted)
            ):
                built[newest.id] = named[1]
    rewrite = partial(_only_listed, images=in_order, built=built)
    return Allowed(LIST, (("digests", "1"),), rewrite=rewrite)


def _means(wanted: ImageRef, image: ImageRef) -> bool:
    """Whether a `reference` filter is for this image. Without a tag it is for every tag."""
    return (
        wanted.name == image.name
        and wanted.tag in (None, image.tag)
        and wanted.digest in (None, image.digest)
    )


def _only_listed(content: bytes, *, images: Sequence[ImageRef], built: Mapping[str, str]) -> bytes:
    """The daemon's list with only `images`, under the profiles' names, and the images in `built`,
    by id, under their build names. The daemon's other names of an image, and what uses it, stay
    hidden."""
    answer: list[dict[str, object]] = []
    for found in parse_answer(_IMAGES, content):
        digests = {_pinned(text) for text in found.RepoDigests or ()}
        names = [image for image in images if image.pinned in digests]
        build = built.get(found.Id)
        if names or build is not None:
            tags = [f"{image.familiar}:{image.tag}" for image in names if image.tag is not None]
            if build is not None:
                tags.append(build)
            pinned = [f"{image.familiar}@{image.digest}" for image in names]
            answer.append(
                {
                    "Id": found.Id,
                    "ParentId": "",
                    "RepoTags": tags,
                    "RepoDigests": list(dict.fromkeys(pinned)),
                    "Created": found.Created,
                    "Size": found.Size,
                    "SharedSize": -1,
                    "Labels": found.Labels,
                    "Containers": -1,
                }
            )
    return json.dumps(answer, separators=(",", ":")).encode("ascii")


def _pinned(text: str) -> str | None:
    """A `RepoDigests` entry in normal form. None for one that no profile can list."""
    try:
        return parse_image(text).pinned
    except ValueError:
        return None


def _listed(profiles: Mapping[str, Profile], wanted: ImageRef) -> ImageRef | None:
    try:
        return listed_image(profiles, wanted)
    except ProfileRefused as exc:
        raise Refusal(403, "image", f"modgudr: {exc}") from exc


def _unique(query: Query, keys: frozenset[str]) -> Mapping[str, str]:
    """The query as a mapping, with only these keys."""
    given: dict[str, str] = {}
    for key, value in query:
        if key not in keys:
            raise Refusal(403, RULE, f"modgudr: the query key {key!r} is not allowed")
        if key in given:
            raise Refusal(400, RULE, f"modgudr: the query key {key!r} is given twice")
        given[key] = value
    return given


def _wanted(query: Query) -> tuple[Mapping[str, str], ImageRef]:
    """The query of a pull and the image it names: `fromImage=name@digest`, or `fromImage=name`
    with a tag or a digest in `tag`."""
    given = _unique(query, _PULL_KEYS)
    name = given.get("fromImage")
    if name is None:
        raise Refusal(400, RULE, "modgudr: fromImage is needed")
    tag = given.get("tag")
    if tag == "" or (tag is None and "@" not in name):
        message = "an empty tag pulls every tag; name one tag or digest"
        raise Refusal(403, RULE, f"modgudr: {message}")
    try:
        image = parse_image(name)
        if tag is None:
            return given, image
        if image.tag is not None or image.digest is not None:
            raise ValueError(f"{name!r} has a tag or a digest, and `tag` is given too")
        image = parse_image(f"{name}{'@' if tag.startswith('sha256:') else ':'}{tag}")
        if tag not in (image.tag, image.digest):
            raise ValueError(f"invalid tag {tag!r}")
    except ValueError as exc:
        raise Refusal(400, RULE, f"modgudr: {exc}") from exc
    return given, image
