"""Pulls and image inspects: only of images the session's profiles list, and always by digest.

The daemon gets the profile's repository and digest, whatever the client wrote. A client's
`X-Registry-Auth` is never passed on; the broker sends its own (`credentials.py`).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from .containers import Allowed, Query
from .credentials import RegistryCredentials
from .http import Request
from .images import ImageRef, parse_image
from .model import Profile
from .profiles import ProfileRefused, listed_image
from .refusal import Refusal

RULE = "query"
PULL = "/images/create"

_INSPECT = re.compile(r"/images/(.+)/json")
_PULL_KEYS = frozenset({"fromImage", "tag", "platform"})


@dataclass(frozen=True)
class Route:
    #: The client's reference to the image of an inspect. None for a pull.
    ref: str | None


def route(method: str, path: str) -> Route | None:
    """The endpoint of this module that a request is for, if any."""
    if (method, path) == ("POST", PULL):
        return Route(None)
    match = _INSPECT.fullmatch(path)
    return Route(match[1]) if method == "GET" and match is not None else None


async def allow(
    found: Route,
    request: Request,
    *,
    profiles: Mapping[str, Profile],
    credentials: RegistryCredentials,
) -> Allowed:
    """Check a request of a route. Raises Refusal."""
    if found.ref is not None:
        return _inspect(found.ref, request.query, profiles)
    given, wanted = _wanted(request.query)
    image = _listed(profiles, wanted)
    if image is None:
        raise Refusal(403, "image", f"modgudr: no profile lists the image {wanted}")
    assert image.digest is not None
    query = [("fromImage", image.name), ("tag", image.digest)]
    if "platform" in given:
        query.append(("platform", given["platform"]))
    auth = await credentials.header(image.registry)
    headers = () if auth is None else (("X-Registry-Auth", auth),)
    return Allowed(PULL, tuple(query), headers=headers)


def _inspect(ref: str, query: Query, profiles: Mapping[str, Profile]) -> Allowed:
    if query:
        raise Refusal(403, RULE, f"modgudr: the query key {query[0][0]!r} is not allowed")
    try:
        image = _listed(profiles, parse_image(ref))
    except ValueError:
        # An image id, for one.
        image = None
    if image is None:
        raise Refusal(404, "image", f"No such image: {ref}")
    return Allowed(f"/images/{image.pinned}/json", ())


def _listed(profiles: Mapping[str, Profile], wanted: ImageRef) -> ImageRef | None:
    try:
        return listed_image(profiles, wanted)
    except ProfileRefused as exc:
        raise Refusal(403, "image", f"modgudr: {exc}") from exc


def _wanted(query: Query) -> tuple[Mapping[str, str], ImageRef]:
    """The query of a pull and the image it names: `fromImage=name@digest`, or `fromImage=name`
    with a tag or a digest in `tag`."""
    given: dict[str, str] = {}
    for key, value in query:
        if key not in _PULL_KEYS:
            raise Refusal(403, RULE, f"modgudr: the query key {key!r} is not allowed")
        if key in given:
            raise Refusal(400, RULE, f"modgudr: the query key {key!r} is given twice")
        given[key] = value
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
