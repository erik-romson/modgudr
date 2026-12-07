"""Image references, with the grammar and the normalisation of `github.com/distribution/reference`.

`[domain/]path[:tag][@sha256:<64 hex>]`; `postgres` is `docker.io/library/postgres`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

DEFAULT_REGISTRY = "docker.io"
_LEGACY_DEFAULT_REGISTRY = "index.docker.io"
_OFFICIAL_PREFIX = "library/"
_NAME_MAX = 255

_DOMAIN_COMPONENT = r"(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])"
_DOMAIN_RE = re.compile(
    rf"(?:{_DOMAIN_COMPONENT}(?:\.{_DOMAIN_COMPONENT})*|\[[a-fA-F0-9:]+\])(?::[0-9]+)?"
)
_PATH_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_PATH_RE = re.compile(rf"{_PATH_COMPONENT}(?:/{_PATH_COMPONENT})*")
_TAG_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_DIGEST_RE = re.compile(r"sha256:[a-f0-9]{64}")
#: A bare image id, which is not a repository name.
_IDENTIFIER_RE = re.compile(r"[a-f0-9]{64}")


@dataclass(frozen=True)
class ImageRef:
    """A normalised reference. `tag` and `digest` are None when the text gave none."""

    registry: str
    path: str
    tag: str | None = None
    digest: str | None = None

    @property
    def name(self) -> str:
        return f"{self.registry}/{self.path}"

    @property
    def familiar(self) -> str:
        """The name as Docker shows it: `postgres` for `docker.io/library/postgres`."""
        if self.registry != DEFAULT_REGISTRY:
            return self.name
        short = self.path.removeprefix(_OFFICIAL_PREFIX)
        return self.path if "/" in short else short

    @property
    def pinned(self) -> str:
        """`<repository>@<digest>`, which names one image whatever the tag points to."""
        if self.digest is None:
            raise ValueError(f"{self} has no digest")
        return f"{self.name}@{self.digest}"

    def __str__(self) -> str:
        tag = "" if self.tag is None else f":{self.tag}"
        digest = "" if self.digest is None else f"@{self.digest}"
        return f"{self.name}{tag}{digest}"


def is_registry(text: str) -> bool:
    """Whether `text` is a registry domain, `host[:port]`."""
    return _DOMAIN_RE.fullmatch(text) is not None


def parse_image(text: str) -> ImageRef:
    """Parse and normalise one reference. Raises ValueError for anything else."""
    invalid = f"invalid image reference {text!r}"
    if _IDENTIFIER_RE.fullmatch(text):
        raise ValueError(f"{invalid}: an image id is not a name")
    rest, at, digest = text.partition("@")
    if at and not _DIGEST_RE.fullmatch(digest):
        raise ValueError(f"{invalid}: the digest must be sha256:<64 hex>")
    head, slash, last = rest.rpartition("/")
    last, colon, tag = last.partition(":")
    if colon and not _TAG_RE.fullmatch(tag):
        raise ValueError(f"{invalid}: bad tag")
    name = f"{head}{slash}{last}"
    first, separator, remainder = name.partition("/")
    # The first component is a domain only when it cannot be a path component of Docker Hub.
    if separator and (
        "." in first or ":" in first or first == "localhost" or first.lower() != first
    ):
        registry, path = first, remainder
    else:
        registry, path = DEFAULT_REGISTRY, name
    if registry == _LEGACY_DEFAULT_REGISTRY:
        registry = DEFAULT_REGISTRY
    if registry == DEFAULT_REGISTRY and "/" not in path:
        path = _OFFICIAL_PREFIX + path
    if not is_registry(registry) or not _PATH_RE.fullmatch(path):
        raise ValueError(f"{invalid}: expected [domain/]path[:tag][@sha256:<64 hex>], in lowercase")
    if len(registry) + 1 + len(path) > _NAME_MAX:
        raise ValueError(f"{invalid}: the name is longer than {_NAME_MAX} characters")
    return ImageRef(registry, path, tag if colon else None, digest if at else None)
