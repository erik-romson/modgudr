"""Image references: the grammar and normalisation of `github.com/distribution/reference`."""

import pytest

from modgudr.broker.docker.images import ImageRef, parse_image

HEX = "0123456789abcdef" * 4
DIGEST = f"sha256:{HEX}"


@pytest.mark.parametrize(
    ("text", "registry", "path", "tag", "digest"),
    [
        (f"postgres:17-alpine@{DIGEST}", "docker.io", "library/postgres", "17-alpine", DIGEST),
        ("postgres", "docker.io", "library/postgres", None, None),
        ("gvenzl/oracle-free:23-slim", "docker.io", "gvenzl/oracle-free", "23-slim", None),
        ("index.docker.io/postgres", "docker.io", "library/postgres", None, None),
        (f"localhost:5000/x@{DIGEST}", "localhost:5000", "x", None, DIGEST),
        ("localhost/x", "localhost", "x", None, None),
        ("registry.example.com/a/b__c-d.e:V1", "registry.example.com", "a/b__c-d.e", "V1", None),
        ("[::1]:5000/x", "[::1]:5000", "x", None, None),
    ],
)
def test_references(
    text: str, registry: str, path: str, tag: str | None, digest: str | None
) -> None:
    assert parse_image(text) == ImageRef(registry, path, tag, digest)


def test_the_text_of_a_reference_is_normalised() -> None:
    assert str(parse_image(f"postgres:17@{DIGEST}")) == f"docker.io/library/postgres:17@{DIGEST}"


def test_the_pinned_text_has_the_digest_and_no_tag() -> None:
    assert parse_image(f"postgres:17@{DIGEST}").pinned == f"docker.io/library/postgres@{DIGEST}"
    with pytest.raises(ValueError, match="has no digest"):
        _ = parse_image("postgres:17").pinned


@pytest.mark.parametrize(
    "text",
    [
        f"Postgres@{DIGEST}",
        "postgres@sha256:abc",
        f"postgres@sha512:{HEX}",
        f"postgres@sha256:{HEX.upper()}",
        "postgres@",
        "postgres:",
        "postgres:-x",
        "registry.example.com/Team/app",
        "a//b",
        "/a",
        "a/",
        "a b",
        "a..b",
        "https://registry.example.com/a",
        "",
        HEX,
        "a" * 256,
        "postgres\n",
    ],
)
def test_references_that_are_refused(text: str) -> None:
    with pytest.raises(ValueError, match="invalid image reference"):
        parse_image(text)


@pytest.mark.parametrize(
    ("text", "familiar"),
    [
        ("docker.io/library/postgres:17", "postgres"),
        ("testcontainers/ryuk", "testcontainers/ryuk"),
        ("docker.io/library/a/b", "library/a/b"),
        ("registry.example.com/library/a", "registry.example.com/library/a"),
    ],
)
def test_the_familiar_name(text: str, familiar: str) -> None:
    image = parse_image(text)
    assert image.familiar == familiar
    assert parse_image(familiar).name == image.name
