"""The query of a build: what the Docker CLI sends, and what the broker refuses."""

from __future__ import annotations

import dataclasses
from urllib.parse import parse_qsl

import pytest

from modgudr.broker.docker.builds import CLASSIC, BuildQuery, check_build_query
from modgudr.broker.docker.model import Profile
from modgudr.broker.docker.refusal import Refusal

SHOP = Profile.model_validate(
    {
        "images": [f"alpine:3.22@sha256:{'1' * 64}"],
        "builds": ["shop-server:local", "shop-relay:local", "a:b"],
    }
)
OTHER = Profile.model_validate({"images": [f"postgres:17@sha256:{'2' * 64}"]})
PROFILES = {"shop": SHOP, "other": OTHER}
OS, ARCH = "linux", "arm64"

#: The queries of `docker build` as Docker CLI 29.7.2 sends them with DOCKER_BUILDKIT=0.
CLI_TARGET = "dockerfile=Dockerfile&t=shop-server%3Alocal&target=server&version=1"
CLI_OPTIONS = (
    'buildargs={"A":"1","UNSET":null}&dockerfile=.dockerfile.8d67fe008ee7d50bb290&nocache=1'
    "&pull=1&q=1&t=docker.io/library/shop-server:local&version=1"
)
CLI_OUTSIDE = "dockerfile=.dockerfile.f635bbb583ce5ab1780a&t=a:b&version=1"
CLI_MANY = (
    'cachefrom=["z"]&forcerm=1&labels={"x":"y"}&memory=1073741824&platform=linux/arm64&rm=0'
    "&t=a:b&t=c:d&version=1"
)
#: The recording shortens the value of `ulimits`; this one has the CLI's form.
CLI_HOST = (
    "extrahosts=a:1.1.1.1&networkmode=host&shmsize=1048576"
    '&ulimits=[{"Name":"nofile","Hard":1,"Soft":1}]&version=1'
)


def check(raw: str, arch: str = ARCH) -> BuildQuery:
    query = parse_qsl(raw, keep_blank_values=True, strict_parsing=True)
    return check_build_query(query, PROFILES, OS, arch)


#: What a query with only `t=shop-server:local` and `version=1` gives.
PLAIN = BuildQuery(
    profile_name="shop",
    profile=SHOP,
    name="shop-server:local",
    dockerfile="Dockerfile",
    target=None,
    buildargs={},
    quiet=False,
    nocache=False,
)


def query(**changes: object) -> BuildQuery:
    return dataclasses.replace(PLAIN, **changes)


#: What a query with only `t=a:b` and `version=1` gives.
AB = query(name="a:b")


ACCEPTED_CASES = [
    ("cli-target", CLI_TARGET, query(target="server")),
    (
        "cli-options",
        CLI_OPTIONS,
        query(
            dockerfile=".dockerfile.8d67fe008ee7d50bb290",
            buildargs={"A": "1", "UNSET": None},
            quiet=True,
            nocache=True,
        ),
    ),
    (
        "cli-dockerfile-outside",
        CLI_OUTSIDE,
        query(name="a:b", dockerfile=".dockerfile.f635bbb583ce5ab1780a"),
    ),
    ("defaults", "t=shop-relay:local&version=1", query(name="shop-relay:local")),
    ("empty-target-is-none", "t=a:b&target=&version=1", AB),
    (
        "dockerfile-in-a-folder",
        "dockerfile=docker/Dockerfile&t=a:b&version=1",
        query(name="a:b", dockerfile="docker/Dockerfile"),
    ),
    (
        "flags-as-true",
        "nocache=true&q=true&t=a:b&version=1",
        query(name="a:b", quiet=True, nocache=True),
    ),
    ("flags-as-false", "nocache=false&q=0&t=a:b&version=1", AB),
    ("flags-empty", "nocache=&q=&t=a:b&version=1", AB),
    ("the-daemons-platform", "platform=linux/arm64&t=a:b&version=1", AB),
    ("empty-platform", "platform=&t=a:b&version=1", AB),
    ("default-network", "networkmode=default&t=a:b&version=1", AB),
    ("empty-network", "networkmode=&t=a:b&version=1", AB),
    ("keys-without-effect", "forcerm=1&pull=1&rm=0&t=a:b&version=1", AB),
    ("empty-buildargs", "buildargs={}&t=a:b&version=1", AB),
]


@pytest.mark.parametrize(
    ("raw", "expected"), [c[1:] for c in ACCEPTED_CASES], ids=[c[0] for c in ACCEPTED_CASES]
)
def test_a_query_is_accepted(raw: str, expected: BuildQuery) -> None:
    assert check(raw) == expected


REFUSED_CASES = [
    # The first refused key of what the CLI sends.
    ("cli-cache-labels-memory", CLI_MANY, 403, "the query key 'cachefrom' is not allowed"),
    ("cli-host-network", CLI_HOST, 403, "the query key 'extrahosts' is not allowed"),
    # Keys
    ("remote", "remote=https://example.com/c.tar&t=a:b&version=1", 403, "'remote'"),
    ("session", "session=x1&t=a:b&version=1", 403, "'session'"),
    ("outputs", 'outputs=[{"Type":"tar"}]&t=a:b&version=1', 403, "'outputs'"),
    ("unknown-key-with-an-empty-value", "labels=&t=a:b&version=1", 403, "'labels'"),
    ("a-key-in-another-case", "T=a:b&version=1", 403, "'T'"),
    ("key-given-twice", "q=1&q=1&t=a:b&version=1", 400, "the query key 'q' is given twice"),
    # The name
    ("no-t", "dockerfile=Dockerfile&version=1", 403, "a build needs a name"),
    ("two-t", "t=shop-server:local&t=shop-relay:local&version=1", 400, "'t' is given twice"),
    ("t-of-a-listed-image", "t=alpine:3.22&version=1", 403, "no profile has alpine:3.22"),
    ("t-not-in-builds", "t=shop-server:other&version=1", 403, "no profile has shop-server:other"),
    ("t-with-a-digest", f"t=a:b@sha256:{'3' * 64}&version=1", 403, "no profile has"),
    ("t-not-a-reference", "t=Not A Name&version=1", 403, "no profile has"),
    ("empty-t", "t=&version=1", 403, "no profile has"),
    # The builder
    ("version-2", "t=a:b&version=2", 403, CLASSIC),
    ("no-version", "t=a:b", 403, CLASSIC),
    ("empty-version", "t=a:b&version=", 403, CLASSIC),
    # The other keys
    ("dockerfile-with-dot-dot", "dockerfile=../Dockerfile&t=a:b&version=1", 400, "without .."),
    ("dockerfile-with-inner-dot-dot", "dockerfile=a/../../b&t=a:b&version=1", 400, "without .."),
    ("absolute-dockerfile", "dockerfile=/Dockerfile&t=a:b&version=1", 400, "without .."),
    ("empty-dockerfile", "dockerfile=&t=a:b&version=1", 400, "without .."),
    ("buildargs-not-json", "buildargs={&t=a:b&version=1", 400, "buildargs"),
    ("buildargs-a-list", 'buildargs=["A"]&t=a:b&version=1', 400, "buildargs"),
    ("buildargs-a-number", 'buildargs={"A":1}&t=a:b&version=1', 400, "buildargs"),
    ("buildargs-twice-a-key", 'buildargs={"A":"1","A":"2"}&t=a:b&version=1', 400, "buildargs"),
    ("q-yes", "q=yes&t=a:b&version=1", 400, "q: expected 1, true, 0, false or nothing"),
    ("nocache-2", "nocache=2&t=a:b&version=1", 400, "nocache: expected"),
    (
        "another-platform",
        "platform=linux/amd64&t=a:b&version=1",
        403,
        "only the daemon's own, linux/arm64",
    ),
    ("a-platform-with-a-variant", "platform=linux/arm64/v8&t=a:b&version=1", 403, "linux/arm64/v8"),
    ("host-network", "networkmode=host&t=a:b&version=1", 403, "networkmode 'host' is not allowed"),
    ("another-network", "networkmode=bridge&t=a:b&version=1", 403, "networkmode 'bridge'"),
]


@pytest.mark.parametrize(
    ("raw", "status", "text"), [c[1:] for c in REFUSED_CASES], ids=[c[0] for c in REFUSED_CASES]
)
def test_a_query_is_refused(raw: str, status: int, text: str) -> None:
    with pytest.raises(Refusal) as caught:
        check(raw)
    assert (caught.value.status, caught.value.rule) == (status, "build")
    assert str(caught.value).startswith("modgudr: ")
    assert text in str(caught.value)


def test_the_platform_is_the_daemons() -> None:
    raw = "platform=linux/amd64&t=a:b&version=1"
    assert check(raw, arch="amd64") == AB
    with pytest.raises(Refusal):
        check(raw)


def test_a_name_that_two_profiles_build_is_refused() -> None:
    profiles = {**PROFILES, "other": OTHER.model_copy(update={"builds": ("a:b",)})}
    with pytest.raises(Refusal) as caught:
        check_build_query([("t", "a:b"), ("version", "1")], profiles, OS, ARCH)
    assert caught.value.status == 403
    assert "'other'" in str(caught.value) and "'shop'" in str(caught.value)
