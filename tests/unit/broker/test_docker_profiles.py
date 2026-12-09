"""The profiles of a start directory (Q4), and the selection of one by image."""

import os
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from modgudr.broker.docker.model import DockerCeiling, DockerPolicy, Profile, ScopeConfig
from modgudr.broker.docker.profiles import (
    ProfileRefused,
    build_name,
    effective_profiles,
    select_profile,
)
from modgudr.broker.docker.trust import TrustStore

ONE = "sha256:" + "1" * 64
TWO = "sha256:" + "2" * 64
CONTENT = f"""\
profiles:
  db:
    images: [postgres:17@{TWO}]
    memory: 4GiB
""".encode()


def _ceiling(memory: str = "4GiB") -> DockerCeiling:
    return DockerCeiling.model_validate(
        {
            "registries": ["docker.io"],
            "maxContainers": 6,
            "memory": memory,
            "cpus": 2,
            "forwarderImage": f"python:3.13-alpine@{ONE}",
        }
    )


class _Fixture:
    def __init__(self, base: Path) -> None:
        self.repo = base / "repo"
        self.repo.mkdir()
        self.trust = TrustStore(base / "home", uid=os.getuid(), warn=pytest.fail)
        scope = ScopeConfig.model_validate(
            {
                "paths": [str(self.repo)],
                "docker": {
                    "profiles": {
                        "db": {"images": [f"postgres:16@{ONE}"]},
                        "cache": {"images": [f"redis:7@{ONE}"]},
                    }
                },
            }
        )
        self.policy = DockerPolicy(
            ceiling=_ceiling(),
            daemon=Path("/nonexistent/docker.sock"),
            registries={},
            scopes={"shop": scope},
        )
        self.file = self.repo / ".modgudr" / "docker.yaml"

    def write(self, content: bytes = CONTENT) -> None:
        self.file.parent.mkdir(exist_ok=True)
        self.file.parent.chmod(0o755)
        self.file.write_bytes(content)
        self.file.chmod(0o644)

    def profiles(
        self, start_dir: Path | None = None, ceiling: DockerCeiling | None = None
    ) -> dict[str, Profile]:
        return effective_profiles(
            start_dir or self.repo, self.policy, self.trust, ceiling or self.policy.ceiling, ()
        )

    def refusal(self, start_dir: Path | None = None, ceiling: DockerCeiling | None = None) -> str:
        with pytest.raises(ProfileRefused) as caught:
            self.profiles(start_dir, ceiling)
        return str(caught.value)


@pytest.fixture
def fx(shortdir: Path) -> _Fixture:
    return _Fixture(shortdir.resolve())


def _digests(profiles: dict[str, Profile]) -> dict[str, str | None]:
    return {name: profile.images[0].digest for name, profile in profiles.items()}


def test_the_scope_alone(fx: _Fixture) -> None:
    assert _digests(fx.profiles()) == {"db": ONE, "cache": ONE}


def test_nothing_applies(fx: _Fixture) -> None:
    nested = fx.repo / "packages" / "x"
    nested.mkdir(parents=True)
    fx.write()
    message = fx.refusal(nested)
    assert f"no Docker profiles apply to `{nested}`" in message
    assert str(nested / ".modgudr" / "docker.yaml") in message


def test_approval_edit_and_restore(fx: _Fixture) -> None:
    fx.write()
    not_approved = (
        f"the project file `{fx.file}` is not approved; "
        f"ask your developer to run `modgudr trust` in `{fx.repo}`"
    )
    assert fx.refusal() == not_approved

    fx.trust.approve(fx.repo, CONTENT)
    # The project's `db` replaces the scope's whole; `cache` stays.
    assert _digests(fx.profiles()) == {"db": TWO, "cache": ONE}

    fx.write(CONTENT.replace(b"4GiB", b"1GiB"))
    assert fx.refusal() == not_approved
    fx.write()
    assert _digests(fx.profiles())["db"] == TWO
    fx.write(CONTENT + b"\n")
    assert fx.refusal() == not_approved


def _delete_file(fx: _Fixture) -> None:
    fx.file.unlink()


def _delete_directory(fx: _Fixture) -> None:
    shutil.rmtree(fx.file.parent)


def _rename_directory(fx: _Fixture) -> None:
    fx.file.parent.rename(fx.repo / ".modgudr.old")


@pytest.mark.parametrize("remove", [_delete_file, _delete_directory, _rename_directory])
def test_a_removed_file_is_a_change(fx: _Fixture, remove: Callable[[_Fixture], None]) -> None:
    fx.write()
    fx.trust.approve(fx.repo, CONTENT)
    remove(fx)
    assert fx.refusal() == (
        f"the approved project file `{fx.file}` is gone; "
        f"ask your developer to run `modgudr trust` in `{fx.repo}`"
    )
    fx.trust.revoke(fx.repo)
    assert _digests(fx.profiles()) == {"db": ONE, "cache": ONE}


def test_a_file_that_fails_its_checks_refuses_everything(fx: _Fixture) -> None:
    fx.write()
    fx.trust.approve(fx.repo, CONTENT)
    fx.file.chmod(0o666)
    assert "group- or world-writable" in fx.refusal()


@pytest.mark.parametrize("with_file", [False, True])
def test_a_bad_trust_store_refuses_everything(fx: _Fixture, with_file: bool) -> None:
    if with_file:
        fx.write()
    fx.trust.directory.mkdir(parents=True, mode=0o700)
    fx.trust.path.write_text("{")
    assert fx.refusal().startswith(f"the trust store `{fx.trust.path}` cannot be read: ")


def test_a_ceiling_tightened_after_approval(fx: _Fixture) -> None:
    fx.write()
    fx.trust.approve(fx.repo, CONTENT)
    message = fx.refusal(ceiling=_ceiling("2GiB"))
    assert "profile 'db': memory:" in message
    assert f"limit of {2 * 1024**3} bytes" in message


def _profile(*images: str) -> Profile:
    return Profile.model_validate({"images": list(images)})


SELECTION = {
    "a": _profile(f"postgres:17@{ONE}"),
    "b": _profile(f"postgres:17@{ONE}", f"redis@{TWO}"),
    "c": _profile(f"alpine:latest@{TWO}"),
}


@pytest.mark.parametrize(
    ("image", "label", "chosen"),
    [
        (f"redis@{TWO}", None, "b"),
        (f"docker.io/library/redis:7@{TWO}", None, "b"),
        ("postgres:17", "a", "a"),
        (f"postgres@{ONE}", "b", "b"),
        ("alpine:latest", None, "c"),
        ("alpine", None, "c"),
    ],
)
def test_selection(image: str, label: str | None, chosen: str) -> None:
    assert select_profile(SELECTION, image, label) == (chosen, SELECTION[chosen])


def test_two_matches_without_a_label_name_both() -> None:
    with pytest.raises(ProfileRefused, match="the profiles 'a', 'b' list the image postgres:17"):
        select_profile(SELECTION, "postgres:17", None)


@pytest.mark.parametrize(
    ("image", "label", "message"),
    [
        ("postgres:17", "c", "names no profile that lists"),
        ("postgres:17", "missing", "names no profile that lists"),
        ("postgres:16", None, "no profile lists"),
        ("postgres", None, "no profile lists"),
        ("redis", None, "no profile lists"),
        (f"postgres:17@{TWO}", None, "no profile lists"),
        ("example.com/library/postgres:17", None, "no profile lists"),
        ("Postgres", None, "invalid image reference"),
    ],
)
def test_selection_refused(image: str, label: str | None, message: str) -> None:
    with pytest.raises(ProfileRefused, match=message):
        select_profile(SELECTION, image, label)


def _profiles(**profiles: dict[str, object]) -> dict[str, Profile]:
    return {
        name: Profile.model_validate({"images": [f"postgres:17@{TWO}"], **keys})
        for name, keys in profiles.items()
    }


BUILD_NAME_CASES = [
    ("shop-server:local", ("shop", "shop-server:local")),
    ("docker.io/library/shop-server:local", ("shop", "shop-server:local")),
    ("index.docker.io/library/shop-server:local", ("shop", "shop-server:local")),
    ("acme/shop:local", ("shop", "acme/shop:local")),
    ("shop-server", None),
    ("shop-server:other", None),
    ("shop-server:local@sha256:" + "3" * 64, None),
    ("postgres:17", None),
    ("Not A Name", None),
]


@pytest.mark.parametrize(
    ("ref", "expected"), BUILD_NAME_CASES, ids=[c[0] for c in BUILD_NAME_CASES]
)
def test_build_name(ref: str, expected: tuple[str, str] | None) -> None:
    profiles = _profiles(
        shop={"builds": ["shop-server:local", "acme/shop:local"]}, other={"builds": []}
    )
    assert build_name(profiles, ref) == expected


def test_a_reference_without_a_tag_means_latest() -> None:
    profiles = _profiles(shop={"builds": ["shop-server:latest"]})
    assert build_name(profiles, "shop-server") == ("shop", "shop-server:latest")


def test_one_name_in_two_profiles_is_refused() -> None:
    profiles = _profiles(shop={"builds": ["a:local"]}, other={"builds": ["a:local"]})
    with pytest.raises(ProfileRefused) as caught:
        build_name(profiles, "a:local")
    assert "'shop'" in str(caught.value) and "'other'" in str(caught.value)


def test_a_name_that_another_profile_lists_as_an_image_is_refused() -> None:
    profiles = _profiles(shop={"builds": ["postgres:17"]}, other={})
    with pytest.raises(ProfileRefused) as caught:
        build_name(profiles, "docker.io/library/postgres:17")
    assert "'shop'" in str(caught.value) and "'other'" in str(caught.value)
