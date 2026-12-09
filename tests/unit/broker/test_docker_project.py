"""The project file: its checks, and one read for both the hash and the profiles."""

import hashlib
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest

from modgudr.broker.docker.model import DockerBuilds, DockerCeiling
from modgudr.broker.docker.profiles import project_problems
from modgudr.broker.docker.project import (
    MAX_BYTES,
    Fstat,
    ProjectFileError,
    StatLike,
    read_project_file,
)

DIGEST = "sha256:" + "a" * 64
CONTENT = f"""\
profiles:
  db:
    images: [postgres:17@{DIGEST}]
    memory: 1GiB
""".encode()


@dataclass(frozen=True)
class _Stat:
    st_uid: int
    st_mode: int
    st_nlink: int
    st_size: int


@pytest.fixture
def repo(shortdir: Path) -> Path:
    path = shortdir.resolve() / "repo"
    path.mkdir()
    return path


def _write(repo: Path, content: bytes = CONTENT) -> Path:
    directory = repo / ".modgudr"
    directory.mkdir(exist_ok=True)
    directory.chmod(0o755)
    path = directory / "docker.yaml"
    path.write_bytes(content)
    path.chmod(0o644)
    return path


def _refusal(repo: Path, fstat: Fstat = os.fstat) -> str:
    with pytest.raises(ProjectFileError) as caught:
        read_project_file(repo, uid=os.getuid(), fstat=fstat)
    return str(caught.value)


def _foreign_owner(wanted: Callable[[int], bool]) -> Fstat:
    def fstat(fd: int) -> StatLike:
        st = os.fstat(fd)
        uid = st.st_uid + 1 if wanted(st.st_mode) else st.st_uid
        return _Stat(uid, st.st_mode, st.st_nlink, st.st_size)

    return fstat


def test_a_regular_file_passes_with_the_hash_of_its_bytes(repo: Path) -> None:
    path = _write(repo)
    found = read_project_file(repo, uid=os.getuid())
    assert found is not None
    assert found.path == path
    assert found.content == CONTENT
    assert found.sha256 == hashlib.sha256(CONTENT).hexdigest()
    assert list(found.profiles) == ["db"]
    assert found.profiles["db"].memory == 1024**3


@pytest.mark.parametrize("with_directory", [False, True])
def test_a_missing_directory_or_file_is_none(repo: Path, with_directory: bool) -> None:
    if with_directory:
        (repo / ".modgudr").mkdir(mode=0o755)
    assert read_project_file(repo, uid=os.getuid()) is None


def test_no_search_upward(repo: Path) -> None:
    _write(repo)
    nested = repo / "packages" / "x"
    nested.mkdir(parents=True)
    assert read_project_file(nested, uid=os.getuid()) is None


def test_the_directory_as_a_symlink(repo: Path) -> None:
    elsewhere = repo.parent / "elsewhere"
    elsewhere.mkdir()
    _write(elsewhere)
    (repo / ".modgudr").symlink_to(elsewhere / ".modgudr")
    assert ".modgudr is a symlink" in _refusal(repo)


def test_the_directory_as_a_file(repo: Path) -> None:
    (repo / ".modgudr").write_text("")
    assert "is not a directory" in _refusal(repo)


def test_the_file_as_a_symlink_inside_the_project(repo: Path) -> None:
    path = _write(repo)
    target = repo / "real.yaml"
    path.rename(target)
    path.symlink_to(target)
    assert "docker.yaml is a symlink" in _refusal(repo)


@pytest.mark.parametrize("kind", [stat.S_ISREG, stat.S_ISDIR], ids=["file", "directory"])
def test_another_owner(repo: Path, kind: Callable[[int], bool]) -> None:
    _write(repo)
    assert "is owned by uid" in _refusal(repo, _foreign_owner(kind))


@pytest.mark.parametrize("mode", [0o664, 0o646], ids=["group", "world"])
def test_a_writable_file(repo: Path, mode: int) -> None:
    _write(repo).chmod(mode)
    assert f"docker.yaml has mode {mode:04o}" in _refusal(repo)


@pytest.mark.parametrize("mode", [0o775, 0o757], ids=["group", "world"])
def test_a_writable_directory(repo: Path, mode: int) -> None:
    _write(repo)
    (repo / ".modgudr").chmod(mode)
    assert f".modgudr has mode {mode:04o}" in _refusal(repo)


def test_a_hard_link(repo: Path) -> None:
    os.link(_write(repo), repo / "other")
    assert "has 2 hard links" in _refusal(repo)


def test_a_fifo(repo: Path) -> None:
    path = _write(repo)
    path.unlink()
    os.mkfifo(path, 0o644)
    assert "is not a regular file" in _refusal(repo)


def test_too_large(repo: Path) -> None:
    _write(repo, CONTENT + b"#" * (65 * 1024 - len(CONTENT)))
    assert f"is larger than {MAX_BYTES} bytes" in _refusal(repo)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (CONTENT + b"profiles: {}\n", "duplicate key 'profiles'"),
        (CONTENT + b"daemon: /run/docker.sock\n", "daemon: unknown key"),
        (CONTENT + b"    privileged: true\n", "profiles.db.privileged: unknown key"),
        (b"\xff\xfe", "is not valid UTF-8"),
        (b"profiles: 2026-13-45\n", "cannot be parsed"),
        (b"", "docker.yaml: "),
    ],
    ids=["duplicate", "unknown-top", "unknown-profile", "utf-8", "bad-date", "empty"],
)
def test_bad_content(repo: Path, content: bytes, message: str) -> None:
    _write(repo, content)
    assert message in _refusal(repo)


def test_hash_and_profiles_come_from_one_read(repo: Path) -> None:
    path = _write(repo)
    rewritten = CONTENT.replace(b"db:", b"other:")

    def rewrite_after_open(fd: int) -> StatLike:
        st = os.fstat(fd)
        if stat.S_ISREG(st.st_mode):
            path.write_bytes(rewritten)
        return st

    found = read_project_file(repo, uid=os.getuid(), fstat=rewrite_after_open)
    assert found is not None
    assert found.sha256 == hashlib.sha256(found.content).hexdigest()
    assert found.content == rewritten
    assert list(found.profiles) == ["other"]


BUILDS = f"""\
profiles:
  shop:
    images: [postgres:17@{DIGEST}]
    builds: ["shop-server:local", "shop-relay:local"]
""".encode()


def test_a_profile_with_builds_is_read(repo: Path) -> None:
    _write(repo, BUILDS)
    found = read_project_file(repo, uid=os.getuid())
    assert found is not None
    assert found.profiles["shop"].builds == ("shop-server:local", "shop-relay:local")


def test_builds_are_over_the_ceiling_without_the_company_builds(repo: Path) -> None:
    _write(repo, BUILDS)
    found = read_project_file(repo, uid=os.getuid())
    assert found is not None
    ceiling = DockerCeiling.model_validate(
        {
            "registries": ["docker.io"],
            "maxContainers": 6,
            "memory": "4GiB",
            "cpus": 2,
            "forwarderImage": f"python:3.13-alpine@{DIGEST}",
        }
    )
    [problem] = project_problems(found, ceiling, None)
    assert problem.startswith("profile 'shop': builds: ")
    builds = DockerBuilds.model_validate(
        {"maxContext": "1KiB", "timeoutMinutes": 30, "maxImages": 4}
    )
    with_builds = ceiling.model_copy(update={"builds": builds})
    assert project_problems(found, with_builds, None) == []
