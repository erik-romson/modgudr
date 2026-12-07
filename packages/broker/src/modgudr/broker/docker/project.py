"""The project file `<start dir>/.modgudr/docker.yaml`: checked, read once, hashed and parsed."""

from __future__ import annotations

import errno
import hashlib
import os
import stat
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from pydantic import ValidationError

from ..policy.model import format_validation_error
from ..policy.yaml_strict import StrictYamlError, load_strict
from .model import Profile, ProfileSet

PROJECT_DIR = ".modgudr"
PROJECT_FILE = "docker.yaml"
MAX_BYTES = 64 * 1024


class StatLike(Protocol):
    @property
    def st_uid(self) -> int: ...

    @property
    def st_mode(self) -> int: ...

    @property
    def st_nlink(self) -> int: ...

    @property
    def st_size(self) -> int: ...


Fstat = Callable[[int], StatLike]


class ProjectFileError(Exception):
    """A project file that is there and cannot be used."""


@dataclass(frozen=True)
class ProjectFile:
    path: Path
    #: The bytes read; `sha256` and `profiles` come from these and no other.
    content: bytes
    sha256: str
    profiles: Mapping[str, Profile]


def project_file_path(start_dir: Path) -> Path:
    return start_dir / PROJECT_DIR / PROJECT_FILE


def read_project_file(start_dir: Path, *, uid: int, fstat: Fstat = os.fstat) -> ProjectFile | None:
    """The project file of `start_dir` (a real path), or None when there is none.

    Only `start_dir` is looked at, never a directory above it. Raises ProjectFileError.
    """
    path = project_file_path(start_dir)
    try:
        content = _read(path, uid, fstat)
    except OSError as exc:
        raise ProjectFileError(f"{path} cannot be read: {exc.strerror}") from exc
    if content is None:
        return None
    return ProjectFile(
        path=path,
        content=content,
        sha256=hashlib.sha256(content).hexdigest(),
        profiles=_parse(content, path),
    )


def _read(path: Path, uid: int, fstat: Fstat) -> bytes | None:
    directory = path.parent
    try:
        found = directory.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(found.st_mode):
        raise ProjectFileError(f"{directory} is a symlink; it must be a real directory")
    if not stat.S_ISDIR(found.st_mode):
        raise ProjectFileError(f"{directory} is not a directory")
    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        _check_owner(directory, fstat(dir_fd), uid)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        try:
            fd = os.open(path.name, flags, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ProjectFileError(f"{path} is a symlink; it must be a regular file") from exc
            raise
    finally:
        os.close(dir_fd)
    try:
        st = fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ProjectFileError(f"{path} is not a regular file")
        _check_owner(path, st, uid)
        if st.st_nlink != 1:
            raise ProjectFileError(f"{path} has {st.st_nlink} hard links; it must have one")
        too_large = f"{path} is larger than {MAX_BYTES} bytes"
        if st.st_size > MAX_BYTES:
            raise ProjectFileError(too_large)
        with os.fdopen(fd, "rb", closefd=False) as handle:
            content = handle.read(MAX_BYTES + 1)
        # The file may have grown since the fstat.
        if len(content) > MAX_BYTES:
            raise ProjectFileError(too_large)
        return content
    finally:
        os.close(fd)


def _check_owner(path: Path, st: StatLike, uid: int) -> None:
    if st.st_uid != uid:
        raise ProjectFileError(f"{path} is owned by uid {st.st_uid}, not by this user (uid {uid})")
    if st.st_mode & 0o022:
        raise ProjectFileError(
            f"{path} has mode {stat.S_IMODE(st.st_mode):04o}; "
            "it must not be group- or world-writable"
        )


def _parse(content: bytes, path: Path) -> Mapping[str, Profile]:
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProjectFileError(f"{path} is not valid UTF-8") from exc
    try:
        data = load_strict(text, str(path))
    except StrictYamlError as exc:
        raise ProjectFileError(str(exc)) from exc
    except Exception as exc:
        # PyYAML's constructors also raise ValueError, KeyError and RecursionError on bad input.
        raise ProjectFileError(f"{path} cannot be parsed: {type(exc).__name__}: {exc}") from exc
    try:
        return ProfileSet.model_validate(data).profiles
    except ValidationError as exc:
        problems = "; ".join(
            f"{key}: {message}" if key else message for key, message in format_validation_error(exc)
        )
        raise ProjectFileError(f"{path}: {problems}") from exc
