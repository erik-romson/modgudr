"""The developer's approvals of project files, in `$MODGUDR_HOME/trust/`.

`docker.json` names the approved SHA-256 of each start directory, and `<sha256>.yaml` is a copy of
each approved file. Updates hold `flock` on `docker.lock`; reads take no lock, since every file is
replaced by `rename`.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import stat
import tempfile
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, cast

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..policy.model import format_validation_error
from ..server import Warn, ensure_private_dir

TRUST_DIR = "trust"
STORE_FILE = "docker.json"
LOCK_FILE = "docker.lock"
VERSION = 1


class TrustStoreError(Exception):
    """The store is there and cannot be read, so no approval can be told from a missing one."""

    def __init__(self, path: Path, reason: str) -> None:
        self.path = path
        self.reason = reason
        super().__init__(f"the trust store `{path}` cannot be read: {reason}")


class Approval(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    approvedAt: str


class _Store(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int
    #: By the real path of the start directory.
    approved: dict[str, Approval]


class TrustStore:
    def __init__(self, home: Path, *, uid: int, warn: Warn) -> None:
        self.directory = home / TRUST_DIR
        self.path = self.directory / STORE_FILE
        self._uid = uid
        self._warn = warn

    def approval(self, start_dir: Path) -> Approval | None:
        """The approval of `start_dir`'s project file. Raises TrustStoreError."""
        return self._read().get(str(start_dir))

    def copy(self, sha256: str) -> bytes:
        """The approved file with this SHA-256. Raises TrustStoreError."""
        path = self.directory / f"{sha256}.yaml"
        content = self._bytes(path)
        if content is None:
            raise TrustStoreError(path, "it is missing")
        if hashlib.sha256(content).hexdigest() != sha256:
            raise TrustStoreError(path, "its content does not match its name")
        return content

    def approve(self, start_dir: Path, content: bytes) -> Approval | None:
        """Approve `content` as `start_dir`'s project file. Returns the approval it replaces."""
        sha256 = hashlib.sha256(content).hexdigest()
        with self._locked():
            approved = self._read()
            previous = approved.get(str(start_dir))
            self._replace(self.directory / f"{sha256}.yaml", content)
            now = datetime.now(UTC).isoformat(timespec="seconds")
            approved[str(start_dir)] = Approval(sha256=sha256, approvedAt=now)
            self._write(approved)
        return previous

    def revoke(self, start_dir: Path) -> Approval | None:
        """Remove `start_dir`'s approval and return it, or None when there is none."""
        with self._locked():
            approved = self._read()
            previous = approved.pop(str(start_dir), None)
            if previous is not None:
                self._write(approved)
        return previous

    def _bytes(self, path: Path) -> bytes | None:
        """A file of the store, or None when there is none. Raises TrustStoreError."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise TrustStoreError(path, str(exc.strerror)) from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise TrustStoreError(path, "it is not a regular file")
            if st.st_mode & 0o022:
                mode = f"mode {stat.S_IMODE(st.st_mode):04o} is group- or world-writable"
                raise TrustStoreError(path, mode)
            with os.fdopen(fd, "rb", closefd=False) as handle:
                return handle.read()
        except OSError as exc:
            raise TrustStoreError(path, str(exc.strerror)) from exc
        finally:
            os.close(fd)

    def _read(self) -> dict[str, Approval]:
        raw = self._bytes(self.path)
        if raw is None:
            return {}
        try:
            data: object = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise TrustStoreError(self.path, f"it is not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise TrustStoreError(self.path, "it is not a JSON object")
        version = cast("dict[str, object]", data).get("version")
        # `type`, not `==`: true and 1.0 equal 1.
        if type(version) is not int or version != VERSION:
            raise TrustStoreError(self.path, f"unknown version {version!r}")
        try:
            return dict(_Store.model_validate(data).approved)
        except ValidationError as exc:
            key, message = format_validation_error(exc)[0]
            raise TrustStoreError(self.path, f"{key}: {message}") from exc

    @contextmanager
    def _locked(self) -> Generator[None]:
        ensure_private_dir(self.directory, uid=self._uid, warn=self._warn)
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(self.directory / LOCK_FILE, flags, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _write(self, approved: dict[str, Approval]) -> None:
        store = _Store(version=VERSION, approved=approved)
        self._replace(self.path, store.model_dump_json(indent=2).encode() + b"\n")

    def _replace(self, path: Path, content: bytes) -> None:
        """Write `path` (0600) whole: a temporary file, `fsync`, `rename`, `fsync` the directory."""
        fd, temporary = tempfile.mkstemp(prefix=".tmp-", dir=self.directory)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            Path(temporary).replace(path)
        finally:
            Path(temporary).unlink(missing_ok=True)
        directory = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
