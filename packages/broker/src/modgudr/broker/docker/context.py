"""A build's context: the body of `POST /build` in a file, read as a tar, and the new tar for the
daemon.

The client's tar is never unpacked and never passed on. `tarfile` reads it through `_Guard`, which
bounds what one entry may read and only moves forward, and every entry is checked before the next
one is read. The new tar is written from the checked entries.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import math
import re
import tarfile
import tempfile
import threading
from collections.abc import Generator, Iterator, Sequence
from pathlib import Path
from types import TracebackType
from typing import BinaryIO, Self

from .http import Framing, iter_body
from .refusal import Refusal

RULE = "build"
#: The name of the daemon's Dockerfile in the new tar.
DOCKERFILE = ".modgudr.Dockerfile"
#: The root's ignore file. The client's is left out: the CLI has applied it.
DOCKERIGNORE = ".dockerignore"
#: What the new tar's `.dockerignore` holds: the daemon then keeps both files out of `COPY . .`.
IGNORED = f"{DOCKERFILE}\n{DOCKERIGNORE}\n".encode()
#: The most that `tarfile` may read for one entry, with all its extended headers.
MAX_HEADERS = 64 * 1024
#: The most entries that a build context may hold.
MAX_ENTRIES = 100_000
#: The largest Dockerfile.
MAX_DOCKERFILE = 1024**2
NOT_A_TAR = "modgudr: the build context is not an uncompressed tar"

#: Zero bytes after the received ones: with `-f -` the CLI ends the tar right after the last file's
#: last byte, and `tarfile` needs the padding and the end blocks.
_PADDING = 10_240
#: How much is copied or looked at between two looks at the stop flag.
_PIECE = 1024**2
_BLOCK = 512
_PLAIN = (tarfile.REGTYPE, tarfile.AREGTYPE)
_KINDS = {
    tarfile.CHRTYPE: "a character device",
    tarfile.BLKTYPE: "a block device",
    tarfile.FIFOTYPE: "a FIFO",
    tarfile.CONTTYPE: "a contiguous file",
}
_ONLY = "a build context holds only files, folders and symbolic links"
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
#: Sorts a path's parts before any longer name: a control character, which no path holds.
_SEPARATOR = "\x00"


class _GuardError(Exception):
    """`tarfile` read in a way that `_Guard` does not allow."""


class _Stopped(Exception):
    """The request that the thread works for was cancelled."""


class _Guard:
    """What `tarfile` reads the received file through: forward only, and at most `MAX_HEADERS`
    bytes for one entry. The file itself is used at the guard's own position, so the reader of the
    entries may copy from it in between."""

    def __init__(self, file: BinaryIO) -> None:
        self._file = file
        self._position = 0
        #: What was read for the current entry.
        self._count = 0

    def reset(self) -> None:
        """Start the count of the next entry."""
        self._count = 0

    def read(self, size: int) -> bytes:
        if size < 0:
            raise _GuardError("a read of a negative length")
        if self._count + size > MAX_HEADERS:
            raise _GuardError(f"an entry has more than {MAX_HEADERS} bytes of headers")
        self._count += size
        self._file.seek(self._position)
        data = self._file.read(size)
        self._position += len(data)
        return data

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence != 0:
            raise _GuardError("a seek from another place than the start")
        if offset < self._position:
            raise _GuardError("a seek backwards")
        self._position = offset
        return offset

    def tell(self) -> int:
        return self._position

    def write(self, data: bytes) -> int:
        raise _GuardError("a write")

    def close(self) -> None:
        """The request closes the file."""


class BuildContext:
    """The two files of one build's context: the bytes received, and the new tar. The request owns
    them; a thread only borrows them, and the request waits for it before it closes them."""

    def __init__(self, folder: Path) -> None:
        """Create both files, without names, in `folder`. Raises Refusal (500)."""
        #: The size and SHA-256 of the bytes received, for the audit.
        self.size = 0
        self.sha256 = ""
        #: The size of the new tar, once `finish` has ended it.
        self._size = 0
        self._received = _new_file(folder)
        try:
            self._written = _new_file(folder)
        except BaseException:
            self._received.close()
            raise

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._received.close()
        self._written.close()

    @property
    def tar(self) -> BinaryIO:
        """The new tar, once `finish` has written its end."""
        return self._written

    async def receive(
        self, reader: asyncio.StreamReader, framing: Framing, limit: int, idle: float
    ) -> None:
        """Receive the body, at most `limit` bytes and with at most `idle` seconds for each read.

        Raises Refusal: 413 over the limit, 408 for a read that takes too long, 500 for a file that
        cannot be written. Raises HttpError and IncompleteReadError as `iter_body` does.
        """
        too_large = Refusal(
            413,
            RULE,
            f"modgudr: the build context is larger than {limit} bytes; "
            "add large folders to .dockerignore",
        )
        if isinstance(framing, int) and framing > limit:
            raise too_large
        digest = hashlib.sha256()
        size = 0
        body = iter_body(reader, framing)
        while True:
            try:
                async with asyncio.timeout(idle):
                    data = await anext(body)
            except StopAsyncIteration:
                break
            except TimeoutError:
                message = f"no part of the build context arrived for {idle:g} seconds"
                raise Refusal(408, RULE, f"modgudr: {message}") from None
            size += len(data)
            if size > limit:
                raise too_large
            digest.update(data)
            self._store(data)
        self._store(bytes(_PADDING))
        try:
            self._received.flush()
        except OSError as exc:
            raise _unstorable(exc) from exc
        self.size = size
        self.sha256 = digest.hexdigest()

    def _store(self, data: bytes) -> None:
        try:
            self._received.write(data)
        except OSError as exc:
            raise _unstorable(exc) from exc

    async def read(self, dockerfile: str) -> bytes:
        """Check the received tar and write its entries into the new one, in a thread. Returns the
        bytes of the Dockerfile at the path `dockerfile`.

        A cancelled request stops the thread and waits until it has ended, also when it is
        cancelled again meanwhile. Raises Refusal.
        """
        stop = threading.Event()
        work = asyncio.get_running_loop().run_in_executor(
            None, _read, self._received, self.size, self._written, dockerfile, stop
        )
        try:
            return await asyncio.shield(work)
        except asyncio.CancelledError:
            stop.set()
            await _ended(work)
            raise
        except OSError as exc:
            raise _unstorable(exc) from exc

    def finish(self, text: bytes) -> int:
        """Add the daemon's Dockerfile and the `.dockerignore` that keeps it out of `COPY`, and end
        the new tar. Returns its size; `tar` is then at its start. Raises Refusal (500)."""
        try:
            for name, data in ((DOCKERFILE, text), (DOCKERIGNORE, IGNORED)):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                self._written.write(_header(info))
                self._written.write(data + _padding(len(data)))
            self._written.write(bytes(2 * _BLOCK))
            self._written.flush()
            size = self._written.tell()
            self._written.seek(0)
        except OSError as exc:
            raise _unstorable(exc) from exc
        self._size = size
        return size

    def pieces(self) -> Iterator[bytes]:
        """The new tar that `finish` ended, from its start, in pieces of at most 1 MiB. The file was
        just written, so a piece comes from the page cache and is read without a thread. Raises
        Refusal (500)."""
        left = self._size
        while left:
            try:
                data = self._written.read(min(left, _PIECE))
            except OSError as exc:
                raise _unstorable(exc) from exc
            if not data:
                raise _unstorable(OSError("the new tar is shorter than its size"))
            left -= len(data)
            yield data


def _new_file(folder: Path) -> BinaryIO:
    """A file without a name in `folder`, which the caller closes. Raises Refusal (500)."""
    try:
        return tempfile.TemporaryFile(dir=folder)
    except OSError as exc:
        raise _unstorable(exc) from exc


def _unstorable(exc: OSError) -> Refusal:
    reason = exc.strerror or str(exc)
    return Refusal(500, RULE, f"modgudr: the broker cannot store the build context: {reason}")


async def _ended(work: asyncio.Future[bytes]) -> None:
    """Wait until the thread of `work` has ended, however often the task is cancelled meanwhile."""
    while not work.done():
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.wait((work,))
    if not work.cancelled():
        # Its result is not wanted; this keeps it out of the log as never retrieved.
        work.exception()


# --- the thread ----------------------------------------------------------------------------------


def _read(
    received: BinaryIO, size: int, written: BinaryIO, dockerfile: str, stop: threading.Event
) -> bytes:
    """The thread's work: read and check the received tar of `size` bytes, write the accepted
    entries to `written`, and return the Dockerfile's bytes. Raises Refusal and OSError, and
    _Stopped when `stop` is set."""
    guard = _Guard(received)
    with _unreadable():
        tar = _open(guard)
    kept: list[tarfile.TarInfo] = []
    paths: list[tuple[str, tarfile.TarInfo]] = []
    found: tarfile.TarInfo | None = None
    count = 0
    while True:
        if stop.is_set():
            raise _Stopped
        info = _next(tar, guard)
        if info is None:
            break
        count += 1
        if count > MAX_ENTRIES:
            message = f"the build context has more than {MAX_ENTRIES} entries"
            raise Refusal(403, RULE, f"modgudr: {message}")
        _check_entry(tar, info, size)
        if info.name == "." and info.isdir():
            continue
        paths.append((info.name.replace("/", _SEPARATOR), info))
        if info.name == dockerfile:
            found = _check_dockerfile(info)
        elif info.name == DOCKERIGNORE:
            if info.type not in _PLAIN:
                raise Refusal(403, RULE, f"modgudr: {DOCKERIGNORE} is not a plain file")
        else:
            kept.append(info)
    _check_end(received, tar.offset, size, stop)
    _check_paths(paths)
    if found is None:
        raise Refusal(400, RULE, f"modgudr: the build context has no Dockerfile {dockerfile}")
    text = _content(received, found)
    for info in kept:
        if stop.is_set():
            raise _Stopped
        _write_entry(received, info, written, stop)
    return text


@contextlib.contextmanager
def _unreadable() -> Generator[None]:
    """Make a refusal of what `tarfile` raises for bytes that it cannot read as a tar. Only calls of
    `tarfile` go in here."""
    try:
        yield
    except _GuardError as exc:
        raise Refusal(400, RULE, f"{NOT_A_TAR}: {exc}") from exc
    except OSError:
        # The file, not its content: the caller makes it a 500.
        raise
    except Exception as exc:
        # Any error of `tarfile`; ValueError, IndexError and RecursionError among them.
        raise Refusal(400, RULE, NOT_A_TAR) from exc


def _open(guard: _Guard) -> tarfile.TarFile:
    """The reader of the received tar. It holds nothing to close: the file is the request's."""
    return tarfile.open(fileobj=guard, mode="r:", encoding="utf-8", errors="surrogateescape")


def _next(tar: tarfile.TarFile, guard: _Guard) -> tarfile.TarInfo | None:
    guard.reset()
    with _unreadable():
        info = tar.next()
    if info is not None:
        # `tarfile` keeps every entry, and with it its extended headers.
        info.pax_headers = {}
    return info


def _check_entry(tar: tarfile.TarFile, info: tarfile.TarInfo, size: int) -> None:
    """Refuse an entry that the new tar may not hold. Raises Refusal."""
    path = info.name
    if tar.pax_headers:
        raise Refusal(403, RULE, "modgudr: the build context has a global PAX header")
    if info.size < 0:
        raise Refusal(400, RULE, f"{NOT_A_TAR}: {_shown(path)} has a negative size")
    if info.issparse():
        raise Refusal(403, RULE, f"modgudr: {_shown(path)} is a sparse file; {_ONLY}")
    if info.type == tarfile.LNKTYPE:
        message = f"{_shown(path)} is a hard link; add it to .dockerignore or copy the file"
        raise Refusal(403, RULE, f"modgudr: {message}")
    if info.type not in (*_PLAIN, tarfile.DIRTYPE, tarfile.SYMTYPE):
        kind = _KINDS.get(info.type, f"an entry of the type {info.type!r}")
        raise Refusal(403, RULE, f"modgudr: {_shown(path)} is {kind}; {_ONLY}")
    if info.type in _PLAIN and info.offset_data + info.size > size:
        raise Refusal(400, RULE, f"{NOT_A_TAR}: {_shown(path)} ends after the received bytes")
    if not math.isfinite(info.mtime):
        raise Refusal(400, RULE, f"{NOT_A_TAR}: {_shown(path)} has no valid time")
    if path == "." and info.isdir():
        return
    problem = _path_problem(path)
    if problem is not None:
        raise Refusal(403, RULE, f"modgudr: the path {path!r} in the build context {problem}")
    if path == DOCKERFILE:
        message = f"{DOCKERFILE} is in the build context; the broker uses this name"
        raise Refusal(403, RULE, f"modgudr: {message}")


def _path_problem(path: str) -> str | None:
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        return "is not UTF-8"
    if _CONTROL.search(path):
        return "holds a control character"
    if path.startswith("/"):
        return "is not relative"
    parts = path.split("/")
    if ".." in parts:
        return "holds .."
    if "" in parts or "." in parts:
        return "is not in its plain form"
    return None


def _shown(path: str) -> str:
    """The path for a message; it is checked only later."""
    return path if _path_problem(path) is None else repr(path)


def _check_dockerfile(info: tarfile.TarInfo) -> tarfile.TarInfo:
    if info.type not in _PLAIN:
        raise Refusal(403, RULE, f"modgudr: the Dockerfile {info.name} is not a plain file")
    if info.size > MAX_DOCKERFILE:
        message = f"the Dockerfile {info.name} is larger than {MAX_DOCKERFILE} bytes"
        raise Refusal(403, RULE, f"modgudr: {message}")
    return info


def _check_end(received: BinaryIO, offset: int, size: int, stop: threading.Event) -> None:
    """Refuse bytes other than zeros after the last entry: `tarfile` reads a bad header there as the
    end."""
    received.seek(offset)
    left = max(size - offset, 0)
    while left:
        if stop.is_set():
            raise _Stopped
        data = received.read(min(left, _PIECE))
        if not data:
            raise OSError("the received file is shorter than the build context")
        if data.strip(b"\x00"):
            message = "bytes other than zeros follow the last entry"
            raise Refusal(400, RULE, f"{NOT_A_TAR}: {message}")
        left -= len(data)


def _check_paths(paths: Sequence[tuple[str, tarfile.TarInfo]]) -> None:
    """Refuse a path that is given twice, or that is below a symbolic link or a file. Sorted by
    their parts, the entries below a path come right after it."""
    previous: tuple[str, tarfile.TarInfo] | None = None
    for key, info in sorted(paths, key=lambda pair: pair[0]):
        if previous is not None:
            above_key, above = previous
            if key == above_key:
                message = f"{info.name} is given twice in the build context"
                raise Refusal(403, RULE, f"modgudr: {message}")
            if not above.isdir() and key.startswith(above_key + _SEPARATOR):
                kind = "symbolic link" if above.issym() else "file"
                message = f"{info.name} is below the {kind} {above.name} in the build context"
                raise Refusal(403, RULE, f"modgudr: {message}")
        previous = key, info


def _content(received: BinaryIO, info: tarfile.TarInfo) -> bytes:
    received.seek(info.offset_data)
    data = received.read(info.size)
    if len(data) != info.size:
        raise OSError("the received file is shorter than the build context")
    return data


def _write_entry(
    received: BinaryIO, info: tarfile.TarInfo, written: BinaryIO, stop: threading.Event
) -> None:
    """Write an accepted entry, with its mode and time, owned by 0:0 without names."""
    plain = info.type in _PLAIN
    out = tarfile.TarInfo(info.name)
    out.type = tarfile.REGTYPE if plain else info.type
    out.mode = info.mode
    out.mtime = info.mtime
    out.uid = out.gid = 0
    out.uname = out.gname = ""
    if info.issym():
        out.linkname = info.linkname
    if plain:
        out.size = info.size
    written.write(_header(out))
    if not plain:
        return
    received.seek(info.offset_data)
    left = info.size
    while left:
        if stop.is_set():
            raise _Stopped
        data = received.read(min(left, _PIECE))
        if not data:
            raise OSError("the received file is shorter than the build context")
        written.write(data)
        left -= len(data)
    written.write(_padding(info.size))


def _header(info: tarfile.TarInfo) -> bytes:
    return info.tobuf(tarfile.PAX_FORMAT, "utf-8", "surrogateescape")


def _padding(size: int) -> bytes:
    return bytes(-size % _BLOCK)
