"""A build's context: the body in a file, the client's tar read behind the guard, and the new tar.

The bad tars are made here, byte by byte where `tarfile` will not write them.
"""

from __future__ import annotations

import asyncio
import errno
import gzip
import hashlib
import io
import os
import tarfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, cast

import pytest

from modgudr.broker.docker import context
from modgudr.broker.docker.context import (
    DOCKERFILE,
    IGNORED,
    MAX_DOCKERFILE,
    MAX_ENTRIES,
    BuildContext,
)
from modgudr.broker.docker.http import encode_chunk
from modgudr.broker.docker.refusal import Refusal

LIMIT = 512 * 1024**2
IDLE = 30.0
#: The text of the client's Dockerfile, and what the test writes as the daemon's.
TEXT = b"FROM alpine:3.22\n"
NEW_TEXT = b"FROM " + b"a" * 64 + b"\n"
#: A size of -512, as a base-256 number.
MINUS_512 = b"\xff" + (256**11 - 512).to_bytes(11, "big")
#: The end of a tar: two zero blocks.
END = bytes(1024)
#: The time of every entry that a test makes.
T = 1_700_000_000


# --- making tars ---------------------------------------------------------------------------------


def block(
    name: str | bytes,
    kind: bytes = tarfile.REGTYPE,
    *,
    size: int | bytes = 0,
    mode: int = 0o644,
    mtime: int = T,
    link: str = "",
    fields: dict[int, bytes] | None = None,
) -> bytes:
    """One ustar header block, with its checksum."""
    raw = name.encode() if isinstance(name, str) else name
    buf = bytearray(512)
    buf[0 : len(raw)] = raw
    buf[100:108] = b"%07o\0" % mode
    buf[108:116] = b"%07o\0" % 501
    buf[116:124] = b"%07o\0" % 20
    buf[124:136] = size if isinstance(size, bytes) else b"%011o\0" % size
    buf[136:148] = b"%011o\0" % mtime
    buf[156:157] = kind
    buf[157 : 157 + len(link)] = link.encode()
    buf[257:265] = b"ustar\x0000"
    buf[265:270] = b"erik\0"
    buf[297:302] = b"staff"
    for offset, data in (fields or {}).items():
        buf[offset : offset + len(data)] = data
    buf[148:156] = b" " * 8
    buf[148:156] = b"%06o\0 " % sum(buf)
    return bytes(buf)


def padded(data: bytes) -> bytes:
    return data + bytes(-len(data) % 512)


def file(name: str | bytes, data: bytes = b"", *, mode: int = 0o644, mtime: int = T) -> bytes:
    return block(name, size=len(data), mode=mode, mtime=mtime) + padded(data)


def folder(name: str, *, mtime: int = T) -> bytes:
    return block(name, tarfile.DIRTYPE, mode=0o755, mtime=mtime)


def symlink(name: str, target: str) -> bytes:
    return block(name, tarfile.SYMTYPE, mode=0o777, link=target)


def records(pairs: dict[str, str]) -> bytes:
    """PAX records: each starts with its own length."""
    out = b""
    for key, value in pairs.items():
        body = f" {key}={value}\n".encode()
        length = len(body) + 1
        while len(str(length)) + len(body) != length:
            length += 1
        out += str(length).encode() + body
    return out


def pax(pairs: dict[str, str], kind: bytes = tarfile.XHDTYPE) -> bytes:
    payload = records(pairs)
    return block("././@PaxHeader", kind, size=len(payload)) + padded(payload)


def long_name(name: str) -> bytes:
    payload = name.encode() + b"\0"
    return block("././@LongLink", tarfile.GNUTYPE_LONGNAME, size=len(payload)) + padded(payload)


def tar(*entries: bytes, dockerfile: bool = True) -> bytes:
    """A context as the CLI sends it: the entries, the Dockerfile, and the end."""
    return b"".join(entries) + (file("Dockerfile", TEXT) if dockerfile else b"") + END


# --- running it ----------------------------------------------------------------------------------


def stream(data: bytes, *, eof: bool = True) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    if eof:
        reader.feed_eof()
    return reader


@dataclass(frozen=True)
class Entry:
    name: str
    type: bytes
    mode: int
    mtime: float
    data: bytes = b""
    link: str = ""


@dataclass(frozen=True)
class Done:
    #: What `read` returned.
    dockerfile: bytes
    #: The bytes of the new tar.
    written: bytes


async def run(data: bytes, folder: Path, dockerfile: str = "Dockerfile") -> Done:
    with BuildContext(folder) as build:
        await build.receive(stream(data), len(data), LIMIT, IDLE)
        text = await build.read(dockerfile)
        size = build.finish(NEW_TEXT)
        written = build.tar.read()
    assert len(written) == size
    return Done(text, written)


async def refused(data: bytes, folder: Path, dockerfile: str = "Dockerfile") -> Refusal:
    with pytest.raises(Refusal) as caught:
        await run(data, folder, dockerfile)
    assert caught.value.rule == "build"
    assert str(caught.value).startswith("modgudr: ")
    return caught.value


def entries(written: bytes) -> list[Entry]:
    """The new tar's entries. Each is owned by 0:0 without names and has no extended attributes."""
    found: list[Entry] = []
    with tarfile.open(fileobj=io.BytesIO(written), mode="r:") as new:
        for info in new:
            assert (info.uid, info.gid, info.uname, info.gname) == (0, 0, "", "")
            assert set(info.pax_headers) <= {"path", "linkpath", "mtime"}
            content = new.extractfile(info) if info.isreg() else None
            data = content.read() if content is not None else b""
            found.append(Entry(info.name, info.type, info.mode, info.mtime, data, info.linkname))
    return found


#: What `finish` adds to every new tar.
LAST = [
    Entry(DOCKERFILE, tarfile.REGTYPE, 0o644, 0, NEW_TEXT),
    Entry(".dockerignore", tarfile.REGTYPE, 0o644, 0, IGNORED),
]


def plain(name: str, data: bytes = b"", mode: int = 0o644) -> Entry:
    return Entry(name, tarfile.REGTYPE, mode, T, data)


def directory(name: str) -> Entry:
    return Entry(name, tarfile.DIRTYPE, 0o755, T)


# --- the new tar ---------------------------------------------------------------------------------


async def test_a_context_becomes_the_new_tar(tmp_path: Path) -> None:
    data = tar(
        folder("src"),
        file("src/a.txt", b"a" * 1000, mode=0o600),
        file("src/run.sh", b"#!/bin/sh\n", mode=0o755),
        symlink("current", "src/a.txt"),
        file(".dockerignore", b"node_modules\n"),
        file("empty"),
    )
    done = await run(data, tmp_path)
    assert done.dockerfile == TEXT
    assert entries(done.written) == [
        directory("src"),
        plain("src/a.txt", b"a" * 1000, 0o600),
        plain("src/run.sh", b"#!/bin/sh\n", 0o755),
        Entry("current", tarfile.SYMTYPE, 0o777, T, link="src/a.txt"),
        plain("empty"),
        *LAST,
    ]


ACCEPTED_CASES = [
    ("the-root-folder-is-left-out", tar(folder(".")), []),
    ("the-root-folder-with-a-slash", tar(folder("./")), []),
    ("a-folder-with-a-slash", tar(folder("src/")), [directory("src")]),
    ("an-old-style-file", tar(block("a", tarfile.AREGTYPE)), [plain("a")]),
    (
        "a-non-ascii-name-in-pax",
        tar(pax({"path": "café/ü.txt"}), file("cafe/u.txt", b"x")),
        [plain("café/ü.txt", b"x")],
    ),
    (
        "a-long-name-in-pax",
        tar(pax({"path": "d/" + "n" * 200}), file("d/n", b"x")),
        [plain("d/" + "n" * 200, b"x")],
    ),
    (
        "a-gnu-long-name",
        tar(long_name("g/" + "n" * 200), file("g/n", b"x")),
        [plain("g/" + "n" * 200, b"x")],
    ),
    (
        "extended-attributes-are-dropped",
        tar(pax({"SCHILY.xattr.user.tag": "x", "LIBARCHIVE.xattr.user.y": "eQ=="}), file("a")),
        [plain("a")],
    ),
    (
        "a-time-from-pax",
        tar(pax({"mtime": "1700000000.5"}), file("a")),
        [Entry("a", tarfile.REGTYPE, 0o644, 1_700_000_000.5)],
    ),
    (
        "a-size-from-pax",
        tar(pax({"size": "3"}), block("a", size=0) + padded(b"abc")),
        [plain("a", b"abc")],
    ),
    (
        "a-dockerfile-in-a-folder-is-another-file",
        tar(folder("d"), file("d/Dockerfile", b"x")),
        [directory("d"), plain("d/Dockerfile", b"x")],
    ),
    (
        "a-dockerignore-in-a-folder-is-kept",
        tar(folder("d"), file("d/.dockerignore", b"x")),
        [directory("d"), plain("d/.dockerignore", b"x")],
    ),
    (
        "a-modgudr-dockerfile-in-a-folder-is-kept",
        tar(folder("d"), file(f"d/{DOCKERFILE}")),
        [directory("d"), plain(f"d/{DOCKERFILE}")],
    ),
    ("a-folder-after-its-content", tar(file("d/a"), folder("d")), [plain("d/a"), directory("d")]),
    (
        "a-link-may-point-anywhere",
        tar(symlink("up", "../../etc/passwd")),
        [Entry("up", tarfile.SYMTYPE, 0o777, T, link="../../etc/passwd")],
    ),
    ("only-zeros-after-the-end", tar() + bytes(4096), []),
    (
        "names-that-sort-around-a-file",
        tar(file("a"), file("a.b"), file("a-b"), folder("a0"), file("a0/x")),
        [plain("a"), plain("a.b"), plain("a-b"), directory("a0"), plain("a0/x")],
    ),
]


@pytest.mark.parametrize(
    ("data", "expected"), [c[1:] for c in ACCEPTED_CASES], ids=[c[0] for c in ACCEPTED_CASES]
)
async def test_an_entry_is_accepted(tmp_path: Path, data: bytes, expected: list[Entry]) -> None:
    assert entries((await run(data, tmp_path)).written) == [*expected, *LAST]


async def test_a_tar_that_ends_after_the_last_files_last_byte(tmp_path: Path) -> None:
    # What the CLI sends with `-f -`: no padding and no end blocks.
    data = file("a", b"x" * 700) + block("Dockerfile", size=len(TEXT), mode=0o600) + TEXT
    done = await run(data, tmp_path)
    assert done.dockerfile == TEXT
    assert entries(done.written) == [plain("a", b"x" * 700), *LAST]


async def test_the_same_entries_give_the_same_new_tar_apart_from_the_times(
    tmp_path: Path,
) -> None:
    def make(mtime: int) -> bytes:
        return tar(folder("d", mtime=mtime), file("d/a", b"abc", mtime=mtime))

    first = entries((await run(make(T), tmp_path)).written)
    second = entries((await run(make(T + 3600), tmp_path)).written)
    assert [e.mtime for e in first[:2]] == [T, T]
    assert [e.mtime for e in second[:2]] == [T + 3600, T + 3600]
    assert [timeless(e) for e in first] == [timeless(e) for e in second]


def timeless(entry: Entry) -> Entry:
    return Entry(entry.name, entry.type, entry.mode, 0, entry.data, entry.link)


async def test_the_dockerfile_is_given_to_the_reader(tmp_path: Path) -> None:
    data = tar(folder("ops"), file("ops/Build.df", b"FROM x\n"), dockerfile=False)
    done = await run(data, tmp_path, dockerfile="ops/Build.df")
    assert done.dockerfile == b"FROM x\n"
    assert entries(done.written) == [directory("ops"), *LAST]


async def test_a_dockerfile_of_1_mib_is_accepted(tmp_path: Path) -> None:
    text = b"#" * MAX_DOCKERFILE
    done = await run(file("Dockerfile", text) + END, tmp_path)
    assert done.dockerfile == text


# --- refused entries -----------------------------------------------------------------------------

HARD_LINK = "is a hard link; add it to .dockerignore or copy the file"


def sparse_pax() -> bytes:
    return tar(pax({"GNU.sparse.map": "0,1", "GNU.sparse.realsize": "1"}), file("s", b"x"))


REFUSED_CASES = [
    # Types
    ("hard-link", tar(file("a"), block("b", tarfile.LNKTYPE, link="a")), 403, f"b {HARD_LINK}"),
    ("character-device", tar(block("tty", tarfile.CHRTYPE)), 403, "tty is a character device"),
    ("block-device", tar(block("disk", tarfile.BLKTYPE)), 403, "disk is a block device"),
    ("fifo", tar(block("pipe", tarfile.FIFOTYPE)), 403, "pipe is a FIFO"),
    ("contiguous-file", tar(block("c", tarfile.CONTTYPE)), 403, "c is a contiguous file"),
    ("unknown-type", tar(block("u", b"Z")), 403, "u is an entry of the type b'Z'"),
    ("sparse-file-from-pax", sparse_pax(), 403, "s is a sparse file"),
    ("gnu-sparse-file", tar(block("s", tarfile.GNUTYPE_SPARSE, size=0)), 403, "s is a sparse file"),
    (
        "global-pax-header",
        tar(pax({"comment": "x"}, tarfile.XGLTYPE), file("a")),
        403,
        "a global PAX header",
    ),
    # Sizes
    (
        "data-past-the-end",
        file("Dockerfile", TEXT) + block("a", size=5000) + b"abc",
        400,
        "a ends after the received bytes",
    ),
    # Paths
    (
        "absolute-path",
        tar(file("/etc/passwd")),
        403,
        "'/etc/passwd' in the build context is not relative",
    ),
    ("dot-dot", tar(file("a/../../b")), 403, "'a/../../b' in the build context holds .."),
    ("dot-dot-alone", tar(folder("..")), 403, "holds .."),
    ("not-utf-8", tar(file(b"caf\xe9")), 403, "is not UTF-8"),
    ("control-character", tar(file("a\x1bb")), 403, "holds a control character"),
    ("newline", tar(pax({"path": "a\nb"}), file("a")), 403, "holds a control character"),
    ("a-dot-part", tar(file("./a")), 403, "is not in its plain form"),
    ("an-empty-part", tar(file("a//b")), 403, "is not in its plain form"),
    ("a-file-with-a-slash", tar(file("a/")), 403, "is not in its plain form"),
    ("given-twice", tar(file("a"), file("a")), 403, "a is given twice"),
    ("a-folder-and-a-file-of-one-name", tar(folder("a"), file("a")), 403, "a is given twice"),
    (
        "below-a-symbolic-link",
        tar(symlink("l", "/etc"), file("l/passwd")),
        403,
        "l/passwd is below the symbolic link l",
    ),
    (
        "below-a-symbolic-link-given-first",
        tar(file("l/passwd"), symlink("l", "/etc")),
        403,
        "l/passwd is below the symbolic link l",
    ),
    (
        "deep-below-a-file",
        tar(file("a"), folder("a/b"), file("a/b/c")),
        403,
        "a/b is below the file a",
    ),
    (
        "the-root-as-a-file",
        tar(file(".")),
        403,
        "'.' in the build context is not in its plain form",
    ),
    # The broker's names
    ("the-brokers-dockerfile", tar(file(DOCKERFILE)), 403, f"{DOCKERFILE} is in the build context"),
    (
        "dockerignore-as-a-folder",
        tar(folder(".dockerignore")),
        403,
        ".dockerignore is not a plain file",
    ),
    (
        "dockerignore-as-a-link",
        tar(symlink(".dockerignore", "x")),
        403,
        ".dockerignore is not a plain file",
    ),
    (
        "dockerfile-as-a-link",
        tar(file("real", TEXT), symlink("Dockerfile", "real"), dockerfile=False),
        403,
        "the Dockerfile Dockerfile is not a plain file",
    ),
    (
        "dockerfile-as-a-folder",
        tar(folder("Dockerfile"), dockerfile=False),
        403,
        "the Dockerfile Dockerfile is not a plain file",
    ),
    ("dockerfile-given-twice", tar(file("Dockerfile", TEXT)), 403, "Dockerfile is given twice"),
    (
        "below-a-link-to-a-folder",
        tar(symlink("d", "x"), file("d/a")),
        403,
        "d/a is below the symbolic link d",
    ),
    (
        "no-dockerfile",
        tar(file("a"), dockerfile=False),
        400,
        "the build context has no Dockerfile Dockerfile",
    ),
    (
        "dockerfile-over-1-mib",
        file("Dockerfile", b"#" * (MAX_DOCKERFILE + 1)) + END,
        403,
        f"larger than {MAX_DOCKERFILE} bytes",
    ),
    # The end
    (
        "bytes-after-the-end",
        tar() + b"junk" + bytes(508),
        400,
        "bytes other than zeros follow the last entry",
    ),
    (
        "a-bad-header-between-two-good-entries",
        file("Dockerfile", TEXT) + block("b")[:-1] + b"\1" + file("c") + END,
        400,
        "follow the last entry",
    ),
    (
        "a-header-cut-short",
        file("Dockerfile", TEXT) + block("b")[:300],
        400,
        "follow the last entry",
    ),
    ("not-a-tar", b"just text\n" * 100, 400, "not an uncompressed tar"),
    ("an-empty-body", b"", 400, "the build context has no Dockerfile"),
]


@pytest.mark.parametrize(
    ("data", "status", "text"), [c[1:] for c in REFUSED_CASES], ids=[c[0] for c in REFUSED_CASES]
)
async def test_an_entry_is_refused(tmp_path: Path, data: bytes, status: int, text: str) -> None:
    refusal = await refused(data, tmp_path)
    assert refusal.status == status
    assert text in str(refusal)


async def test_a_dockerfile_elsewhere_that_is_missing_is_named(tmp_path: Path) -> None:
    refusal = await refused(tar(), tmp_path, dockerfile="ops/Build.df")
    assert str(refusal) == "modgudr: the build context has no Dockerfile ops/Build.df"


async def test_more_than_100_000_entries_are_refused(tmp_path: Path) -> None:
    names = [f"{index:06d}" for index in range(MAX_ENTRIES)]
    data = b"".join(block(name) for name in names) + file("Dockerfile", TEXT) + END
    refusal = await refused(data, tmp_path)
    assert (refusal.status, str(refusal)) == (
        403,
        f"modgudr: the build context has more than {MAX_ENTRIES} entries",
    )


async def test_the_entries_are_counted_in_all(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(context, "MAX_ENTRIES", 4)
    # The root folder and the Dockerfile count too.
    entries_at_the_limit = [folder("."), file("a"), file(".dockerignore")]
    done = await run(tar(*entries_at_the_limit), tmp_path)
    assert entries(done.written) == [plain("a"), *LAST]
    refusal = await refused(tar(*entries_at_the_limit, file("b")), tmp_path)
    assert str(refusal) == "modgudr: the build context has more than 4 entries"


# --- tars made to hurt the reader ----------------------------------------------------------------


def sparse_blocks(size: int) -> bytes:
    """An old GNU sparse file whose extension blocks, each saying another follows, fill `size`."""
    head = block("s", tarfile.GNUTYPE_SPARSE, fields={482: b"\1", 483: b"%011o\0" % 1})
    extension = bytes(504) + b"\1" + bytes(7)
    return head + extension * (size // 512) + END


HOSTILE_CASES = [
    ("negative-size-of-a-file", file("Dockerfile", TEXT) + block("a", size=MINUS_512) + END),
    (
        "negative-size-of-a-pax-header",
        block("././@PaxHeader", tarfile.XHDTYPE, size=MINUS_512) + file("a") + END,
    ),
    (
        "negative-size-of-a-gnu-long-name",
        block("././@LongLink", tarfile.GNUTYPE_LONGNAME, size=MINUS_512) + file("a") + END,
    ),
    ("negative-size-from-pax", tar(pax({"size": "-512"}), file("a"))),
    ("a-size-past-the-end", file("Dockerfile", TEXT) + block("a", size=10**9) + END),
    ("a-pax-header-of-1-mb", tar(pax({"comment": "x" * 1_000_000}), file("a"))),
    ("5000-pax-headers-in-a-row", tar(pax({"comment": "x"}) * 5000, file("a"))),
    ("a-gnu-sparse-file-with-20-mb-of-sparse-blocks", sparse_blocks(20 * 1024**2)),
    ("a-gzip-file", gzip.compress(tar(file("a", b"x" * 10_000)))),
]


@pytest.mark.parametrize("data", [c[1] for c in HOSTILE_CASES], ids=[c[0] for c in HOSTILE_CASES])
async def test_a_hostile_tar_is_refused_within_a_second(tmp_path: Path, data: bytes) -> None:
    with BuildContext(tmp_path) as build:
        await build.receive(stream(data), len(data), LIMIT, IDLE)
        started = time.monotonic()
        with pytest.raises(Refusal) as caught:
            await build.read("Dockerfile")
        assert time.monotonic() - started < 1
    assert caught.value.status == 400
    assert str(caught.value).startswith("modgudr: the build context is not an uncompressed tar")


async def test_no_entry_that_tarfile_keeps_has_its_pax_headers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    opened: list[tarfile.TarFile] = []
    real = context._open

    def watched(guard: context._Guard) -> tarfile.TarFile:
        opened.append(real(guard))
        return opened[-1]

    monkeypatch.setattr(context, "_open", watched)
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:", format=tarfile.PAX_FORMAT) as made:
        index = 0
        while out.tell() < 128 * 1024**2:
            info = tarfile.TarInfo(f"f{index}")
            info.pax_headers = {"comment": "x" * 50_000}
            made.addfile(info, io.BytesIO())
            index += 1
        dockerfile = tarfile.TarInfo("Dockerfile")
        dockerfile.size = len(TEXT)
        made.addfile(dockerfile, io.BytesIO(TEXT))
    done = await run(out.getvalue(), tmp_path)
    assert len(entries(done.written)) == index + len(LAST)
    (reader,) = opened
    assert len(reader.members) == index + 1
    assert not any(member.pax_headers for member in reader.members)


# --- the body ------------------------------------------------------------------------------------


async def test_the_size_and_hash_are_of_the_bytes_received(tmp_path: Path) -> None:
    data = tar(file("a", b"x" * 100_000))
    body = b"".join(encode_chunk(data[i : i + 1000]) for i in range(0, len(data), 1000))
    with BuildContext(tmp_path) as build:
        await build.receive(stream(body + encode_chunk(b"")), "chunked", LIMIT, IDLE)
        assert (build.size, build.sha256) == (len(data), hashlib.sha256(data).hexdigest())
        assert await build.read("Dockerfile") == TEXT


async def test_a_chunked_body_one_byte_over_the_limit_is_413(tmp_path: Path) -> None:
    body = encode_chunk(b"x" * 600) + encode_chunk(b"x" * 401) + encode_chunk(b"")
    with BuildContext(tmp_path) as build, pytest.raises(Refusal) as caught:
        await build.receive(stream(body), "chunked", 1000, IDLE)
    assert (caught.value.status, str(caught.value)) == (
        413,
        "modgudr: the build context is larger than 1000 bytes; add large folders to .dockerignore",
    )
    at_limit = encode_chunk(b"x" * 600) + encode_chunk(b"x" * 400) + encode_chunk(b"")
    with BuildContext(tmp_path) as build:
        await build.receive(stream(at_limit), "chunked", 1000, IDLE)
        assert build.size == 1000


async def test_a_length_over_the_limit_is_413_before_anything_is_read(tmp_path: Path) -> None:
    reader = stream(b"x" * 1001)
    with BuildContext(tmp_path) as build, pytest.raises(Refusal) as caught:
        await build.receive(reader, 1001, 1000, IDLE)
    assert caught.value.status == 413
    assert await reader.read() == b"x" * 1001


async def test_a_client_that_stops_sending_gets_408(tmp_path: Path) -> None:
    async with asyncio.timeout(10):
        with BuildContext(tmp_path) as build, pytest.raises(Refusal) as caught:
            await build.receive(stream(b"x" * 100, eof=False), 1000, LIMIT, 0.05)
    assert caught.value.status == 408
    assert "no part of the build context arrived" in str(caught.value)


# --- the files -----------------------------------------------------------------------------------


class Watched:
    """A file of the context that tells when it was closed, and that can fail or stop the thread."""

    def __init__(self, inner: BinaryIO, log: list[tuple[str, str]], name: str) -> None:
        self.inner = inner
        self.log = log
        self.name = name
        self.data: list[bytes] = []
        #: Raised by every write.
        self.fail: OSError | None = None
        #: The next write waits for `go`; `waiting` says that it does.
        self.pause = False
        self.waiting = threading.Event()
        self.go = threading.Event()

    @property
    def closed(self) -> bool:
        return self.inner.closed

    def _note(self, op: str) -> None:
        self.log.append((op, threading.current_thread().name))

    def write(self, data: bytes) -> int:
        self._note("write")
        if self.fail is not None:
            raise self.fail
        if self.pause:
            self.pause = False
            self.waiting.set()
            assert self.go.wait(30)
        self.data.append(bytes(data))
        return self.inner.write(data)

    def read(self, size: int = -1) -> bytes:
        self._note("read")
        return self.inner.read(size)

    def seek(self, offset: int, whence: int = 0) -> int:
        return self.inner.seek(offset, whence)

    def tell(self) -> int:
        return self.inner.tell()

    def flush(self) -> None:
        self.inner.flush()

    def close(self) -> None:
        self._note(f"close {self.name}")
        self.inner.close()


@dataclass
class Files:
    """The files of the contexts that a test makes, in the order they are made."""

    made: list[Watched]
    #: Whether the first write of each new tar waits for the test.
    hold_written: bool = False


@pytest.fixture
def files(monkeypatch: pytest.MonkeyPatch) -> Files:
    log: list[tuple[str, str]] = []
    found = Files([])
    real = context._new_file

    def new_file(folder: Path) -> BinaryIO:
        # A context makes the received file first, then the new tar.
        name = ("received", "written")[len(found.made) % 2]
        watched = Watched(real(folder), log, name)
        watched.pause = name == "written" and found.hold_written
        found.made.append(watched)
        return cast("BinaryIO", watched)

    monkeypatch.setattr(context, "_new_file", new_file)
    return found


async def test_a_full_disk_while_receiving_is_500(tmp_path: Path, files: Files) -> None:
    with BuildContext(tmp_path) as build:
        received, written = files.made
        received.fail = OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        with pytest.raises(Refusal) as caught:
            await build.receive(stream(b"x" * 100), 100, LIMIT, IDLE)
    assert (caught.value.status, str(caught.value)) == (
        500,
        "modgudr: the broker cannot store the build context: No space left on device",
    )
    assert received.closed and written.closed


async def test_a_full_disk_while_writing_the_new_tar_is_500(tmp_path: Path, files: Files) -> None:
    data = tar(file("a", b"x"))
    with BuildContext(tmp_path) as build:
        await build.receive(stream(data), len(data), LIMIT, IDLE)
        files.made[1].fail = OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        with pytest.raises(Refusal) as caught:
            await build.read("Dockerfile")
    assert caught.value.status == 500


async def test_a_cancelled_request_waits_for_the_thread_before_it_closes_the_files(
    tmp_path: Path, files: Files
) -> None:
    data = tar(file("first", b"1" * 2048), file("second", b"2"))
    files.hold_written = True

    async def request() -> None:
        with BuildContext(tmp_path) as build:
            await build.receive(stream(data), len(data), LIMIT, IDLE)
            await build.read("Dockerfile")

    task = asyncio.create_task(request())
    async with asyncio.timeout(30):
        while len(files.made) < 2:
            await asyncio.sleep(0.01)
    received, written = files.made
    assert await asyncio.to_thread(written.waiting.wait, 30)
    for _ in range(2):
        task.cancel()
        # The task stays: it waits for the thread, whose write is held.
        done, _pending = await asyncio.wait([task], timeout=0.2)
        assert not done
        assert not received.closed and not written.closed
    written.go.set()
    with pytest.raises(asyncio.CancelledError):
        async with asyncio.timeout(30):
            await task
    assert received.closed and written.closed
    # The thread finished the write it was held in, the first entry's header, and stopped.
    (header,) = written.data
    assert b"first" in header and b"second" not in header
    log = written.log
    main = threading.main_thread().name
    closes = [index for index, (op, _) in enumerate(log) if op.startswith("close")]
    in_thread = [index for index, (_, thread) in enumerate(log) if thread != main]
    assert len(closes) == 2 and in_thread and max(in_thread) < min(closes)
