"""The strict HTTP/1.1 subset that `docker.sock` speaks, in both directions.

A request outside the subset is refused, never repaired, and no byte of a request is passed on:
the proxy builds what the daemon gets from the parsed parts. The daemon and the proxy can
therefore not disagree on where a request ends or what it asks for.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator, Iterable, Sequence
from dataclasses import dataclass
from http import HTTPStatus
from typing import Literal
from urllib.parse import parse_qsl, quote, unquote_to_bytes, urlencode

MAX_HEAD = 16 * 1024
MAX_HEADERS = 100
#: The largest request body.
MAX_BODY = 1024**2
#: The most that is read at once from a body.
_PIECE = 64 * 1024

_REQUEST_LINE = re.compile(r"([A-Z]+) ([\x21-\x7e]+) HTTP/1\.([01])")
_STATUS_LINE = re.compile(r"HTTP/1\.[01] ([1-5][0-9]{2})(?: ([\t\x20-\x7e\x80-\xff]*))?")
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HEADER_VALUE = re.compile(r"[\t\x20-\x7e\x80-\xff]*")
_BAD_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
#: A decoded path: printable ASCII, so no NUL and no control character.
_PATH = re.compile(r"/[\x20-\x7e]*")
_LENGTH = re.compile(r"[0-9]{1,18}")
_CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,8}")

Headers = tuple[tuple[str, str], ...]
#: What asks for a raw stream in place of HTTP, and what grants it.
UPGRADE: Headers = (("Connection", "Upgrade"), ("Upgrade", "tcp"))
#: How a body ends: after this many bytes, with the last chunk, or when the connection closes.
Framing = int | Literal["chunked", "close"]


class HttpError(Exception):
    """A message outside the subset. `status` is the answer when it was a request."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def header_values(headers: Headers, name: str) -> list[str]:
    """Every value of the header `name` (lowercase)."""
    return [value for key, value in headers if key.lower() == name]


@dataclass(frozen=True)
class Request:
    method: str
    #: Percent-decoded once.
    path: str
    query: tuple[tuple[str, str], ...]
    http11: bool
    headers: Headers
    #: None when the request has no body.
    framing: Framing | None

    def _has_option(self, name: str) -> bool:
        """Whether a `Connection` header lists `name` (lowercase)."""
        options = ",".join(header_values(self.headers, "connection")).lower().split(",")
        return name in (option.strip() for option in options)

    @property
    def keep_alive(self) -> bool:
        return self.http11 and not self._has_option("close")

    @property
    def upgrades(self) -> bool:
        """Whether the client asks for a raw stream, with the headers of `UPGRADE`."""
        protocols = [value.lower() for value in header_values(self.headers, "upgrade")]
        return protocols == ["tcp"] and self._has_option("upgrade")

    @property
    def expects_continue(self) -> bool:
        """Whether the client waits for `100 Continue` before it sends the body."""
        waits = bool(header_values(self.headers, "expect"))
        return waits and self.http11 and self.framing is not None


@dataclass(frozen=True)
class Response:
    status: int
    reason: str
    headers: Headers
    framing: Framing


async def read_request(reader: asyncio.StreamReader) -> Request | None:
    """The next request's head, or None when the client closed. Raises HttpError."""
    lines = await _read_head(reader)
    if lines is None:
        return None
    match = _REQUEST_LINE.fullmatch(lines[0])
    if match is None:
        raise HttpError("malformed request line")
    headers = _parse_headers(lines[1:])
    if any(value.lower() != "100-continue" for value in header_values(headers, "expect")):
        raise HttpError("only Expect: 100-continue is supported")
    path, query = _parse_target(match[2])
    return Request(match[1], path, query, match[3] == "1", headers, _parse_framing(headers))


async def read_response(reader: asyncio.StreamReader, method: str) -> Response | None:
    """The head of the answer to a `method` request, or None when the daemon closed."""
    lines = await _read_head(reader)
    if lines is None:
        return None
    match = _STATUS_LINE.fullmatch(lines[0])
    if match is None:
        raise HttpError("malformed status line")
    status = int(match[1])
    headers = _parse_headers(lines[1:])
    framing = _parse_framing(headers)
    if method == "HEAD" or status < 200 or status in (204, 304):
        framing = 0
    return Response(status, match[2] or "", headers, "close" if framing is None else framing)


async def read_body(reader: asyncio.StreamReader, framing: Framing, limit: int) -> bytes:
    """The whole body. Raises HttpError (413) when it is larger than `limit` bytes."""
    too_large = HttpError(f"the body is larger than {limit} bytes", 413)
    if isinstance(framing, int) and framing > limit:
        raise too_large
    body = bytearray()
    async for data in iter_body(reader, framing):
        body += data
        if len(body) > limit:
            raise too_large
    return bytes(body)


async def iter_body(reader: asyncio.StreamReader, framing: Framing) -> AsyncIterator[bytes]:
    """The body's bytes as they arrive, without chunk framing.

    Raises HttpError, and IncompleteReadError when the body stops early.
    """
    if framing == "close":
        while data := await reader.read(_PIECE):
            yield data
    elif framing == "chunked":
        while size := await _read_chunk_size(reader):
            async for data in _read_exactly(reader, size):
                yield data
            if await reader.readexactly(2) != b"\r\n":
                raise HttpError("a chunk does not end where its size says")
        if await reader.readexactly(2) != b"\r\n":
            raise HttpError("trailers are not supported")
    else:
        async for data in _read_exactly(reader, framing):
            yield data


def encode_request(
    method: str,
    path: str,
    query: Iterable[tuple[str, str]] = (),
    headers: Iterable[tuple[str, str]] = (),
    body: bytes | None = None,
    *,
    upgrade: bool = False,
) -> bytes:
    """A request to the daemon, for a connection that carries only this one. `upgrade` asks for a
    raw stream."""
    length = None if body is None else len(body)
    head = encode_request_head(method, path, query, headers, length, upgrade=upgrade)
    return head + (body or b"")


def encode_request_head(
    method: str,
    path: str,
    query: Iterable[tuple[str, str]] = (),
    headers: Iterable[tuple[str, str]] = (),
    length: int | None = None,
    *,
    upgrade: bool = False,
) -> bytes:
    """The head of `encode_request`, for a body of `length` bytes that the caller sends after it.
    None: the request has no body."""
    target = quote(path, safe="/:@")
    encoded = urlencode(list(query))
    if encoded:
        target += f"?{encoded}"
    connection = UPGRADE if upgrade else (("Connection", "close"),)
    lines = [("Host", "docker"), *headers, *connection]
    if length is not None:
        lines.append(("Content-Length", str(length)))
    return _encode_head(f"{method} {target} HTTP/1.1", lines)


def encode_response_head(status: int, reason: str, headers: Iterable[tuple[str, str]]) -> bytes:
    return _encode_head(f"HTTP/1.1 {status} {reason}", headers)


def encode_chunk(data: bytes) -> bytes:
    """One chunk. Empty `data` makes the last chunk."""
    return b"%x\r\n%b\r\n" % (len(data), data)


def reason_phrase(status: int) -> str:
    return HTTPStatus(status).phrase


def _encode_head(first: str, headers: Iterable[tuple[str, str]]) -> bytes:
    lines = [first, *(f"{name}: {value}" for name, value in headers), "", ""]
    return "\r\n".join(lines).encode("latin-1")


async def _read_head(reader: asyncio.StreamReader) -> list[str] | None:
    """The lines of a message head, or None when the peer closed before its end."""
    too_large = HttpError(f"the head is larger than {MAX_HEAD} bytes")
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError:
        return None
    except asyncio.LimitOverrunError:
        raise too_large from None
    if len(head) > MAX_HEAD:
        raise too_large
    return head[:-4].decode("latin-1").split("\r\n")


def _parse_headers(lines: Sequence[str]) -> Headers:
    if len(lines) > MAX_HEADERS:
        raise HttpError(f"more than {MAX_HEADERS} headers")
    headers: list[tuple[str, str]] = []
    for line in lines:
        # A folded line starts with a space or a tab, which no header name holds.
        name, colon, value = line.partition(":")
        if not colon or not _HEADER_NAME.fullmatch(name) or not _HEADER_VALUE.fullmatch(value):
            raise HttpError("malformed header line")
        headers.append((name, value.strip(" \t")))
    return tuple(headers)


def _parse_framing(headers: Headers) -> Framing | None:
    lengths = header_values(headers, "content-length")
    encodings = header_values(headers, "transfer-encoding")
    if encodings:
        if lengths:
            raise HttpError("both Content-Length and Transfer-Encoding")
        if encodings != ["chunked"]:
            raise HttpError("the only supported Transfer-Encoding is chunked")
        return "chunked"
    if not lengths:
        return None
    if len(lengths) > 1 or not _LENGTH.fullmatch(lengths[0]):
        raise HttpError("malformed Content-Length")
    return int(lengths[0])


def _parse_target(target: str) -> tuple[str, tuple[tuple[str, str], ...]]:
    if not target.startswith("/") or "#" in target:
        raise HttpError("the request target must be a path")
    if _BAD_ESCAPE.search(target):
        raise HttpError("malformed percent-encoding")
    raw, _, query = target.partition("?")
    path = unquote_to_bytes(raw).decode("latin-1")
    escaped_dot = "%2e" in raw.lower() or "%2e" in path.lower()
    if not _PATH.fullmatch(path) or ".." in path or "//" in path or escaped_dot:
        raise HttpError("the path is not in its plain form")
    if not query:
        return path, ()
    try:
        pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True, errors="strict")
    except ValueError:
        raise HttpError("malformed query") from None
    return path, tuple(pairs)


async def _read_chunk_size(reader: asyncio.StreamReader) -> int:
    try:
        line = await reader.readuntil(b"\r\n")
    except asyncio.LimitOverrunError:
        raise HttpError("malformed chunk size") from None
    if not _CHUNK_SIZE.fullmatch(line[:-2]):
        raise HttpError("malformed chunk size (chunk extensions are not supported)")
    return int(line[:-2], 16)


async def _read_exactly(reader: asyncio.StreamReader, size: int) -> AsyncIterator[bytes]:
    while size:
        data = await reader.read(min(size, _PIECE))
        if not data:
            raise asyncio.IncompleteReadError(b"", size)
        size -= len(data)
        yield data
