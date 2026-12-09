"""The connections to the Docker daemon, and the API version it and the proxy share."""

from __future__ import annotations

import asyncio
import json
import os
import re
from collections.abc import AsyncGenerator, AsyncIterator, Generator, Iterable
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from .http import (
    Headers,
    HttpError,
    Response,
    encode_request,
    encode_request_head,
    header_values,
    iter_body,
    read_response,
)

Version = tuple[int, int]

#: The API versions clients may use. The broker's own calls use the oldest.
MIN_API: Version = (1, 44)
MAX_API: Version = (1, 57)

#: The largest answer that is read whole.
MAX_ANSWER = 8 * 1024**2

_VERSION = re.compile(r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})")


def parse_version(text: str) -> Version | None:
    match = _VERSION.fullmatch(text)
    return None if match is None else (int(match[1]), int(match[2]))


def format_version(version: Version) -> str:
    return f"{version[0]}.{version[1]}"


class DaemonError(Exception):
    """The daemon gave no usable answer. The message is for the client."""

    #: The status of the client's answer.
    status = 502


class UpgradeError(DaemonError):
    """The daemon switched to a raw stream that the proxy did not ask for."""


@contextmanager
def _daemon_errors() -> Generator[None]:
    try:
        yield
    except HttpError as exc:
        raise DaemonError(f"the Docker daemon's answer is not usable: {exc}") from exc
    except (OSError, asyncio.IncompleteReadError) as exc:
        raise DaemonError("the Docker daemon closed the connection") from exc


def shared_version(headers: Headers) -> Version | None:
    """The newest API version both the daemon and the proxy speak, from the daemon's
    `Api-Version` header. None when there is no such header."""
    values = header_values(headers, "api-version")
    if not values:
        return None
    version = parse_version(values[0])
    if version is None or len(values) > 1:
        raise DaemonError("the Docker daemon's answer has a malformed Api-Version")
    return min(MAX_API, version)


def _message(content: bytes) -> str:
    """The text of the daemon's error body."""
    try:
        return str(json.loads(content)["message"])
    except (ValueError, TypeError, KeyError, RecursionError):
        return "no message"


def error_answer(status: int, content: bytes) -> DaemonError:
    """The error for an answer the broker did not want."""
    return DaemonError(f"the Docker daemon answered {status}: {_message(content)}")


def parse_answer[T](expected: TypeAdapter[T], content: bytes) -> T:
    """The JSON of an answer. Raises DaemonError when it is not as expected."""
    try:
        return expected.validate_json(content)
    except ValidationError as exc:
        raise DaemonError("the Docker daemon's answer is not usable") from exc


class Upstream:
    """One connection to the daemon. It carries one request."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer

    async def request(self, method: str, encoded: bytes, *, upgrade: bool = False) -> Response:
        """Send a request made by `encode_request` and read the head of its answer. Only with
        `upgrade` can that be a `101`."""
        with _daemon_errors():
            self._writer.write(encoded)
            await self._writer.drain()
        return await self._answer(method, upgrade=upgrade)

    async def send(self, head: bytes, body: Iterable[bytes]) -> Response:
        """Send a `POST` made by `encode_request_head`, with its body in pieces, and read the head
        of its answer, also one that comes before the whole body is sent. Raises DaemonError, and
        what `body` raises."""
        sending = asyncio.create_task(self._send(head, body))
        answering = asyncio.create_task(self._answer("POST"))
        try:
            await asyncio.wait((sending, answering), return_when=asyncio.FIRST_COMPLETED)
            if not answering.done():
                sending.result()
            return await answering
        finally:
            sending.cancel()
            answering.cancel()
            await asyncio.gather(sending, answering, return_exceptions=True)

    async def _send(self, head: bytes, body: Iterable[bytes]) -> None:
        """Write the request. A daemon that stops reading ends it: its answer says why."""
        try:
            self._writer.write(head)
            await self._writer.drain()
        except OSError:
            return
        for data in body:
            try:
                self._writer.write(data)
                await self._writer.drain()
            except OSError:
                return

    async def _answer(self, method: str, *, upgrade: bool = False) -> Response:
        with _daemon_errors():
            response = await read_response(self._reader, method)
        if response is None:
            raise DaemonError("the Docker daemon closed the connection")
        if response.status < 200 and not (upgrade and response.status == 101):
            error = UpgradeError if response.status == 101 else DaemonError
            raise error(f"the Docker daemon answered {response.status}")
        return response

    def raw(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """The connection itself, for the stream after a `101`."""
        return self._reader, self._writer

    async def body(self, response: Response) -> AsyncIterator[bytes]:
        with _daemon_errors():
            async for data in iter_body(self._reader, response.framing):
                yield data

    async def read(self, response: Response) -> bytes:
        """The whole body."""
        content = bytearray()
        async for data in self.body(response):
            content += data
            if len(content) > MAX_ANSWER:
                raise DaemonError(f"the Docker daemon's answer is larger than {MAX_ANSWER} bytes")
        return bytes(content)


def own_request(
    method: str,
    path: str,
    query: Iterable[tuple[str, str]] = (),
    headers: Iterable[tuple[str, str]] = (),
    body: bytes | None = None,
) -> bytes:
    """A request of the broker's own. A `POST` always has a body, if only an empty one."""
    if body is None and method == "POST":
        body = b""
    return encode_request(method, f"/v{format_version(MIN_API)}{path}", query, headers, body)


def own_head(
    method: str,
    path: str,
    query: Iterable[tuple[str, str]],
    headers: Iterable[tuple[str, str]],
    length: int,
) -> bytes:
    """The head of a request of the broker's own whose body of `length` bytes is sent after it."""
    version = format_version(MIN_API)
    return encode_request_head(method, f"/v{version}{path}", query, headers, length)


class Daemon:
    def __init__(self, socket: Path) -> None:
        self._socket = socket
        self._shared: Version | None = None

    @asynccontextmanager
    async def connect(self) -> AsyncGenerator[Upstream]:
        """Raises DaemonError when the daemon cannot be reached."""
        try:
            try:
                reader, writer = await asyncio.open_unix_connection(os.fspath(self._socket))
            except OSError as exc:
                raise DaemonError("the Docker daemon is not reachable") from exc
            try:
                yield Upstream(reader, writer)
            finally:
                writer.transport.abort()
        except DaemonError:
            # It may come back as another version.
            self._shared = None
            raise

    async def call(
        self,
        method: str,
        path: str,
        query: Iterable[tuple[str, str]] = (),
        body: object = None,
        *,
        status: int = 200,
    ) -> bytes:
        """A request of the broker's own, with `body` as JSON. Returns the answer's body. Raises
        DaemonError, with the daemon's message when it answers anything but `status`."""
        answered, content = await self.ask(method, path, query, body)
        if answered != status:
            raise error_answer(answered, content)
        return content

    async def ask(
        self,
        method: str,
        path: str,
        query: Iterable[tuple[str, str]] = (),
        body: object = None,
    ) -> tuple[int, bytes]:
        """Like `call`, for the caller that reads the status itself."""
        if body is None:
            encoded = own_request(method, path, query)
        else:
            headers = [("Content-Type", "application/json")]
            encoded = own_request(method, path, query, headers, json.dumps(body).encode())
        async with self.connect() as upstream:
            response = await upstream.request(method, encoded)
            content = await upstream.read(response)
        return response.status, content

    async def shared_version(self) -> Version:
        """The newest API version a client may use: the daemon's, at most MAX_API. Asked with the
        broker's own `_ping`, and again after a connection to the daemon failed."""
        if self._shared is None:
            async with self.connect() as upstream:
                response = await upstream.request("GET", own_request("GET", "/_ping"))
            shared = shared_version(response.headers)
            if shared is None:
                raise DaemonError(
                    f"the Docker daemon answered {response.status} without an Api-Version"
                )
            self._shared = shared
        return self._shared
