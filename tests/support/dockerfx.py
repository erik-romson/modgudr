"""A fake Docker daemon on a Unix socket, a fake session source, and a raw HTTP client.

The fake daemon reads requests with its own parser, so a request the proxy builds wrongly is not
understood here either.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from modgudr.broker.docker.identity import AgentSession
from modgudr.broker.server import SupportsGetsockopt

INSTALL_ID = "0123456789abcdef" * 2


@dataclass
class Message:
    """A request or a response as it was on the wire, with its body without chunk framing."""

    #: The request or status line.
    first: str
    headers: list[tuple[str, str]]
    body: bytes = b""

    def header(self, name: str) -> str | None:
        """The only header called `name`, or None."""
        values = [value for key, value in self.headers if key.lower() == name.lower()]
        assert len(values) <= 1, values
        return values[0] if values else None

    @property
    def status(self) -> int:
        return int(self.first.split(" ")[1])

    @property
    def message(self) -> str:
        """The `message` of a Docker error body."""
        return json.loads(self.body)["message"]


async def read_message(reader: asyncio.StreamReader, *, head_only: bool = False) -> Message | None:
    """The next message, or None at EOF. A response without a length is read until EOF."""
    try:
        raw = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError as exc:
        assert not exc.partial, exc.partial
        return None
    first, *lines = raw[:-4].decode("latin-1").split("\r\n")
    headers = [(name, value) for name, _, value in (line.partition(": ") for line in lines)]
    message = Message(first, headers)
    if head_only:
        return message
    length = message.header("Content-Length")
    if message.header("Transfer-Encoding") == "chunked":
        while size := int(await reader.readline(), 16):
            message.body += await reader.readexactly(size)
            assert await reader.readexactly(2) == b"\r\n"
        assert await reader.readexactly(2) == b"\r\n"
    elif length is not None:
        message.body = await reader.readexactly(int(length))
    elif first.startswith("HTTP/") and message.status >= 200:
        message.body = await reader.read()
    return message


# --- the daemon ----------------------------------------------------------------------------------

#: Answers one request by hand. The connection closes when it returns.
Handler = Callable[[Message, asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


def raw(data: bytes) -> Handler:
    """Answer with exactly these bytes."""

    async def handler(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        writer.write(data)
        await writer.drain()

    return handler


def upgrade(then: Handler) -> Handler:
    """Answer `101` and let `then` use the stream."""

    async def handler(
        request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        writer.write(b"HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
        await writer.drain()
        await then(request, reader, writer)

    return handler


@dataclass
class FakeDaemon:
    path: Path
    api_version: str = "1.57"
    #: Every request, in order.
    requests: list[Message] = field(default_factory=list[Message])
    connects: int = 0
    #: Asked for a handler when nothing is scripted for the method and path.
    otherwise: Callable[[str, str], Handler | None] | None = None
    _script: dict[tuple[str, str], Handler] = field(default_factory=dict[tuple[str, str], Handler])

    @property
    def lines(self) -> list[str]:
        """`<method> <target>` of every request."""
        return [request.first.removesuffix(" HTTP/1.1") for request in self.requests]

    def on(self, method: str, path: str, handler: Handler) -> None:
        """Answer `path` (without version and query) with `handler` from now on."""
        self._script[(method, path)] = handler

    def reply(
        self,
        method: str,
        path: str,
        body: object = b"",
        *,
        status: int = 200,
        headers: Mapping[str, str] | None = None,
        chunks: Iterable[bytes] | None = None,
    ) -> None:
        """Answer with `body` (bytes, or anything else as JSON), or with `chunks`."""
        self.on(method, path, self.answer(body, status, headers or {}, chunks))

    def answer(
        self,
        body: object,
        status: int = 200,
        headers: Mapping[str, str] | None = None,
        chunks: Iterable[bytes] | None = None,
    ) -> Handler:
        """A handler that answers like `reply`."""
        content = body if isinstance(body, bytes) else json.dumps(body).encode()

        async def handler(
            request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            lines = {"Api-Version": self.api_version, "Server": "Docker/fake", **(headers or {})}
            if chunks is None:
                lines["Content-Length"] = str(len(content))
            else:
                lines["Transfer-Encoding"] = "chunked"
            head = "".join(f"{name}: {value}\r\n" for name, value in lines.items())
            writer.write(f"HTTP/1.1 {status} Fake\r\n{head}Connection: close\r\n\r\n".encode())
            if request.first.startswith("HEAD "):
                return
            if chunks is None:
                writer.write(content)
            else:
                for chunk in chunks:
                    writer.write(b"%x\r\n%b\r\n" % (len(chunk), chunk))
                    await writer.drain()
                writer.write(b"0\r\n\r\n")
            await writer.drain()

        return handler

    def _default(self, path: str) -> Handler:
        if path == "/_ping":
            return self.answer(b"OK")
        if path == "/version":
            api = {"ApiVersion": self.api_version, "MinAPIVersion": "1.40"}
            engine = {"Name": "Engine", "Version": "29.10.1", "Details": dict(api)}
            return self.answer({"Version": "29.10.1", "Components": [engine], **api})
        if path == "/info":
            return self.answer({"OSType": "linux", "ServerVersion": "29.10.1"})
        return self.answer({"message": "page not found"}, 404)

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connects += 1
        try:
            request = await read_message(reader)
            if request is None:
                return
            self.requests.append(request)
            method, target, _ = request.first.split(" ")
            path = target.partition("?")[0]
            if path.startswith("/v1."):
                path = "/" + path.split("/", 2)[2]
            handler = self._script.get((method, path))
            if handler is None and self.otherwise is not None:
                handler = self.otherwise(method, path)
            await (handler or self._default(path))(request, reader, writer)
        except ConnectionError:
            pass
        finally:
            writer.close()

    @asynccontextmanager
    async def running(self) -> AsyncIterator[FakeDaemon]:
        server = await asyncio.start_unix_server(self.serve, os.fspath(self.path))
        try:
            yield self
        finally:
            server.close()
            self.path.unlink(missing_ok=True)


@dataclass
class FakeEngine:
    """Networks and containers behind a `FakeDaemon`: list by label, create, inspect by name, id
    or the start of an id, and `204` for what else is asked of a container."""

    daemon: FakeDaemon
    networks: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    containers: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    #: The error the daemon answers a create with, by path: the status and the message.
    errors: dict[str, tuple[int, str]] = field(default_factory=dict[str, tuple[int, str]])

    def __post_init__(self) -> None:
        self.daemon.otherwise = self._container
        self.daemon.on("GET", "/networks", self._list(self.networks))
        self.daemon.on("GET", "/containers/json", self._list(self.containers))
        self.daemon.on("POST", "/networks/create", self._create("/networks/create", self.networks))
        self.daemon.on(
            "POST", "/containers/create", self._create("/containers/create", self.containers)
        )

    def add(self, container_id: str, name: str, labels: Mapping[str, str]) -> None:
        self.containers.append({"Id": container_id, "Name": f"/{name}", "Labels": dict(labels)})

    def _container(self, method: str, path: str) -> Handler | None:
        parts = path.split("/")[1:]
        if len(parts) < 2 or parts[0] != "containers":
            return None
        ref = parts[1]
        found = [c for c in self.containers if ref in (c["Id"], c.get("Name", "")[1:])]
        found = found or [c for c in self.containers if c["Id"].startswith(ref)]
        if len(found) > 1:
            message = f"multiple IDs found with provided prefix: {ref}"
            return self.daemon.answer({"message": message}, 400)
        if not found:
            return self.daemon.answer({"message": f"No such container: {ref}"}, 404)
        if method == "GET" and parts[2:] == ["json"]:
            (container,) = found
            config = {"Labels": container["Labels"]}
            return self.daemon.answer({"Id": container["Id"], "Config": config})
        return self.daemon.answer(b"", 204)

    def sent(self, path: str) -> list[dict[str, Any]]:
        """The bodies of the `POST` requests for `path`, in order."""
        return [
            json.loads(request.body)
            for request in self.daemon.requests
            if request.first.startswith("POST ")
            and request.first.split(" ")[1].partition("?")[0].endswith(path)
        ]

    def _list(self, items: list[dict[str, Any]]) -> Handler:
        async def handler(
            request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            query = parse_qs(request.first.split(" ")[1].partition("?")[2])
            wanted = {
                tuple(label.split("=", 1)) for label in json.loads(query["filters"][0])["label"]
            }
            found = [item for item in items if wanted <= set(item["Labels"].items())]
            await self.daemon.answer(found)(request, reader, writer)

        return handler

    def _create(self, path: str, items: list[dict[str, Any]]) -> Handler:
        async def handler(
            request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            if path in self.errors:
                status, message = self.errors[path]
                await self.daemon.answer({"message": message}, status)(request, reader, writer)
                return
            created = {**json.loads(request.body), "Id": f"{len(items) + 1:064x}"}
            items.append(created)
            answer = {"Id": created["Id"], "Warnings": []}
            await self.daemon.answer(answer, 201)(request, reader, writer)

        return handler


# --- sessions ------------------------------------------------------------------------------------


def agent_session(start_dir: Path, name: str = "a") -> AgentSession:
    return AgentSession(f"s-{name}", f"key-{name}", start_dir)


@dataclass
class FakeSessions:
    """A `SessionSource`: each connection gets `next`, as it is when the broker accepts."""

    next: AgentSession | None
    ended: set[str] = field(default_factory=set[str])

    def at_accept(self, sock: SupportsGetsockopt) -> AgentSession | None:
        return self.next

    def alive(self, key: str) -> bool:
        return key not in self.ended

    def end(self, session: AgentSession) -> None:
        self.ended.add(session.key)


# --- the client ----------------------------------------------------------------------------------


@dataclass
class Client:
    """One connection to `docker.sock`."""

    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter

    async def send(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    async def receive(self, *, head_only: bool = False) -> Message:
        async with asyncio.timeout(10):
            message = await read_message(self.reader, head_only=head_only)
        assert message is not None, "the proxy closed the connection"
        return message

    async def request(
        self, method: str, target: str, body: bytes | None = None, **headers: str
    ) -> Message:
        lines = {"Host": "d", **{k.replace("_", "-"): v for k, v in headers.items()}}
        if body is not None:
            lines["Content-Length"] = str(len(body))
        head = "".join(f"{name}: {value}\r\n" for name, value in lines.items())
        await self.send(f"{method} {target} HTTP/1.1\r\n{head}\r\n".encode() + (body or b""))
        return await self.receive(head_only=method == "HEAD")

    async def closed(self) -> bool:
        """Whether the proxy closes the connection without sending more."""
        async with asyncio.timeout(10):
            return await self.reader.read() == b""


@asynccontextmanager
async def connect(path: Path) -> AsyncIterator[Client]:
    reader, writer = await asyncio.open_unix_connection(os.fspath(path), limit=16 * 1024**2)
    try:
        yield Client(reader, writer)
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()
