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

from modgudr.broker.docker import labels as marks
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
    if not head_only:
        await read_rest(reader, message)
    return message


async def read_rest(reader: asyncio.StreamReader, message: Message) -> None:
    """Read the body of a message whose head was read, into `message.body`."""
    length = message.header("Content-Length")
    first = message.first
    if message.header("Transfer-Encoding") == "chunked":
        while size := int(await reader.readline(), 16):
            message.body += await reader.readexactly(size)
            assert await reader.readexactly(2) == b"\r\n"
        assert await reader.readexactly(2) == b"\r\n"
    elif length is not None:
        message.body = await reader.readexactly(int(length))
    elif first.startswith("HTTP/") and message.status >= 200:
        message.body = await reader.read()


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
    #: Answered after the head, before the body is read: the handler reads it, or not.
    _early: set[tuple[str, str]] = field(default_factory=set[tuple[str, str]])

    @property
    def lines(self) -> list[str]:
        """`<method> <target>` of every request."""
        return [request.first.removesuffix(" HTTP/1.1") for request in self.requests]

    def on(self, method: str, path: str, handler: Handler, *, early: bool = False) -> None:
        """Answer `path` (without version and query) with `handler` from now on. `early`: call it
        after the head, before the body is read; `read_rest` reads the body."""
        self._script[(method, path)] = handler
        if early:
            self._early.add((method, path))
        else:
            self._early.discard((method, path))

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
            platform = {"Os": "linux", "Arch": "arm64"}
            return self.answer({"Version": "29.10.1", "Components": [engine], **api, **platform})
        if path == "/info":
            return self.answer({"OSType": "linux", "ServerVersion": "29.10.1"})
        return self.answer({"message": "page not found"}, 404)

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connects += 1
        try:
            request = await read_message(reader, head_only=True)
            if request is None:
                return
            method, target, _ = request.first.split(" ")
            path = target.partition("?")[0]
            if path.startswith("/v1."):
                path = "/" + path.split("/", 2)[2]
            if (method, path) not in self._early:
                await read_rest(reader, request)
            self.requests.append(request)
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


#: Asked before a create, with its path and body, and before a start, with START and the container:
#: the status and the message of the daemon's refusal, or None.
Refuse = Callable[[str, Mapping[str, Any]], tuple[int, str] | None]
START = "/start"


@dataclass
class FakeEngine:
    """Networks and containers behind a `FakeDaemon`: list by label, create, inspect by name, id
    or the start of an id, start, remove, and `204` for what else is asked of a container. It has
    every image to inspect; those in `images` are also listed by label and removed by id."""

    daemon: FakeDaemon
    networks: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    containers: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    #: Each with `Id`, `ParentId` and `Labels`. A container uses the one that is its `ImageID`.
    images: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    #: The error the daemon answers a create with, by path: the status and the message.
    errors: dict[str, tuple[int, str]] = field(default_factory=dict[str, tuple[int, str]])
    refuse: Refuse | None = None
    #: Awaited before a workload is created: the daemon takes that long.
    before_workload: Callable[[], Awaitable[object]] | None = None
    #: What `add` put there. A removal leaves it, so that a test can ask again.
    _added: set[str] = field(default_factory=set[str])
    #: How many ids and host ports were given out.
    _ids: int = 0
    _ports: int = 0

    def __post_init__(self) -> None:
        self.daemon.otherwise = self._other
        self.daemon.on("GET", "/networks", self._list(self.networks))
        self.daemon.on("GET", "/containers/json", self._list(self.containers))
        self.daemon.on("GET", "/images/json", self._list(self.images))
        self.daemon.on("POST", "/networks/create", self._create("/networks/create", self.networks))
        self.daemon.on(
            "POST", "/containers/create", self._create("/containers/create", self.containers)
        )

    def add(self, container_id: str, name: str, labels: Mapping[str, str]) -> None:
        self._added.add(container_id)
        self.containers.append({"Id": container_id, "Name": f"/{name}", "Labels": dict(labels)})

    def started(
        self, container_id: str, labels: Mapping[str, str], *, image: str, network: str
    ) -> None:
        """A running container that the broker did not create: from `image`, with its labels, on
        `network`. A removal removes it."""
        self.containers.append(
            {
                "Id": container_id,
                "Labels": dict(labels),
                "ImageID": image,
                "State": "running",
                "HostConfig": {"NetworkMode": network},
            }
        )

    def add_image(self, image_id: str, labels: Mapping[str, str], parent: str = "") -> None:
        self.images.append(
            {"Id": image_id, "ParentId": parent, "Labels": dict(labels), "Created": 1, "Size": 1}
        )

    def add_built(
        self, number: int, build: int, *, profile: str, name: str, session: str = "key-a"
    ) -> str:
        """The finished image of a build of `name` by the session with this key, as the daemon holds
        it, with the id `number` and the build number `build`. Returns its id."""
        image_id = f"sha256:{number:064x}"
        found = {
            **marks.image_owner(INSTALL_ID, session),
            marks.IMAGE_PROFILE: profile,
            **marks.done_marks(name, build),
        }
        self.add_image(image_id, found)
        return image_id

    def with_role(self, role: str) -> list[dict[str, Any]]:
        """The containers whose `modgudr.role` is `role`."""
        return [c for c in self.containers if c["Labels"].get("modgudr.role") == role]

    def _other(self, method: str, path: str) -> Handler | None:
        family, _, rest = path[1:].partition("/")
        if family == "images" and method == "GET":
            return self.daemon.answer({"Id": "sha256:" + "0" * 64})
        if family == "images" and method == "DELETE":
            return self._remove_image(rest)
        if family == "networks" and method == "DELETE":
            self.networks[:] = [network for network in self.networks if network["Id"] != rest]
            return self.daemon.answer(b"", 204)
        return self._container(method, *rest.split("/")) if family == "containers" else None

    def _container(self, method: str, ref: str, *action: str) -> Handler | None:
        found = [c for c in self.containers if ref in (c["Id"], c.get("Name", "")[1:])]
        found = found or [c for c in self.containers if c["Id"].startswith(ref)]
        if len(found) > 1:
            message = f"multiple IDs found with provided prefix: {ref}"
            return self.daemon.answer({"message": message}, 400)
        if not found:
            return self.daemon.answer({"message": f"No such container: {ref}"}, 404)
        (container,) = found
        if method == "GET" and action == ("json",):
            return self.daemon.answer(self._inspect(container))
        if method == "POST" and action == ("start",):
            refused = None if self.refuse is None else self.refuse(START, container)
            if refused is not None:
                return self.daemon.answer({"message": refused[1]}, refused[0])
            self._start(container)
        elif method == "DELETE" and container["Id"] not in self._added:
            self.containers.remove(container)
        return self.daemon.answer(b"", 204)

    def _remove_image(self, ref: str) -> Handler:
        """As the daemon removes an image by its id with `noprune=1`: its parent stays."""
        found = [image for image in self.images if image["Id"] == ref]
        if not found:
            return self.daemon.answer({"message": f"No such image: {ref}"}, 404)
        short = ref.removeprefix("sha256:")[:12]
        users = [c["Id"] for c in self.containers if c.get("ImageID") == ref]
        if users:
            reason = f"image is being used by running container {users[0][:12]}"
            message = f"conflict: unable to delete {short} (must be forced) - {reason}"
            return self.daemon.answer({"message": message}, 409)
        if any(image["ParentId"] == ref for image in self.images):
            reason = "image has dependent child images"
            message = f"conflict: unable to delete {short} (cannot be forced) - {reason}"
            return self.daemon.answer({"message": message}, 409)
        self.images.remove(found[0])
        return self.daemon.answer([{"Deleted": ref}])

    def _inspect(self, container: Mapping[str, Any]) -> dict[str, object]:
        return {
            "Id": container["Id"],
            "Config": {key: container.get(key) for key in ("Labels", "Image", "Cmd")},
            "HostConfig": {"PortBindings": {}, **container.get("HostConfig", {})},
            "NetworkSettings": {"Ports": dict.fromkeys(container.get("ExposedPorts", {}))},
        }

    def _start(self, container: dict[str, Any]) -> None:
        container["State"] = "running"
        container["Ports"] = []
        for key, bindings in container.get("HostConfig", {}).get("PortBindings", {}).items():
            private, kind = key.split("/")
            for binding in bindings:
                self._ports += 1
                port = {
                    "IP": binding["HostIp"],
                    "PrivatePort": int(private),
                    "PublicPort": int(binding["HostPort"] or 55000 + self._ports),
                    "Type": kind,
                }
                container["Ports"].append(port)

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
            # Without `filters` it lists everything, as the daemon does.
            filters = json.loads(query["filters"][0]) if "filters" in query else {"label": []}
            wanted = {tuple(label.split("=", 1)) for label in filters["label"]}
            found = [item for item in items if wanted <= set(item["Labels"].items())]
            await self.daemon.answer(found)(request, reader, writer)

        return handler

    def _create(self, path: str, items: list[dict[str, Any]]) -> Handler:
        async def handler(
            request: Message, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            body = json.loads(request.body)
            role = body.get("Labels", {}).get("modgudr.role")
            if role == "workload" and self.before_workload is not None:
                await self.before_workload()
            refused = self.errors.get(path)
            if refused is None and self.refuse is not None:
                refused = self.refuse(path, body)
            if refused is not None:
                status, message = refused
                await self.daemon.answer({"message": message}, status)(request, reader, writer)
                return
            self._ids += 1
            created = {**body, "Id": f"{self._ids:064x}"}
            if items is self.networks:
                created["IPAM"] = {"Config": [{"Subnet": f"172.{18 + len(items)}.0.0/16"}]}
            else:
                created["State"] = "created"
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
