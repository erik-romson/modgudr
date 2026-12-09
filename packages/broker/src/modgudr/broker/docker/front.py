"""The Docker front: serves `docker.sock` and forwards what the session's profiles allow.

The peer uid and the agent session are read once per connection, at accept. Each request is then
parsed, checked against the project file, the API version and the routes, audited, and only then
forwarded, on a connection of its own.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
from collections.abc import Callable, Collection, Coroutine, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from ..audit import AuditUnavailable, AuditWriter, new_audit_id
from ..server import Channel, SupportsGetsockopt
from . import containers, hijack, pulls
from .builds import LastNumbers
from .cleanup import Cleanup
from .create import CreateContext, check_create, check_query
from .credentials import RegistryCredentials
from .daemon import (
    MIN_API,
    Daemon,
    DaemonError,
    UpgradeError,
    Upstream,
    Version,
    format_version,
    parse_version,
    shared_version,
)
from .execs import Execs
from .http import (
    MAX_BODY,
    UPGRADE,
    Headers,
    HttpError,
    Request,
    Response,
    encode_chunk,
    encode_request,
    encode_response_head,
    header_values,
    read_body,
    read_request,
    reason_phrase,
)
from .identity import AgentSession, SessionSource
from .model import DockerPolicy, Profile
from .profiles import ProfileRefused, effective_profiles
from .refusal import Refusal
from .resources import Resources, Slot
from .trust import TrustStore

log = logging.getLogger("modgudr.broker")

#: How long a connection may take to deliver its next request.
IDLE = 30.0
#: How long a client may go on sending after it was refused.
LINGER = 2.0
#: How often a raw stream looks whether its session still runs.
SESSION_POLL = 1.0

NO_SESSION = (
    "no Claude Code session was found for this connection; see `modgudr doctor --agent claude`"
)

#: The paths that also work without an API version.
UNVERSIONED = frozenset({"/_ping", "/version"})
CREATE = "/containers/create"
ROUTES = frozenset(
    {
        ("GET", "/_ping"),
        ("HEAD", "/_ping"),
        ("GET", "/version"),
        ("GET", "/info"),
        ("POST", CREATE),
    }
)

#: What the proxy passes on from a client's request.
_REQUEST_HEADERS = ("Content-Type", "User-Agent")
#: What belongs to one connection and is not passed on from the daemon's answer.
_CONNECTION_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)


@dataclass(frozen=True)
class _Connection:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    peer_uid: int
    session: AgentSession | None

    def audit_fields(self) -> dict[str, object]:
        fields: dict[str, object] = {
            "channel": Channel.DOCKER.value,
            "op": "docker",
            "peerUid": self.peer_uid,
        }
        if self.session is not None:
            fields.update(agentSession=self.session.id, sessionKey=self.session.key)
        return fields


@dataclass(frozen=True)
class _Call:
    """A request that passed every check and has its decision record."""

    audit_id: str
    session: AgentSession
    request: Request
    api: str | None
    path: str
    body: bytes | None
    #: For a create.
    slot: Slot | None
    #: For the endpoints of `containers.py` and `pulls.py`.
    allowed: containers.Allowed | None
    resources: Resources

    @property
    def keep_alive(self) -> bool:
        """Whether the connection may carry another request after this one."""
        return self.request.keep_alive and not (self.allowed is not None and self.allowed.last)


@dataclass
class _Answer:
    """What the client got of the answer to a forwarded request."""

    status: int | None = None
    sent: int = 0


class DockerFront:
    def __init__(
        self,
        *,
        policy: DockerPolicy,
        trust: TrustStore,
        target_hosts: Collection[str],
        audit: AuditWriter,
        uid: int,
        peer_uid: Callable[[SupportsGetsockopt], int],
        sessions: SessionSource,
        install_id: str,
        credentials: RegistryCredentials,
        exit_hosts: Mapping[str, Sequence[str]] | None,
        run_dir: Path,
    ) -> None:
        """`exit_hosts` is for tests: the `hosts` of every exit."""
        #: The broker's private folder, where a build's context files go.
        self.run_dir = run_dir
        self._credentials = credentials
        self._policy = policy
        self._trust = trust
        self._target_hosts = target_hosts
        self._audit = audit
        self._uid = uid
        self._peer_uid = peer_uid
        self._sessions = sessions
        self.install_id = install_id
        self._daemon = Daemon(policy.daemon)
        self._resources = Resources(
            daemon=self._daemon,
            audit=audit,
            install_id=install_id,
            ceiling=policy.ceiling,
            target_hosts=target_hosts,
            credentials=credentials,
            exit_hosts=exit_hosts,
        )
        self._execs = Execs()
        self._cleanup = Cleanup(
            daemon=self._daemon,
            audit=audit,
            resources=self._resources,
            sessions=sessions,
            install_id=install_id,
            numbers=LastNumbers(run_dir),
            disconnect=self._disconnect,
        )
        self._cleaning: asyncio.Task[None] | None = None
        #: The open connections, each with its session's key.
        self._connections: dict[asyncio.Task[None], str | None] = {}

    def clean_up(self) -> None:
        """Start a pass of the cleanup, unless one still runs. It is a task of its own, so that a
        daemon that is slow to answer does not hold up the caller."""
        if self._cleaning is None or self._cleaning.done():
            self._cleaning = asyncio.create_task(self._clean())

    def close(self) -> set[asyncio.Task[None]]:
        """End every connection and the cleanup. Returns the tasks that still write their last
        records."""
        tasks = set(self._connections)
        if self._cleaning is not None and not self._cleaning.done():
            tasks.add(self._cleaning)
        for task in tasks:
            task.cancel()
        return tasks

    async def _clean(self) -> None:
        try:
            await self._cleanup.run()
        except DaemonError:
            # The next pass tries again.
            pass
        except Exception as exc:
            log.warning("the docker cleanup failed: %s: %s", type(exc).__name__, exc)

    async def _disconnect(self, key: str) -> None:
        """Close the connections of the session with this key."""
        tasks = [task for task, owner in self._connections.items() if owner == key]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.wait(tasks)

    async def handle(
        self, channel: Channel, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = cast("asyncio.Task[None]", asyncio.current_task())
        self._connections[task] = None
        try:
            conn = self._accept(reader, writer)
            if conn.session is not None:
                self._connections[task] = conn.session.key
            while await self._serve(conn):
                pass
        except asyncio.CancelledError:
            # A client that does not read would hold up a normal close.
            writer.transport.abort()
            raise
        except (ConnectionError, TimeoutError, asyncio.IncompleteReadError):
            # The client is gone or too slow.
            pass
        except Exception as exc:
            log.warning("connection on %s failed: %s: %s", channel.value, type(exc).__name__, exc)
        finally:
            del self._connections[task]
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> _Connection:
        sock = writer.get_extra_info("socket")
        try:
            uid = self._peer_uid(sock)
        except OSError:
            uid = -1
        session = self._sessions.at_accept(sock) if uid == self._uid else None
        return _Connection(reader, writer, uid, session)

    # --- one request ------------------------------------------------------------------------

    async def _serve(self, conn: _Connection) -> bool:
        """Serve the next request. False when the connection has to close."""
        audit_id = new_audit_id()
        fields = conn.audit_fields()
        request: Request | None = None
        body: bytes | None = None
        #: Whether nothing of this request is left to read.
        complete = False
        route: containers.Route | None = None
        slot: Slot | None = None
        allowed: containers.Allowed | None = None
        try:
            async with asyncio.timeout(IDLE):
                request = await read_request(conn.reader)
            if request is None:
                return False
            api, path = _split_version(request.path)
            fields.update(method=request.method, path=path, apiVersion=api)
            route = containers.route(request.method, path)
            image = pulls.route(request.method, path)
            await self._audit.recover()
            session = self._check_peer(conn)
            if not request.expects_continue:
                body = await _read_request_body(conn, request)
                complete = True
            profiles = await self._profiles(session)
            await self._check_version(api, path)
            if route is None and image is None and (request.method, path) not in ROUTES:
                message = f"{request.method} {path} is not allowed through docker.sock"
                raise Refusal(403, "route", f"modgudr: {message}")
            if not complete:
                conn.writer.write(encode_response_head(100, reason_phrase(100), ()))
                body = await _read_request_body(conn, request)
                complete = True
            if route is not None:
                allowed = await containers.allow(
                    route,
                    request,
                    body or b"",
                    daemon=self._daemon,
                    known=self._execs,
                    install_id=self.install_id,
                    session=session,
                    profiles=profiles,
                )
                fields.update(allowed.audit)
            elif image is not None:
                allowed = await pulls.allow(
                    image, request, profiles=profiles, credentials=self._credentials
                )
            elif path == CREATE:
                slot = await self._check_create(session, profiles, request, body)
            await self._audit.decision(audit_id, **fields)
        except AuditUnavailable:
            refusal = Refusal(503, "audit", "modgudr: the audit log cannot be written")
        except HttpError as exc:
            complete = False
            refusal = Refusal(exc.status, "http", f"modgudr: {exc}")
        except DaemonError as exc:
            refusal = Refusal(502, "daemon", f"modgudr: {exc}")
        except Refusal as exc:
            refusal = exc
        else:
            call = _Call(
                audit_id, session, request, api, path, body, slot, allowed, self._resources
            )
            keep = await self._forward(conn, call)
            if not keep and route is not None and route.endpoint.hijacks:
                await _linger(conn)
            return keep
        finally:
            if slot is not None:
                slot.release()
        if route is not None and route.endpoint.hijacks:
            # What follows may be meant for the stream.
            complete = False
        if refusal.status != 503:
            refusal = await self._record(refusal, audit_id, fields)
        keep = complete and request is not None and request.keep_alive
        await _send_message(conn, request, refusal.status, str(refusal), keep=keep)
        if not complete:
            await _linger(conn)
        return keep

    def _check_peer(self, conn: _Connection) -> AgentSession:
        if conn.peer_uid != self._uid:
            message = f"peer uid {conn.peer_uid} is not the broker's uid {self._uid}"
            raise Refusal(403, "uid", f"modgudr: {message}")
        if conn.session is None:
            raise Refusal(403, "session", f"modgudr: {NO_SESSION}")
        return conn.session

    async def _profiles(self, session: AgentSession) -> Mapping[str, Profile]:
        """The profiles of the session's project, read again for every request."""
        try:
            return await asyncio.to_thread(
                effective_profiles,
                session.start_dir,
                self._policy,
                self._trust,
                self._policy.ceiling,
                self._target_hosts,
            )
        except ProfileRefused as exc:
            raise Refusal(403, "project-file", f"modgudr: {exc}") from exc

    async def _check_version(self, api: str | None, path: str) -> None:
        oldest = format_version(MIN_API)
        if api is None:
            if path in UNVERSIONED:
                return
            message = f"an API version is needed, as in /v{oldest}{path}"
            raise Refusal(400, "version", f"modgudr: {message}")
        version = parse_version(api)
        # These are the daemon's own texts, which clients know.
        if version is None or version < MIN_API:
            raise Refusal(
                400,
                "version",
                f"client version {api} is too old. Minimum supported API version is {oldest}, "
                "please upgrade your client to a newer version",
            )
        newest = await self._daemon.shared_version()
        if version > newest:
            raise Refusal(
                400,
                "version",
                f"client version {api} is too new. Maximum supported API version is "
                f"{format_version(newest)}",
            )

    async def _check_create(
        self,
        session: AgentSession,
        profiles: Mapping[str, Profile],
        request: Request,
        body: bytes | None,
    ) -> Slot:
        refusal = check_query(request.query)
        if refusal is not None:
            raise refusal
        context = CreateContext(session, self.install_id, profiles, self._policy.ceiling)
        plan = check_create(body or b"", context)
        if isinstance(plan, Refusal):
            raise plan
        return await self._resources.reserve(session, plan)

    async def _record(
        self, refusal: Refusal, audit_id: str, fields: Mapping[str, object]
    ) -> Refusal:
        """Write the one record of a refused request. Without it the answer is 503."""
        if refusal.status in (500, 502):
            kind = "failed"
        else:
            kind = "denied" if refusal.status in (403, 404) else "bad_request"
        written = await self._audit.event(
            kind,
            audit_id,
            **fields,
            layer="docker",
            rule=refusal.rule,
            status=refusal.status,
            message=str(refusal),
        )
        if written:
            return refusal
        return Refusal(503, "audit", "modgudr: the audit log cannot be written")

    # --- forwarding -------------------------------------------------------------------------

    async def _forward(self, conn: _Connection, call: _Call) -> bool:
        """Forward an audited request. False when the connection has to close."""
        started = time.monotonic()
        answer = _Answer()
        record: dict[str, object] = {}
        request, slot, allowed = call.request, call.slot, call.allowed
        hijacks = allowed is not None and allowed.hijacks
        try:
            if slot is not None:
                await self._resources.prepare(slot, call.audit_id)
            elif allowed is not None and allowed.starts is not None:
                await self._resources.start_forwarders(call.session, allowed.starts)
            async with self._daemon.connect() as upstream:
                if hijacks:
                    await self._hijack(conn, call, upstream, answer, record)
                    return False
                exchange = _exchange(conn, call, upstream, answer)
                if allowed is not None and allowed.streams:
                    return await _while_connected(conn, exchange)
                return await exchange
        except DaemonError as exc:
            if slot is not None:
                # Before the answer, so that the client can try again at once.
                await self._resources.give_up(slot, call.audit_id)
            record["error"] = str(exc)
            if answer.status is not None:
                # Part of the answer is out: only closing tells the client that the rest is not.
                return False
            answer.status = exc.status
            keep = call.keep_alive and not isinstance(exc, UpgradeError)
            await _send_message(conn, request, exc.status, f"modgudr: {exc}", keep=keep)
            return keep
        finally:
            await self._audit.completion(
                call.audit_id,
                channel=Channel.DOCKER.value,
                op="docker",
                status=answer.status,
                bytes=answer.sent,
                durationMs=int((time.monotonic() - started) * 1000),
                **record,
            )

    async def _hijack(
        self,
        conn: _Connection,
        call: _Call,
        upstream: Upstream,
        answer: _Answer,
        record: dict[str, object],
    ) -> None:
        """Forward a request that asks for a raw stream. The stream lasts until both sides are done
        with it, the session ends or the broker stops; `record` gets the cause."""
        stream = asyncio.create_task(_stream(conn, call, upstream, answer, record))
        ended = asyncio.create_task(self._session_end(call.session))
        try:
            await asyncio.wait((stream, ended), return_when=asyncio.FIRST_COMPLETED)
            if stream.done():
                stream.result()
            else:
                record["endCause"] = "session-end"
        except asyncio.CancelledError:
            # The broker stops, or the cleanup closes the connections of an ended session.
            alive = self._sessions.alive(call.session.key)
            record["endCause"] = "shutdown" if alive else "session-end"
            raise
        finally:
            stream.cancel()
            ended.cancel()
            await asyncio.gather(stream, ended, return_exceptions=True)
            if "endCause" in record:
                # Nothing of the stream waits in the writer: `hijack.relay` sends past it.
                conn.writer.transport.abort()

    async def _session_end(self, session: AgentSession) -> None:
        while self._sessions.alive(session.key):
            await asyncio.sleep(SESSION_POLL)


def _encode(call: _Call) -> bytes:
    """What the daemon gets for a request."""
    request, allowed = call.request, call.allowed
    headers = [
        (name, value)
        for name in _REQUEST_HEADERS
        for value in header_values(request.headers, name.lower())[:1]
    ]
    target, query, body = call.path, request.query, call.body
    built: Mapping[str, object] | None = None
    if allowed is not None:
        target, query, built = allowed.path, allowed.query, allowed.body
        body = b"" if request.method == "POST" else None
    elif call.slot is not None:
        built = call.slot.plan.body
    if allowed is not None or built is not None:
        headers = [(name, value) for name, value in headers if name != "Content-Type"]
    if built is not None:
        headers.append(("Content-Type", "application/json"))
        body = json.dumps(built).encode("ascii")
    if allowed is not None:
        headers.extend(allowed.headers)
    prefix = "" if call.api is None else f"/v{call.api}"
    upgrade = allowed is not None and allowed.hijacks
    return encode_request(request.method, prefix + target, query, headers, body, upgrade=upgrade)


def _split_version(path: str) -> tuple[str | None, str]:
    """The API version that starts `path`, as the client wrote it, and the rest."""
    first, slash, rest = path[1:].partition("/")
    if first[:1] == "v" and first[1:2].isdigit():
        return first[1:], slash + rest
    return None, path


async def _while_connected(conn: _Connection, exchange: Coroutine[None, None, bool]) -> bool:
    """Run `exchange` until it ends or the client closes, however silent the daemon is. What the
    client sends meanwhile is dropped: the answer to a stream is the connection's last."""

    async def gone() -> None:
        with contextlib.suppress(ConnectionError):
            while await conn.reader.read(64 * 1024):
                pass

    relay = asyncio.create_task(exchange)
    left = asyncio.create_task(gone())
    try:
        await asyncio.wait((relay, left), return_when=asyncio.FIRST_COMPLETED)
        return relay.result() if relay.done() else False
    finally:
        relay.cancel()
        left.cancel()
        await asyncio.gather(relay, left, return_exceptions=True)


async def _exchange(conn: _Connection, call: _Call, upstream: Upstream, answer: _Answer) -> bool:
    response = await upstream.request(call.request.method, _encode(call))
    return await _relay(conn, call, upstream, response, answer)


async def _stream(
    conn: _Connection,
    call: _Call,
    upstream: Upstream,
    answer: _Answer,
    record: dict[str, object],
) -> None:
    """Like `_exchange`, for a request that asks for a raw stream."""
    response = await upstream.request(call.request.method, _encode(call), upgrade=True)
    if response.status != 101:
        await _relay(conn, call, upstream, response, answer)
        return
    headers = _end_to_end(response.headers, shared_version(response.headers))
    answer.status = 101
    conn.writer.write(encode_response_head(101, response.reason, [*headers, *UPGRADE]))
    reader, writer = upstream.raw()
    to_daemon = hijack.Direction(conn.reader, writer)
    to_client = hijack.Direction(reader, conn.writer)
    try:
        record["endCause"] = await hijack.relay(to_daemon, to_client)
    except OSError:
        # Gone before the stream began. The daemon has only just answered, so it is the client.
        record["endCause"] = "client"
    finally:
        answer.sent = to_client.passed
        record["bytesFromClient"] = to_daemon.passed


def _end_to_end(headers: Headers, newest: Version | None) -> list[tuple[str, str]]:
    """The daemon's headers for the client, with the API version both sides speak."""
    passed = [(k, v) for k, v in headers if k.lower() not in _CONNECTION_HEADERS]
    if newest is None:
        return passed
    return [(k, format_version(newest) if k.lower() == "api-version" else v) for k, v in passed]


async def _relay(
    conn: _Connection, call: _Call, upstream: Upstream, response: Response, answer: _Answer
) -> bool:
    """Pass the daemon's answer on. False when the connection has to close."""
    request, path, slot, allowed = call.request, call.path, call.slot, call.allowed
    newest = shared_version(response.headers)
    if newest is None and response.status == 200 and path in UNVERSIONED:
        raise DaemonError("the Docker daemon answered without an Api-Version")
    headers = _end_to_end(response.headers, newest)
    keep = call.keep_alive
    content: bytes | None = None
    chunked = False
    if newest is not None and response.status == 200 and path == "/version":
        content = _pin_version(await upstream.read(response), newest)
    elif slot is not None:
        content = await upstream.read(response)
        await call.resources.answered(slot, response.status, content, call.audit_id)
    elif allowed is not None and allowed.rewrite is not None and response.status in (200, 201):
        content = allowed.rewrite(await upstream.read(response))
    elif allowed is not None and allowed.removes is not None and response.status == 204:
        # Before the answer, so that the client can use the ports again at once.
        await call.resources.remove_ingress(call.session, allowed.removes, call.audit_id)
    if content is not None:
        headers = [(k, v) for k, v in headers if k.lower() != "content-length"]
        headers.append(("Content-Length", str(len(content))))
    elif response.framing == "chunked" and request.http11:
        chunked = True
        headers.append(("Transfer-Encoding", "chunked"))
    elif not isinstance(response.framing, int):
        keep = False
    if not keep:
        headers.append(("Connection", "close"))

    writer = conn.writer
    answer.status = response.status
    writer.write(encode_response_head(response.status, response.reason, headers))
    if content is not None:
        writer.write(content)
        answer.sent = len(content)
    else:
        async for data in upstream.body(response):
            writer.write(encode_chunk(data) if chunked else data)
            answer.sent += len(data)
            await writer.drain()
    if chunked:
        writer.write(encode_chunk(b""))
    await writer.drain()
    return keep


def _pin_version(content: bytes, newest: Version) -> bytes:
    """The answer of `/version` with the proxy's API range, also in the component details, which
    are what `docker version` prints."""
    try:
        data = json.loads(content)
        details = [part["Details"] for part in data.get("Components") or () if part.get("Details")]
        for part in (data, *details):
            for key, version in (("ApiVersion", newest), ("MinAPIVersion", MIN_API)):
                if key in part:
                    part[key] = format_version(version)
    except (ValueError, TypeError, AttributeError, RecursionError) as exc:
        raise DaemonError("the Docker daemon's version answer is not usable") from exc
    return json.dumps(data, separators=(",", ":")).encode("ascii")


async def _read_request_body(conn: _Connection, request: Request) -> bytes | None:
    if request.framing is None:
        return None
    async with asyncio.timeout(IDLE):
        return await read_body(conn.reader, request.framing, MAX_BODY)


async def _send_message(
    conn: _Connection, request: Request | None, status: int, message: str, *, keep: bool
) -> None:
    """An answer of the proxy's own, in the daemon's error format."""
    content = json.dumps({"message": message}).encode("ascii") + b"\n"
    headers = [("Content-Type", "application/json"), ("Content-Length", str(len(content)))]
    if not keep:
        headers.append(("Connection", "close"))
    head = encode_response_head(status, reason_phrase(status), headers)
    is_head = request is not None and request.method == "HEAD"
    conn.writer.write(head if is_head else head + content)
    await conn.writer.drain()


async def _linger(conn: _Connection) -> None:
    """Drop what the client still sends: closing at once could cost it the answer."""
    # An OSError is a client that is gone, or the timeout.
    with contextlib.suppress(OSError):
        conn.writer.write_eof()
        async with asyncio.timeout(LINGER):
            while await conn.reader.read(64 * 1024):
                pass
