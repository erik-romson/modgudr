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
from collections.abc import Callable, Collection, Coroutine, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import cast

from ..audit import AuditUnavailable, AuditWriter, new_audit_id
from ..server import Channel, SupportsGetsockopt
from . import containers, hijack, labels, pulls
from .builds import (
    STAGE_ROUND,
    STAGES_REMOVED,
    TAIL,
    BuildPlan,
    LastNumbers,
    base_images,
    check_build,
    daemon_query,
    decision_fields,
    error_message,
    next_number,
    output_failed,
    remove_stages,
    remove_superseded,
    session_builds,
    stream_message,
    volume_line,
)
from .cleanup import Cleanup
from .context import BuildContext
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
    own_head,
    parse_version,
    shared_version,
)
from .dockerfile import Dockerfile, read_dockerfile
from .execs import Execs
from .http import (
    MAX_BODY,
    UPGRADE,
    Framing,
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
from .jsonbody import parse_object
from .model import DockerBuilds, DockerPolicy, Profile
from .profiles import ProfileRefused, build_name, effective_profiles
from .refusal import Refusal
from .resources import Resources, Slot
from .trust import TrustStore

log = logging.getLogger("modgudr.broker")

#: How long a connection may take to deliver its next request.
IDLE = 30.0
#: How long a client may go on sending after it was refused.
LINGER = 2.0
#: How often a raw stream or a build looks whether its session still runs.
SESSION_POLL = 1.0

#: Seconds in a minute of `docker.builds.timeoutMinutes`; a test makes it shorter.
MINUTE = 60.0

NO_SESSION = (
    "no Claude Code session was found for this connection; see `modgudr doctor --agent claude`"
)
NO_BUILDS = "builds are not allowed: the company file has no docker.builds"
BUILD_RUNNING = "a build of this session is still running; start the next one when it has ended"

#: The paths that also work without an API version.
UNVERSIONED = frozenset({"/_ping", "/version"})
CREATE = "/containers/create"
BUILD = "/build"
ROUTES = frozenset(
    {
        ("GET", "/_ping"),
        ("HEAD", "/_ping"),
        ("GET", "/version"),
        ("GET", "/info"),
        ("POST", CREATE),
        ("POST", BUILD),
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


@dataclass(frozen=True)
class _Build:
    """A build that passed the checks that come before its body."""

    audit_id: str
    session: AgentSession
    request: Request
    #: How the request's body, the build context, ends.
    framing: Framing
    plan: BuildPlan
    limits: DockerBuilds
    #: When its time is up, on the event loop's clock. It runs from the request's head.
    deadline: float

    @property
    def too_long(self) -> str:
        return _too_long(self.limits)


class _BuildSlot:
    """The one build that a session may have at a time. It lives in memory only."""

    def __init__(self, running: set[str], key: str) -> None:
        """Raises Refusal (409) while the session has a build."""
        if key in running:
            raise Refusal(409, "build", f"modgudr: {BUILD_RUNNING}")
        running.add(key)
        self._running = running
        self._key = key
        self._held = True

    def release(self) -> None:
        """Free the slot, once: by then another build of the session may hold it."""
        if self._held:
            self._held = False
            self._running.discard(self._key)


class _BuildAnswer:
    """The answer to a build: a message of the broker's, the daemon's answer, or the daemon's
    output as a stream after lines of the broker's own. The slot is free before its last byte: the
    agent starts its next build the moment the client has the answer."""

    def __init__(self, conn: _Connection, request: Request, slot: _BuildSlot) -> None:
        self._conn = conn
        self._request = request
        self._slot = slot
        self._chunked = request.http11
        self.answer = _Answer()
        #: Whether the head of a stream is out.
        self.streaming = False

    def start(self, reason: str, headers: Iterable[tuple[str, str]]) -> None:
        """Send the head of a stream, with the daemon's end-to-end headers."""
        passed = [(name, value) for name, value in headers if name.lower() != "content-length"]
        if self._chunked:
            passed.append(("Transfer-Encoding", "chunked"))
        passed.append(("Connection", "close"))
        self._conn.writer.write(encode_response_head(200, reason, passed))
        self.answer.status = 200
        self.streaming = True

    async def write(self, data: bytes) -> None:
        self._conn.writer.write(encode_chunk(data) if self._chunked else data)
        self.answer.sent += len(data)
        await self._conn.writer.drain()

    async def end(self) -> None:
        """End the stream."""
        self._slot.release()
        if self._chunked:
            self._conn.writer.write(encode_chunk(b""))
        await self._conn.writer.drain()

    async def whole(self, response: Response, content: bytes) -> None:
        """Pass on an answer of the daemon's that is no stream."""
        self._slot.release()
        headers = [
            (name, value)
            for name, value in _end_to_end(response.headers, shared_version(response.headers))
            if name.lower() != "content-length"
        ]
        headers += [("Content-Length", str(len(content))), ("Connection", "close")]
        self.answer.status = response.status
        self.answer.sent = len(content)
        self._conn.writer.write(encode_response_head(response.status, response.reason, headers))
        self._conn.writer.write(content)
        await self._conn.writer.drain()

    async def fail(self, status: int, message: str) -> None:
        """Say why the build failed: as the stream's last message once it has begun, else as an
        answer with `status`."""
        if self.streaming:
            await self.write(error_message(message))
            await self.end()
        elif self.answer.status is None:
            self._slot.release()
            self.answer.status = status
            await _send_message(self._conn, self._request, status, message, keep=False)

    async def stop(self, message: str) -> None:
        """End the answer with `message` as the stream's last message, whatever has come so far,
        so that `docker build` fails with that reason."""
        if self.answer.status is None:
            self.start(reason_phrase(200), [("Content-Type", "application/json")])
        if self.streaming:
            await self.write(error_message(message))
            await self.end()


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
        self._numbers = LastNumbers(run_dir)
        self._cleanup = Cleanup(
            daemon=self._daemon,
            audit=audit,
            resources=self._resources,
            sessions=sessions,
            install_id=install_id,
            numbers=self._numbers,
            disconnect=self._disconnect,
        )
        self._cleaning: asyncio.Task[None] | None = None
        #: The open connections, each with its session's key.
        self._connections: dict[asyncio.Task[None], str | None] = {}
        #: The keys of the sessions that have a build.
        self._building: set[str] = set()
        #: How many builds of each session were sent to the daemon, since the broker started.
        self._builds_sent: dict[str, int] = {}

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
            # A build's time runs from here.
            started = asyncio.get_running_loop().time()
            api, path = _split_version(request.path)
            fields.update(method=request.method, path=path, apiVersion=api)
            route = containers.route(request.method, path)
            image = pulls.route(request.method, path)
            # A build's body is read only after its own checks.
            building = (request.method, path) == ("POST", BUILD)
            await self._audit.recover()
            session = self._check_peer(conn)
            if not request.expects_continue and not building:
                body = await _read_request_body(conn, request)
                complete = True
            profiles = await self._profiles(session)
            await self._check_version(api, path)
            if route is None and image is None and (request.method, path) not in ROUTES:
                message = f"{request.method} {path} is not allowed through docker.sock"
                raise Refusal(403, "route", f"modgudr: {message}")
            if not building:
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
                        image,
                        request,
                        profiles=profiles,
                        credentials=self._credentials,
                        builds=partial(
                            session_builds,
                            self._daemon,
                            self._numbers,
                            self.install_id,
                            session.key,
                        ),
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
            if building:
                return await self._build(
                    conn, request, audit_id, fields, session, profiles, started
                )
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
        keep = complete and request is not None and request.keep_alive
        await self._refuse(conn, request, refusal, audit_id, fields, complete=complete, keep=keep)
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
        built = await self._built_image(session, profiles, body or b"")
        context = CreateContext(session, self.install_id, profiles, self._policy.ceiling, built)
        plan = check_create(body or b"", context)
        if isinstance(plan, Refusal):
            raise plan
        return await self._resources.reserve(session, plan)

    async def _built_image(
        self, session: AgentSession, profiles: Mapping[str, Profile], body: bytes
    ) -> str | None:
        """The id of the newest image that the session built under the build name that the body's
        `Image` is. None when it is no build name; the body's other faults are `check_create`'s.
        Raises Refusal (404) when the session has not built it, and DaemonError."""
        try:
            image = parse_object(body).get("Image")
        except (ValueError, RecursionError):
            return None
        if not isinstance(image, str):
            return None
        try:
            named = build_name(profiles, image)
        except ProfileRefused as exc:
            raise Refusal(403, "image", f"modgudr: {exc}") from exc
        if named is None:
            return None
        found = await session_builds(self._daemon, self._numbers, self.install_id, session.key)
        newest = found.newest.get(named)
        if newest is None:
            raise Refusal(404, "image", f"No such image: {image}")
        return newest.id

    async def _refuse(
        self,
        conn: _Connection,
        request: Request | None,
        refusal: Refusal,
        audit_id: str,
        fields: Mapping[str, object],
        *,
        complete: bool,
        keep: bool,
    ) -> None:
        """Answer a refused request. `complete` says that nothing of it is left to read."""
        if refusal.status != 503:
            refusal = await self._record(refusal, audit_id, fields)
        await _send_message(conn, request, refusal.status, str(refusal), keep=keep)
        if not complete:
            await _linger(conn)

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
            if allowed is not None and allowed.images:
                return await self._remove_images(conn, call, answer)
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

    async def _remove_images(self, conn: _Connection, call: _Call, answer: _Answer) -> bool:
        """Forward the removal of the images of `call.allowed.images`, one request each, the oldest
        first. The client gets the answer of the first that the daemon does not remove, such as a
        409, or else that of the last."""
        allowed = call.allowed
        assert allowed is not None
        older = allowed.images[:-1]
        for image_id in older:
            each = replace(call, allowed=replace(allowed, path=f"/images/{image_id}"))
            async with self._daemon.connect() as upstream:
                response = await upstream.request(call.request.method, _encode(each))
                if response.status != 200:
                    return await _relay(conn, each, upstream, response, answer)
                await upstream.read(response)
        async with self._daemon.connect() as upstream:
            response = await upstream.request(call.request.method, _encode(call))
            return await _relay(conn, call, upstream, response, answer)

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

    # --- builds -----------------------------------------------------------------------------

    async def _build(
        self,
        conn: _Connection,
        request: Request,
        audit_id: str,
        fields: Mapping[str, object],
        session: AgentSession,
        profiles: Mapping[str, Profile],
        started: float,
    ) -> bool:
        """Serve `POST /build`. The connection closes after a build, so this returns False."""
        try:
            build = await self._check_build(request, audit_id, session, profiles, started)
            slot = _BuildSlot(self._building, session.key)
        except _BEFORE_FORWARDING as exc:
            return await self._refuse_build(conn, request, exc, audit_id, fields, complete=False)
        # From now on the session's end closes this connection, also while the context is read;
        # its stages go then, also those of a build that fails.
        self._cleanup.built(session.key, kept=False)
        try:
            refused = await self._build_in_slot(conn, build, fields, slot)
        finally:
            # By now the thread that read the context has ended and both files are closed.
            slot.release()
        if refused is not None:
            exc, complete = refused
            return await self._refuse_build(conn, request, exc, audit_id, fields, complete=complete)
        return False

    async def _check_build(
        self,
        request: Request,
        audit_id: str,
        session: AgentSession,
        profiles: Mapping[str, Profile],
        started: float,
    ) -> _Build:
        """The checks of a build that come before its body. Raises Refusal and DaemonError."""
        limits = self._policy.ceiling.builds
        if limits is None:
            raise Refusal(403, "build", f"modgudr: {NO_BUILDS}")
        framing = request.framing
        if framing is None:
            raise Refusal(400, "build", "modgudr: a build needs its context as the body")
        deadline = started + limits.timeoutMinutes * MINUTE
        try:
            async with asyncio.timeout_at(deadline):
                plan = await check_build(
                    self._daemon,
                    self._numbers,
                    self.install_id,
                    session.key,
                    request.query,
                    profiles,
                    self._policy.ceiling,
                    limits,
                )
        except TimeoutError:
            raise Refusal(408, "build", _too_long(limits)) from None
        return _Build(audit_id, session, request, framing, plan, limits, deadline)

    async def _build_in_slot(
        self, conn: _Connection, build: _Build, fields: Mapping[str, object], slot: _BuildSlot
    ) -> tuple[_Refused, bool] | None:
        """Receive and check the body, write the decision record, and run the build. Returns why
        it was refused before the decision record, and whether its body was read whole."""
        request, plan = build.request, build.plan
        complete = False
        try:
            context = BuildContext(self.run_dir)
        except Refusal as exc:
            return exc, complete
        with context:
            try:
                async with asyncio.timeout_at(build.deadline):
                    if request.expects_continue:
                        conn.writer.write(encode_response_head(100, reason_phrase(100), ()))
                    limit = build.limits.maxContext
                    await context.receive(conn.reader, build.framing, limit, IDLE)
                    complete = True
                    dockerfile = self._dockerfile(build, await context.read(plan.query.dockerfile))
                    audit = decision_fields(plan, dockerfile, context.size, context.sha256)
                    await self._audit.decision(build.audit_id, **fields, **audit)
            except TimeoutError:
                return Refusal(408, "build", build.too_long), complete
            except _BEFORE_FORWARDING as exc:
                return exc, complete
            await self._run_build(conn, build, context, dockerfile, slot)
        return None

    def _dockerfile(self, build: _Build, text: bytes) -> Dockerfile:
        """Raises Refusal."""
        query = build.plan.query
        marks = labels.stage_marks(self.install_id, build.session, query.profile_name)
        try:
            return read_dockerfile(
                text, query.profile, marks, query.target, query.buildargs, build.plan.arch
            )
        except ValueError as exc:
            # The marks hold a character that a Dockerfile cannot carry.
            raise Refusal(500, "build", f"modgudr: {exc}") from exc

    async def _refuse_build(
        self,
        conn: _Connection,
        request: Request,
        exc: _Refused,
        audit_id: str,
        fields: Mapping[str, object],
        *,
        complete: bool,
    ) -> bool:
        if isinstance(exc, HttpError):
            complete = False
        refusal = _refusal(exc)
        await self._refuse(conn, request, refusal, audit_id, fields, complete=complete, keep=False)
        return False

    async def _run_build(
        self,
        conn: _Connection,
        build: _Build,
        context: BuildContext,
        dockerfile: Dockerfile,
        slot: _BuildSlot,
    ) -> None:
        """Run a build that has its decision record and pass its output on, until it ends, its time
        is up, the client leaves, or the session or the broker ends. Each of those closes the
        daemon's connection, which stops the build. Writes the completion record."""
        started = time.monotonic()
        out = _BuildAnswer(conn, build.request, slot)
        record: dict[str, object] = {}
        try:
            async with asyncio.timeout_at(build.deadline):
                work = self._run(build, context, dockerfile, out, record)
                cause = await self._watch(conn, build.session, work)
            if cause is not None:
                record["endCause"] = cause
        except TimeoutError:
            record["endCause"] = "timeout"
            await out.stop(build.too_long)
        except asyncio.CancelledError:
            # The broker stops, or the cleanup closes the connections of an ended session.
            alive = self._sessions.alive(build.session.key)
            record["endCause"] = "shutdown" if alive else "session-end"
            raise
        finally:
            slot.release()
            if "endCause" in record:
                # It ended before its result was known.
                record.pop("result", None)
            if record.get("endCause") not in (None, "timeout"):
                # A client that does not read would hold up a normal close.
                conn.writer.transport.abort()
            await self._audit.completion(
                build.audit_id,
                channel=Channel.DOCKER.value,
                op="docker",
                status=out.answer.status,
                bytes=out.answer.sent,
                durationMs=int((time.monotonic() - started) * 1000),
                **record,
            )

    async def _watch(
        self, conn: _Connection, session: AgentSession, work: Coroutine[None, None, None]
    ) -> str | None:
        """Run `work` until it ends, the client leaves or the session ends. Returns the cause when
        `work` did not end by itself."""
        running = asyncio.create_task(work)
        gone = asyncio.create_task(_client_gone(conn))
        ended = asyncio.create_task(self._session_end(session))
        tasks = (running, gone, ended)
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            if running.done():
                try:
                    running.result()
                except ConnectionError:
                    # Only the client's side raises it: the daemon's raises DaemonError.
                    return "client"
                return None
            return "client" if gone.done() else "session-end"
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _run(
        self,
        build: _Build,
        context: BuildContext,
        dockerfile: Dockerfile,
        out: _BuildAnswer,
        record: dict[str, object],
    ) -> None:
        """The work of a build after its decision record: images, network, old stages, the
        daemon's build and its output, and the superseded images. `record` gets the result."""
        session, plan = build.session, build.plan
        query = plan.query
        try:
            images = await base_images(self._daemon, self._credentials, dockerfile)
            size = context.finish(dockerfile.text(images.ids))
            await self._resources.prepare_profile(
                session, query.profile_name, query.profile, build.audit_id
            )
            lines = [volume_line(path) for path in images.volumes]
            if await self._remove_old_stages(session.key, build.audit_id):
                lines.insert(0, STAGES_REMOVED)
            network = labels.network_name(session, query.profile_name)
            pairs = daemon_query(plan, dockerfile, next_number(plan.last), network)
            head = own_head("POST", BUILD, pairs, [("Content-Type", "application/x-tar")], size)
            async with self._daemon.connect() as upstream:
                response = await upstream.send(head, context.pieces())
                if response.status != 200:
                    content = await upstream.read(response)
                    record["result"] = "failed"
                    await out.whole(response, content)
                    return
                newest = shared_version(response.headers)
                out.start(response.reason, _end_to_end(response.headers, newest))
                for line in () if query.quiet else lines:
                    await out.write(stream_message(line))
                tail = b""
                async for data in upstream.body(response):
                    await out.write(data)
                    tail = (tail + data)[-TAIL:]
            if output_failed(tail):
                record["result"] = "failed"
                await out.end()
                return
            # This raises the name's last number to the new image's.
            builds = await session_builds(self._daemon, self._numbers, self.install_id, session.key)
            kept = await remove_superseded(builds, self._resources, build.audit_id)
            self._cleanup.built(session.key, kept=kept)
            record["result"] = "ok"
            await out.end()
        except (Refusal, DaemonError) as exc:
            message = str(exc) if isinstance(exc, Refusal) else f"modgudr: {exc}"
            record.update(result="failed", error=message)
            await out.fail(exc.status, message)

    async def _remove_old_stages(self, key: str, audit_id: str) -> bool:
        """Before every 10th build of a session, failed ones counted, remove its `building` images
        that no `done` image needs. Returns whether some went."""
        count = self._builds_sent.get(key, 0) + 1
        self._builds_sent[key] = count
        if count % STAGE_ROUND:
            return False
        return bool(
            await remove_stages(self._daemon, self._resources, self.install_id, key, audit_id)
        )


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


#: What fails a request before it is forwarded; each is answered with a refusal.
_Refused = Refusal | HttpError | DaemonError | AuditUnavailable
_BEFORE_FORWARDING = (Refusal, HttpError, DaemonError, AuditUnavailable)


def _refusal(exc: _Refused) -> Refusal:
    if isinstance(exc, AuditUnavailable):
        return Refusal(503, "audit", "modgudr: the audit log cannot be written")
    if isinstance(exc, HttpError):
        return Refusal(exc.status, "http", f"modgudr: {exc}")
    if isinstance(exc, DaemonError):
        return Refusal(502, "daemon", f"modgudr: {exc}")
    return exc


def _too_long(limits: DockerBuilds) -> str:
    minutes = limits.timeoutMinutes
    return f"modgudr: the build took longer than docker.builds.timeoutMinutes, {minutes} minutes"


def _split_version(path: str) -> tuple[str | None, str]:
    """The API version that starts `path`, as the client wrote it, and the rest."""
    first, slash, rest = path[1:].partition("/")
    if first[:1] == "v" and first[1:2].isdigit():
        return first[1:], slash + rest
    return None, path


async def _client_gone(conn: _Connection) -> None:
    """Return when the client has closed its side. What it sends meanwhile is dropped."""
    with contextlib.suppress(ConnectionError):
        while await conn.reader.read(64 * 1024):
            pass


async def _while_connected(conn: _Connection, exchange: Coroutine[None, None, bool]) -> bool:
    """Run `exchange` until it ends or the client closes, however silent the daemon is. What the
    client sends meanwhile is dropped: the answer to a stream is the connection's last."""
    relay = asyncio.create_task(exchange)
    left = asyncio.create_task(_client_gone(conn))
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
