"""Exec instances: the bodies of their requests, and which session created which.

An exec id works without its container, and the daemon does not know whose it is. So the proxy
remembers the ids it handed out, and to a session every other id does not exist. A broker restart
forgets them all.
"""

from __future__ import annotations

import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import cast

from pydantic import BaseModel, ValidationError

from .daemon import DaemonError
from .identity import AgentSession
from .jsonbody import (
    BodyError,
    Check,
    boolean,
    console_size,
    empty,
    object_of,
    parse_object,
    string,
    strings,
)
from .refusal import Refusal

RULE = "exec"

_CREATE: Mapping[str, Check] = {
    **dict.fromkeys(("AttachStdin", "AttachStdout", "AttachStderr", "Tty"), boolean),
    "ConsoleSize": console_size,
    "Env": strings,
    "Cmd": strings,
    "User": string,
    "WorkingDir": string,
    **dict.fromkeys(("DetachKeys", "Detach", "Privileged"), empty),
}

_START: Mapping[str, Check] = {"Detach": boolean, "Tty": boolean, "ConsoleSize": console_size}


class _Created(BaseModel):
    Id: str


@dataclass(frozen=True)
class _Exec:
    session_key: str
    container: str


class Execs:
    """The exec instances created through this broker."""

    def __init__(self) -> None:
        self._by_id: dict[str, _Exec] = {}

    def remember(self, content: bytes, *, session: AgentSession, container: str) -> bytes:
        """Take the daemon's answer to an exec create. Returns it for the client. Raises
        DaemonError when it is not usable."""
        try:
            exec_id = _Created.model_validate_json(content).Id
        except ValidationError as exc:
            raise DaemonError("the Docker daemon's answer is not usable") from exc
        self._by_id[exec_id] = _Exec(session.key, container)
        return content

    def check(self, session: AgentSession, exec_id: str) -> None:
        """Raises Refusal (404) unless the session created this exec instance."""
        found = self._by_id.get(exec_id)
        if found is None or found.session_key != session.key:
            # The daemon's own text, as for a container.
            raise Refusal(404, "ownership", f"No such exec instance: {exec_id}")


def check_create(body: bytes) -> dict[str, object]:
    """What the daemon gets for the client's body of an exec create. Raises Refusal."""
    return _check(body, _CREATE)


def check_start(body: bytes) -> dict[str, object]:
    """What the daemon gets for the client's body of an exec start. Raises Refusal."""
    return _check(body, _START)


def audit_fields(created: Mapping[str, object]) -> dict[str, object]:
    """What the audit says of a checked exec create: never the value of an `Env` entry."""
    command = cast("Sequence[str]", created.get("Cmd", ()))
    env = cast("Sequence[str]", created.get("Env", ()))
    return {
        "statement": shlex.join(command),
        "user": created.get("User"),
        "workingDir": created.get("WorkingDir"),
        "envNames": [entry.partition("=")[0] for entry in env],
    }


def _check(body: bytes, keys: Mapping[str, Check]) -> dict[str, object]:
    try:
        given = parse_object(body)
    except (ValueError, RecursionError) as exc:
        raise Refusal(400, RULE, f"modgudr: the body is not usable: {exc}") from exc
    try:
        return cast("dict[str, object]", object_of(keys)(given, "", None))
    except BodyError as exc:
        raise Refusal(403, RULE, f"modgudr: {exc}") from exc
