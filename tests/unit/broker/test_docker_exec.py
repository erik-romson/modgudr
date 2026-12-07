"""The bodies of exec create and exec start, their audit fields, and who owns an exec id."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from modgudr.broker.audit import STATEMENT_LIMIT, AuditWriter, new_audit_id
from modgudr.broker.docker.daemon import DaemonError
from modgudr.broker.docker.execs import Execs, audit_fields, check_create, check_start
from modgudr.broker.docker.refusal import Refusal
from modgudr.broker.scrub import Scrubber
from tests.support.brokerfx import audit_text, read_audit
from tests.support.dockerfx import agent_session

A = agent_session(Path("/work"))
B = agent_session(Path("/work"), "b")


def encoded(body: object) -> bytes:
    return body if isinstance(body, bytes) else json.dumps(body).encode()


# --- the bodies ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"Cmd": ["id"], "Env": ["PGPASSWORD=hunter2"]},
        {"AttachStdin": True, "AttachStdout": True, "AttachStderr": False, "Tty": True},
        {"Tty": True, "ConsoleSize": [24, 80]},
        {"User": "1000:1000", "WorkingDir": "/work"},
    ],
)
def test_an_allowed_create_is_forwarded_as_it_is(body: dict[str, object]) -> None:
    assert check_create(encoded(body)) == body


@pytest.mark.parametrize("key", ["DetachKeys", "Detach", "Privileged"])
@pytest.mark.parametrize("value", [None, False, ""])
def test_what_may_only_be_empty_is_not_forwarded(key: str, value: object) -> None:
    assert check_create(encoded({"Cmd": ["id"], key: value})) == {"Cmd": ["id"]}


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ({"Privileged": True}, "Privileged is not allowed"),
        ({"Detach": True}, "Detach is not allowed"),
        ({"DetachKeys": "ctrl-x"}, "DetachKeys is not allowed"),
        ({"privileged": True}, "privileged is not a known key"),
        ({"cmd": ["id"]}, "cmd is not a known key"),
        ({"Container": "x"}, "Container is not a known key"),
        ({"Cmd": "id"}, "Cmd: expected a list"),
        ({"Cmd": [1]}, "Cmd[0]: expected a string"),
        ({"Env": {"A": "b"}}, "Env: expected a list"),
        ({"Tty": 1}, "Tty: expected true or false"),
        ({"User": 0}, "User: expected a string"),
        ({"ConsoleSize": [24]}, "ConsoleSize: expected a height and a width"),
        ({"ConsoleSize": [24, -1]}, "ConsoleSize[1]: expected 0 or more"),
    ],
)
def test_a_refused_create(body: object, message: str) -> None:
    with pytest.raises(Refusal) as caught:
        check_create(encoded(body))
    assert (caught.value.status, caught.value.rule) == (403, "exec")
    assert str(caught.value) == f"modgudr: {message}"


def test_a_refusal_does_not_show_env_values() -> None:
    with pytest.raises(Refusal) as caught:
        check_create(encoded({"Env": ["PGPASSWORD=hunter2", 1], "Privileged": True}))
    assert "hunter2" not in str(caught.value)


@pytest.mark.parametrize("check", [check_create, check_start])
@pytest.mark.parametrize(
    "body",
    [b"", b"{", b"[]", b"null", b'{"Tty":false,"Tty":true}', b'{"Tty":NaN}', b'{"\xff":1}'],
)
def test_an_unusable_body_is_400(check: Callable[[bytes], object], body: bytes) -> None:
    with pytest.raises(Refusal) as caught:
        check(body)
    assert (caught.value.status, caught.value.rule) == (400, "exec")


def test_the_start_body() -> None:
    body = {"Detach": False, "Tty": True, "ConsoleSize": [24, 80]}
    assert check_start(encoded(body)) == body
    assert check_start(b"{}") == {}
    for refused in ({"Privileged": False}, {"detach": True}, {"Detach": "true"}, {"Cmd": ["id"]}):
        with pytest.raises(Refusal) as caught:
            check_start(encoded(refused))
        assert caught.value.status == 403


# --- the audit -----------------------------------------------------------------------------------


async def test_the_audit_names_env_entries_without_their_values(tmp_path: Path) -> None:
    directory = tmp_path / "audit"
    writer = AuditWriter(directory, Scrubber())
    await writer.start()
    body = {
        "Cmd": ["sh", "-c", "echo 'a b'"],
        "Env": ["PGPASSWORD=hunter2", "EQUALS=x=hunter3", "BARE"],
        "User": "app",
        "WorkingDir": "/work",
    }
    long = {"Cmd": ["x" * (STATEMENT_LIMIT + 1)]}
    for created in (body, long):
        fields = audit_fields(check_create(encoded(created)))
        await writer.decision(new_audit_id(), **fields)
    await writer.close()

    first, second = read_audit(directory)
    assert first["statement"] == """sh -c 'echo '"'"'a b'"'"''"""
    assert (first["user"], first["workingDir"]) == ("app", "/work")
    assert first["envNames"] == ["PGPASSWORD", "EQUALS", "BARE"]
    assert "hunter" not in audit_text(directory)
    statement = second["statement"]
    assert isinstance(statement, dict)
    assert statement["size"] == STATEMENT_LIMIT + 1
    assert (second["user"], second["workingDir"], second["envNames"]) == (None, None, [])


# --- who owns an exec id -------------------------------------------------------------------------


def test_an_exec_id_is_its_sessions_own() -> None:
    execs = Execs()
    content = b'{"Id":"e1"}'
    assert execs.remember(content, session=A, container="c1") == content
    execs.check(A, "e1")
    for session, exec_id in ((B, "e1"), (A, "e"), (A, "e2")):
        with pytest.raises(Refusal) as caught:
            execs.check(session, exec_id)
        assert (caught.value.status, caught.value.rule) == (404, "ownership")
        assert str(caught.value) == f"No such exec instance: {exec_id}"


@pytest.mark.parametrize("content", [b"", b"[]", b"{}", b'{"Id":1}'])
def test_an_answer_without_an_exec_id_is_not_usable(content: bytes) -> None:
    with pytest.raises(DaemonError):
        Execs().remember(content, session=A, container="c1")
