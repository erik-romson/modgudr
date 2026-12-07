"""A Testcontainers PostgreSQL test (Java, in `testcontainers/`) through `docker.sock`.

Testcontainers finds the database's port in the rewritten `inspect` answer. Two of its defaults are
changed: Ryuk is off, and `useFilter` in the `pom.xml` keeps it from listing the daemon's images.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any, cast

import pytest

from modgudr.broker.docker import front
from modgudr.broker.docker.create import CreateContext, CreatePlan, check_create
from modgudr.broker.docker.refusal import Refusal
from tests.support.brokerfx import read_audit
from tests.support.brokerthread import BrokerThread
from tests.support.dockerfx import FakeSessions, agent_session
from tests.support.dockerlive import LiveDocker, needs_testcontainers
from tests.support.dockerpolicyfx import make_docker_env, make_project

pytestmark = [pytest.mark.docker_live, needs_testcontainers]

ROOT = Path(__file__).parents[3]
MAVEN_PROJECT = Path(__file__).with_name("testcontainers")
FIXTURE = ROOT / "tests" / "data" / "docker" / "testcontainers-create.json"
#: What Testcontainers sent in the last run, to copy over an outdated FIXTURE. Git-ignored.
CAPTURED = ROOT / "tmp" / "docker-live" / "testcontainers-create.json"
SESSION_LABEL = "org.testcontainers.sessionId"


def run_maven(live: LiveDocker, host: Path) -> subprocess.CompletedProcess[str]:
    """`mvn test`. Java does not take its home from HOME; with `user.home` neither Maven's settings,
    which can hold credentials, nor `~/.testcontainers.properties` is the developer's."""
    return subprocess.run(
        ["mvn", "-q", f"-Dmaven.repo.local={ROOT / 'tmp' / 'm2'}", "test"],
        cwd=MAVEN_PROJECT,
        env={
            **live.environ(host),
            "JAVA_TOOL_OPTIONS": f"-Duser.home={live.config}",
            "TESTCONTAINERS_RYUK_DISABLED": "true",
        },
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=1800,
        check=False,
    )


def capture(body: bytes) -> str:
    """Save a create body as a fixture, with a fixed session id."""
    given = json.loads(body)
    if SESSION_LABEL in (given.get("Labels") or {}):
        given["Labels"][SESSION_LABEL] = "SESSION_ID"
    text = json.dumps(given, indent=2) + "\n"
    CAPTURED.parent.mkdir(parents=True, exist_ok=True)
    CAPTURED.write_text(text, encoding="utf-8")
    return text


def key_paths(value: object, path: str = "") -> set[str]:
    if isinstance(value, list):
        items = cast("list[object]", value)
        return {found for item in items for found in key_paths(item, f"{path}[]")}
    if not isinstance(value, dict):
        return set()
    paths: set[str] = set()
    for key, entry in cast("dict[str, object]", value).items():
        paths |= {f"{path}/{key}"} | key_paths(entry, f"{path}/{key}")
    return paths


def request_log(records: Sequence[dict[str, Any]]) -> str:
    return "\n".join(
        f"{r['type']} {r['method']} {r['path']} {r.get('message', '')}"
        for r in records
        if "method" in r
    )


def test_postgresql(live: LiveDocker, shortdir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bodies: list[bytes] = []

    def recorded(body: bytes, ctx: CreateContext) -> CreatePlan | Refusal:
        bodies.append(body)
        return check_create(body, ctx)

    monkeypatch.setattr(front, "check_create", recorded)
    postgres, python = (
        f"docker.io/library/{image}@{live.pull(image)}"
        for image in ("postgres:17-alpine", "python:3.13-alpine")
    )
    project = Path(os.path.realpath(make_project(shortdir)))
    env = make_docker_env(
        shortdir,
        scoped=[project],
        daemon=os.fspath(live.socket),
        profiles={"db": {"images": [postgres]}},
        ceiling={"forwarderImage": python},
        docker_sessions=FakeSessions(agent_session(project)),
        docker_install_id=live.install_id,
    )
    with BrokerThread(env):
        done = run_maven(live, env.config.docker_socket)
    captured = [capture(body) for body in bodies]
    records = read_audit(env.audit_dir)
    assert done.returncode == 0, f"{request_log(records)}\n{done.stdout}"

    decided = {
        (r["method"], re.sub(r"^/containers/[0-9a-f]{64}", "/containers/ID", str(r["path"])))
        for r in records
        if r["type"] == "decision" and r.get("channel") == "docker"
    }
    assert {
        ("POST", "/containers/create"),
        ("POST", "/containers/ID/start"),
        ("GET", "/containers/ID/json"),
        ("GET", "/containers/ID/logs"),
    } <= decided
    # The image is there already.
    assert ("POST", "/images/create") not in decided

    (body,) = captured
    fixture = FIXTURE.read_text(encoding="utf-8")
    assert key_paths(json.loads(body)) == key_paths(json.loads(fixture)), (
        f"{FIXTURE} is out of date.\nTestcontainers sent:\n{body}\nThe fixture:\n{fixture}"
    )
