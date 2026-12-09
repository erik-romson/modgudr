"""The cleanup on the real daemon: nothing of an ended session is left there."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from modgudr.broker.docker import labels
from modgudr.broker.docker.identity import AgentSession
from tests.support.brokerfx import BrokerEnv, read_audit
from tests.support.brokerthread import BrokerThread
from tests.support.dockerfx import FakeSessions, agent_session
from tests.support.dockerlive import LiveDocker, build_context
from tests.support.dockerpolicyfx import make_docker_env, make_project

pytestmark = pytest.mark.docker_live

IMAGE = "python:3.13-alpine"
BASE = "alpine:3.22"


def test_an_ended_session_leaves_nothing(live: LiveDocker, shortdir: Path) -> None:
    image = f"docker.io/library/{IMAGE}@{live.pull(IMAGE)}"
    project = Path(os.path.realpath(make_project(shortdir)))
    session = agent_session(project)
    sessions = FakeSessions(session)
    env = make_docker_env(
        shortdir,
        scoped=[project],
        daemon=os.fspath(live.socket),
        profiles={"p1": {"images": [image], "egress": ["example.com:443"]}},
        ceiling={"forwarderImage": image},
        docker_sessions=sessions,
        docker_install_id=live.install_id,
    )
    with BrokerThread(env):
        live.docker("run", "-d", IMAGE, "sleep", "600", host=env.config.docker_socket)
        # The workload, the exit and the door; the profile network and the outside network.
        assert len(live.labelled("containers")) == 3
        assert len(live.labelled("networks")) == 2

        sessions.end(session)
        deadline = time.monotonic() + 2 * env.config.watchdog_interval

        def ended() -> bool:
            return any(r["type"] == "docker.session" for r in read_audit(env.audit_dir))

        while live.labelled("containers") or live.labelled("networks") or not ended():
            assert time.monotonic() < deadline, "the session's resources are still there"
            time.sleep(0.1)


def session_records(env: BrokerEnv) -> list[dict[str, object]]:
    return [r for r in read_audit(env.audit_dir) if r["type"] == "docker.session"]


def built_images(live: LiveDocker, session: AgentSession) -> set[str]:
    """The ids of the images, the stages too, that `session` built."""
    found: set[str] = set()
    for item in live.images():
        item_labels: dict[str, str] = item["Labels"] or {}
        if item_labels.get(labels.IMAGE_OWNER) == session.key:
            found.add(item["Id"])
    return found


def test_a_start_removes_what_ended_sessions_built(live: LiveDocker, shortdir: Path) -> None:
    image = f"docker.io/library/{BASE}@{live.pull(BASE)}"
    status, _, body = live.api("GET", f"/images/{BASE}/json")
    assert status == 200, body
    base = json.loads(body)["Id"].removeprefix("sha256:")
    project = Path(os.path.realpath(make_project(shortdir)))
    gone, kept = agent_session(project, "gone"), agent_session(project, "kept")
    for session in (gone, kept):
        marks = labels.stage_marks(live.install_id, session, "p1")
        mark_line = " ".join(f'{key}="{value}"' for key, value in marks.items())
        dockerfile = f"FROM {base}\nLABEL {mark_line}\nCOPY a /a\n"
        context = build_context(dockerfile, {"a": session.key.encode()})
        built = live.build(context, labels=labels.done_marks("shop-server:local", 1))
        assert built.status == 200 and not built.error, built
    removable, stay = built_images(live, gone), built_images(live, kept)
    # A stage's image and the finished one, at least.
    assert len(removable) >= 2 and len(stay) >= 2

    sessions = FakeSessions(kept)
    sessions.end(gone)
    env = make_docker_env(
        shortdir,
        scoped=[project],
        daemon=os.fspath(live.socket),
        profiles={"p1": {"images": [image]}},
        ceiling={"forwarderImage": image},
        docker_sessions=sessions,
        docker_install_id=live.install_id,
    )
    with BrokerThread(env):
        deadline = time.monotonic() + 60
        while built_images(live, gone) or not session_records(env):
            assert time.monotonic() < deadline, "the ended session's images are still there"
            time.sleep(0.1)
        assert built_images(live, kept) == stay
    (record,) = session_records(env)
    assert (record["sessionKey"], record["removed"]) == (gone.key, {"image": len(removable)})
