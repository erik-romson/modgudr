"""The cleanup on the real daemon: nothing of an ended session is left there."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from tests.support.brokerfx import read_audit
from tests.support.brokerthread import BrokerThread
from tests.support.dockerfx import FakeSessions, agent_session
from tests.support.dockerlive import LiveDocker
from tests.support.dockerpolicyfx import make_docker_env, make_project

pytestmark = pytest.mark.docker_live

IMAGE = "python:3.13-alpine"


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
