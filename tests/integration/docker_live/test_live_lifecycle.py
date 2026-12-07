"""A container's life through `docker.sock` with the real daemon and the `docker` command."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tests.support.brokerthread import BrokerThread
from tests.support.dockerfx import FakeSessions, agent_session
from tests.support.dockerlive import LiveDocker
from tests.support.dockerpolicyfx import make_docker_env, make_project

pytestmark = pytest.mark.docker_live


def test_run_logs_inspect_stop_and_remove(live: LiveDocker, shortdir: Path) -> None:
    digest = live.pull("alpine:3.22")
    project = Path(os.path.realpath(make_project(shortdir)))
    env = make_docker_env(
        shortdir,
        scoped=[project],
        daemon=os.fspath(live.socket),
        profiles={"shared": {"images": [f"docker.io/library/alpine:3.22@{digest}"]}},
        docker_sessions=FakeSessions(agent_session(project)),
        docker_install_id=live.install_id,
    )
    with BrokerThread(env):
        host = env.config.docker_socket
        script = "echo ready && exec sleep 30"
        run = live.docker("run", "-d", "alpine:3.22", "sh", "-c", script, host=host)
        container = run.stdout.strip()

        def listed() -> list[str]:
            return live.docker("ps", "--no-trunc", "--quiet", host=host).stdout.split()

        assert listed() == [container]
        inspected = live.docker("inspect", container[:12], host=host)
        assert json.loads(inspected.stdout)[0]["Id"] == container
        # Following a stopped container ends by itself.
        live.docker("stop", "-t", "1", container, host=host)
        assert listed() == []
        assert live.docker("logs", container, host=host).stdout == "ready\n"
        assert live.docker("logs", "--follow", container, host=host).stdout == "ready\n"
        assert live.docker("wait", container, host=host).stdout.strip().isdigit()
        live.docker("rm", "-f", container, host=host)
        gone = live.docker("container", "inspect", container, host=host, check=False)
        assert gone.returncode != 0
    assert live.labelled("containers") == []
