"""`docker pull`, and the pull of `docker run`, through `docker.sock` with the real daemon."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tests.support.brokerthread import BrokerThread
from tests.support.dockerfx import FakeSessions, agent_session
from tests.support.dockerlive import LiveDocker
from tests.support.dockerpolicyfx import make_docker_env, make_project

pytestmark = pytest.mark.docker_live


def remove(live: LiveDocker, pinned: str) -> None:
    """Take the image off the real daemon."""
    for reference in ("alpine:3.22", pinned):
        live.docker("image", "rm", reference, check=False)
    left = live.docker("image", "inspect", pinned, check=False)
    assert left.returncode != 0, "something else on this daemon still holds the image"


def test_pull_and_run(live: LiveDocker, shortdir: Path) -> None:
    digest = live.pull("alpine:3.22")
    pinned = f"docker.io/library/alpine@{digest}"
    project = Path(os.path.realpath(make_project(shortdir)))
    env = make_docker_env(
        shortdir,
        scoped=[project],
        daemon=os.fspath(live.socket),
        profiles={"shared": {"images": [f"docker.io/library/alpine:3.22@{digest}"]}},
        docker_sessions=FakeSessions(agent_session(project)),
        docker_install_id=live.install_id,
    )
    try:
        with BrokerThread(env):
            host = env.config.docker_socket
            remove(live, pinned)
            live.docker("pull", "alpine:3.22", host=host)
            live.docker("image", "inspect", pinned)

            remove(live, pinned)
            live.docker("run", "--rm", "alpine:3.22", "true", host=host)
            live.docker("image", "inspect", pinned)
    finally:
        # The tag back, as the daemon had it after the first line.
        live.pull("alpine:3.22")
