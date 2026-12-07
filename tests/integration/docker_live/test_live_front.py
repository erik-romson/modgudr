"""The real `docker` command through `docker.sock` to the real daemon."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from modgudr.broker.docker.daemon import MAX_API, format_version, parse_version
from tests.support.brokerthread import BrokerThread
from tests.support.dockerfx import FakeSessions, agent_session
from tests.support.dockerlive import LiveDocker
from tests.support.dockerpolicyfx import make_docker_env, make_project

pytestmark = pytest.mark.docker_live


@pytest.fixture
def proxy(live: LiveDocker, shortdir: Path) -> Iterator[Path]:
    """The `docker.sock` of a broker in front of the real daemon."""
    project = Path(os.path.realpath(make_project(shortdir)))
    env = make_docker_env(
        shortdir,
        scoped=[project],
        daemon=os.fspath(live.socket),
        docker_sessions=FakeSessions(agent_session(project)),
        docker_install_id=live.install_id,
    )
    with BrokerThread(env):
        yield env.config.docker_socket


def test_docker_version(live: LiveDocker, proxy: Path) -> None:
    _, headers, _ = live.api("GET", "/_ping")
    theirs = parse_version(headers["Api-Version"])
    assert theirs is not None
    shared = format_version(min(MAX_API, theirs))
    text = live.docker("version", host=proxy).stdout
    assert "Server:" in text
    assert f"{shared} (minimum version 1.44)" in text
    version = live.docker("version", "--format", "{{.Server.APIVersion}}", host=proxy)
    assert version.stdout.strip() == shared


def test_docker_info(live: LiveDocker, proxy: Path) -> None:
    assert "Server Version:" in live.docker("info", host=proxy).stdout
