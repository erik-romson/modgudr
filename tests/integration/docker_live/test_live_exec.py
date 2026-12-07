"""`docker exec` and an attached `docker run` through `docker.sock` with the real daemon."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tests.support.brokerthread import BrokerThread
from tests.support.dockerfx import FakeSessions, agent_session
from tests.support.dockerlive import LiveDocker
from tests.support.dockerpolicyfx import make_docker_env, make_project

pytestmark = pytest.mark.docker_live


def test_exec_and_attached_run(live: LiveDocker, shortdir: Path) -> None:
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
        run = live.docker("run", "-d", "alpine:3.22", "sleep", "300", host=host)
        container = run.stdout.strip()

        # A script through stdin, as for a database client.
        script = "cat > /tmp/x.sql; wc -c < /tmp/x.sql"
        command = ("exec", "-i", container, "sh", "-c", script)
        done = live.docker(*command, host=host, stdin="select 1 from dual;\n")
        assert done.stdout.strip() == "20"
        failed = live.docker("exec", container, "sh", "-c", "exit 3", host=host, check=False)
        assert failed.returncode == 3, failed.stderr

        hi = live.docker("run", "--rm", "alpine:3.22", "echo", "hi", host=host)
        assert hi.stdout == "hi\n"
        assert live.labelled("containers") == [container]
        text = "a line of input\n" * 20_000
        cat = live.docker("run", "--rm", "-i", "alpine:3.22", "cat", host=host, stdin=text)
        assert cat.stdout == text
        assert live.labelled("containers") == [container]
