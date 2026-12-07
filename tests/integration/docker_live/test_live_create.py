"""`docker create` through `docker.sock` to the real daemon."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from tests.support.brokerthread import BrokerThread
from tests.support.dockerfx import FakeSessions, agent_session
from tests.support.dockerlive import LiveDocker
from tests.support.dockerpolicyfx import IMAGE, make_docker_env, make_project

pytestmark = pytest.mark.docker_live

BIND_VOLUME = "type=volume,dst=/d,volume-opt=type=none,volume-opt=o=bind,volume-opt=device=/"


@contextmanager
def proxy(live: LiveDocker, root: Path, image: str) -> Iterator[Path]:
    """The `docker.sock` of a broker whose one profile lists `image`."""
    project = Path(os.path.realpath(make_project(root)))
    env = make_docker_env(
        root,
        scoped=[project],
        daemon=os.fspath(live.socket),
        profiles={"shared": {"images": [image]}},
        docker_sessions=FakeSessions(agent_session(project)),
        docker_install_id=live.install_id,
    )
    with BrokerThread(env):
        yield env.config.docker_socket


@pytest.mark.parametrize(
    ("flags", "key"),
    [
        (("-v", "/:/h"), "Binds"),
        (("--privileged",), "Privileged"),
        (("--cap-add", "SYS_ADMIN"), "CapAdd"),
        (("--device", "/dev/null"), "Devices"),
        (("--pid", "host"), "PidMode"),
        (("--ipc", "host"), "IpcMode"),
        (("--network", "host"), "NetworkMode"),
        (("--mount", BIND_VOLUME), "Mounts"),
        (("--security-opt", "seccomp=unconfined"), "SecurityOpt"),
        (("--sysctl", "net.ipv4.ip_forward=1"), "Sysctls"),
        (("--log-driver", "syslog"), "LogConfig.Type"),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
def test_a_dangerous_flag_is_refused(
    live: LiveDocker, shortdir: Path, flags: tuple[str, ...], key: str
) -> None:
    with proxy(live, shortdir, IMAGE) as host:
        done = live.docker("create", *flags, "alpine:3.22", "true", host=host, check=False)
    assert done.returncode != 0
    assert "modgudr: " in done.stderr
    # The flag's own key, so that no other refusal passes for it.
    assert f"HostConfig.{key}" in done.stderr
    assert live.labelled("containers") == []


def test_a_created_container_is_on_an_isolated_network(live: LiveDocker, shortdir: Path) -> None:
    digest = live.pull("alpine:3.22")
    with proxy(live, shortdir, f"docker.io/library/alpine:3.22@{digest}") as host:
        created = live.docker("create", "alpine:3.22", "true", host=host).stdout.strip()
    assert live.labelled("containers") == [created]
    _, _, body = live.api("GET", f"/containers/{created}/json")
    container = json.loads(body)
    labels = container["Config"]["Labels"]
    assert labels["modgudr.broker"] == live.install_id
    assert (labels["modgudr.owner"], labels["modgudr.session"]) == ("key-a", "s-a")
    assert (labels["modgudr.profile"], labels["modgudr.role"]) == ("shared", "workload")
    (name,) = container["NetworkSettings"]["Networks"]
    assert container["HostConfig"]["NetworkMode"] == name
    _, _, body = live.api("GET", f"/networks/{name}")
    network = json.loads(body)
    assert live.labelled("networks") == [network["Id"]]
    assert network["Internal"] is True
    assert network["Options"]["com.docker.network.bridge.gateway_mode_ipv4"] == "isolated"
