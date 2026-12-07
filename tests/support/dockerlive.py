"""Live Docker tests: the real daemon named by `MODGUDR_TEST_DOCKER`, and the `docker` command.

Every `docker` command runs with an empty `DOCKER_CONFIG` and `HOME`, so none reads `~/.docker`.
What a test creates carries its random install id and is removed through the daemon's API.
"""

from __future__ import annotations

import http.client
import json
import os
import secrets
import socket
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

import pytest

VARIABLE = "MODGUDR_TEST_DOCKER"
API = "/v1.44"

#: The Testcontainers test also needs Maven, and downloads its dependencies.
needs_testcontainers = pytest.mark.skipif(
    os.environ.get("MODGUDR_TEST_TESTCONTAINERS") != "1",
    reason="set MODGUDR_TEST_TESTCONTAINERS=1 to run the Testcontainers test",
)


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: Path) -> None:
        super().__init__("docker", timeout=60)
        self._path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(60)
        self.sock.connect(os.fspath(self._path))


@dataclass(frozen=True)
class LiveDocker:
    #: The real daemon's socket.
    socket: Path
    #: The empty `DOCKER_CONFIG` and `HOME`.
    config: Path
    install_id: str

    def environ(self, host: Path | None = None) -> dict[str, str]:
        """The environment of a client of `host`, the real daemon when None."""
        return {
            "PATH": os.environ["PATH"],
            "HOME": os.fspath(self.config),
            "DOCKER_CONFIG": os.fspath(self.config),
            "DOCKER_HOST": f"unix://{host or self.socket}",
        }

    def docker(
        self, *args: str, host: Path | None = None, stdin: str = "", check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        """Run `docker` against `host`, the real daemon when None."""
        done = subprocess.run(
            ["docker", *args],
            env=self.environ(host),
            input=stdin,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
        assert not check or done.returncode == 0, f"docker {args}: {done.stdout}{done.stderr}"
        return done

    def pull(self, image: str) -> str:
        """Pull `image` (`name:tag`) from Docker Hub without credentials; returns its digest,
        `sha256:<64 hex>`."""
        self.docker("pull", "--quiet", image)
        found = self.docker("image", "inspect", "--format", "{{json .RepoDigests}}", image)
        name = image.partition(":")[0]
        (digest,) = {
            digest
            for repository, _, digest in (ref.partition("@") for ref in json.loads(found.stdout))
            if repository.removeprefix("docker.io/").removeprefix("library/") == name
        }
        return digest

    def api(self, method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        """Ask the real daemon: the status, the headers and the body."""
        connection = _UnixConnection(self.socket)
        try:
            connection.request(method, API + path)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def labelled(self, kind: str) -> list[str]:
        """The ids of the `containers` or `networks` with this test's install id."""
        filters = quote(json.dumps({"label": [f"modgudr.broker={self.install_id}"]}))
        path = "/containers/json?all=1&" if kind == "containers" else "/networks?"
        status, _, body = self.api("GET", f"{path}filters={filters}")
        assert status == 200, body
        return [item["Id"] for item in json.loads(body)]

    def remove_all(self) -> None:
        for container in self.labelled("containers"):
            self.api("DELETE", f"/containers/{container}?force=1&v=1")
        for network in self.labelled("networks"):
            self.api("DELETE", f"/networks/{network}")
        assert self.labelled("containers") == []
        assert self.labelled("networks") == []


@pytest.fixture
def live(tmp_path: Path) -> Iterator[LiveDocker]:
    """The real daemon. Skips unless `MODGUDR_TEST_DOCKER` names its socket."""
    path = os.environ.get(VARIABLE)
    if not path:
        pytest.skip(f"set {VARIABLE} to the Docker daemon's socket to run docker_live tests")
    config = tmp_path / "docker-config"
    config.mkdir()
    docker = LiveDocker(Path(path), config, secrets.token_hex(16))
    yield docker
    docker.remove_all()
