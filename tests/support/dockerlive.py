"""Live Docker tests: the real daemon named by `MODGUDR_TEST_DOCKER`, and the `docker` command.

Every `docker` command runs with an empty `DOCKER_CONFIG` and `HOME`, so none reads `~/.docker`.
What a test creates carries its random install id and is removed through the daemon's API.
"""

from __future__ import annotations

import http.client
import io
import json
import os
import secrets
import socket
import subprocess
import tarfile
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

import pytest

VARIABLE = "MODGUDR_TEST_DOCKER"
API = "/v1.44"
#: The name that a build's Dockerfile has in its context.
DOCKERFILE = ".modgudr.Dockerfile"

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


def build_context(dockerfile: str, files: Mapping[str, bytes]) -> bytes:
    """A build context as a tar: `files`, the Dockerfile as `.modgudr.Dockerfile`, and a
    `.dockerignore` that lists both of those names."""
    ignore = f"{DOCKERFILE}\n.dockerignore\n"
    members = {
        **files,
        DOCKERFILE: dockerfile.encode(),
        ".dockerignore": ignore.encode(),
    }
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


@dataclass(frozen=True)
class Build:
    """What the daemon answered to `POST /build`, whether as a stream or as an HTTP error."""

    status: int
    #: The text of the `stream` and `status` messages; empty after an HTTP error.
    output: str
    #: The daemon's error text, from an HTTP error or from the stream; empty when there is none.
    error: str
    #: The id of the image that the build made (`sha256:<64 hex>`); empty when it made none.
    image: str


def read_build(status: int, body: bytes) -> Build:
    """Read a build's answer: a stream of JSON messages after a 200, else an HTTP error."""
    decoder = json.JSONDecoder()
    text = body.decode()
    messages: list[dict[str, Any]] = []
    position = 0
    while position < len(text):
        if text[position].isspace():
            position += 1
            continue
        message, position = decoder.raw_decode(text, position)
        messages.append(message)
    output: list[str] = []
    errors: list[str] = []
    image = ""
    for message in messages:
        output.extend(message.get(key, "") for key in ("stream", "status"))
        if "error" in message:
            errors.append(message["error"])
        if "message" in message:
            errors.append(message["message"])
        if "aux" in message and "ID" in message["aux"]:
            image = message["aux"]["ID"]
    assert status == 200 or errors, f"build answered {status} with no error: {body!r}"
    return Build(status, "".join(output), "\n".join(errors), image)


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

    def api(
        self, method: str, path: str, body: bytes | None = None, content_type: str | None = None
    ) -> tuple[int, dict[str, str], bytes]:
        """Ask the real daemon: the status, the headers and the body."""
        headers = {"Content-Type": content_type} if content_type else {}
        connection = _UnixConnection(self.socket)
        try:
            connection.request(method, API + path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def build(
        self,
        context: bytes,
        *,
        target: str | None = None,
        labels: Mapping[str, str] | None = None,
        buildargs: Mapping[str, str] | None = None,
    ) -> Build:
        """`POST /build?version=1` of `context`, a tar with the Dockerfile as `.modgudr.Dockerfile`.
        Intermediate containers go, also after a failure."""
        query = {"version": "1", "rm": "1", "forcerm": "1", "dockerfile": DOCKERFILE}
        if target is not None:
            query["target"] = target
        if labels is not None:
            query["labels"] = json.dumps(labels)
        if buildargs is not None:
            query["buildargs"] = json.dumps(buildargs)
        status, _, body = self.api(
            "POST", f"/build?{urlencode(query)}", context, "application/x-tar"
        )
        return read_build(status, body)

    def _listed(self, path: str, label: str) -> list[dict[str, Any]]:
        filters = quote(json.dumps({"label": [f"{label}={self.install_id}"]}))
        status, _, body = self.api("GET", f"{path}filters={filters}")
        assert status == 200, body
        return json.loads(body)

    def images(self) -> list[dict[str, Any]]:
        """The images, intermediate ones too, with this test's `modgudr.image.broker` label."""
        return self._listed("/images/json?all=1&", "modgudr.image.broker")

    def labelled(self, kind: str) -> list[str]:
        """The ids of the `containers`, `images` or `networks` with this test's install id.
        A container has it from its own `modgudr.broker` label or from its image's."""
        if kind == "images":
            return [item["Id"] for item in self.images()]
        if kind == "containers":
            found = [
                item["Id"]
                for label in ("modgudr.broker", "modgudr.image.broker")
                for item in self._listed("/containers/json?all=1&", label)
            ]
            return list(dict.fromkeys(found))
        return [item["Id"] for item in self._listed("/networks?", "modgudr.broker")]

    def remove_all(self) -> None:
        for container in self.labelled("containers"):
            self.api("DELETE", f"/containers/{container}?force=1&v=1")
        for network in self.labelled("networks"):
            self.api("DELETE", f"/networks/{network}")
        # A child goes before its parent, so each pass removes the leaves.
        images = self.labelled("images")
        while images:
            for image in images:
                self.api("DELETE", f"/images/{image}?force=1&noprune=1")
            remaining = self.labelled("images")
            assert len(remaining) < len(images), f"images that stay: {remaining}"
            images = remaining
        assert self.labelled("containers") == []
        assert self.labelled("networks") == []
        assert self.labelled("images") == []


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
