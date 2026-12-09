"""Docker's classic builder: the facts that the build design rests on, and builds through the
broker.

The facts talk to the real daemon, without the broker, with `POST /v1.44/build?version=1`. Each is
one fact; when one fails, the design built on it is open again. The builds through the broker run
the `docker` command with `DOCKER_BUILDKIT=0`, as an agent does.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import secrets
import socket
import socketserver
import subprocess
import tarfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote

import pytest

from modgudr.broker.docker import front
from modgudr.broker.docker.dockerfile import read_dockerfile
from modgudr.broker.docker.identity import AgentSession
from modgudr.broker.docker.model import Profile
from tests.support.brokerfx import BrokerEnv, read_audit
from tests.support.brokerthread import BrokerThread
from tests.support.dockerfx import FakeSessions, agent_session
from tests.support.dockerlive import Build, LiveDocker, build_context
from tests.support.dockerpolicyfx import make_docker_env, make_project
from tests.unit.broker.test_docker_builds import CLI_TARGET

pytestmark = pytest.mark.docker_live

BASE = "alpine:3.22"
BROKER = "modgudr.image.broker"
STATE = "modgudr.image.state"
STEP = re.compile(r"^Step \d+/\d+ : (.*)$")


@pytest.fixture
def alpine(live: LiveDocker) -> str:
    """The 64 hex digits of the base image's id on the daemon, without `sha256:`."""
    live.pull(BASE)
    status, _, body = live.api("GET", f"/images/{BASE}/json")
    assert status == 200, body
    return json.loads(body)["Id"].removeprefix("sha256:")


def head(live: LiveDocker, base: str = BASE, stage: str | None = None) -> list[str]:
    """`FROM`, and the `LABEL` that lets the fixture find the stage's images."""
    name = f" AS {stage}" if stage else ""
    return [f"FROM {base}{name}", f"LABEL {BROKER}={live.install_id}"]


def three_stages(live: LiveDocker) -> Build:
    """Three stages that say `building`; the second is the target and gets `done` from the query."""
    lines: list[str] = []
    for stage in ("one", "two", "three"):
        lines += [
            *head(live, stage=stage),
            f"LABEL {STATE}=building",
            f"LABEL test.stage={stage}",
            f"RUN echo {stage} > /{stage}",
        ]
    labels = {STATE: "done", "modgudr.image.name": "shop-server:local", "modgudr.image.build": "1"}
    built = live.build(build_context("\n".join(lines), {}), target="two", labels=labels)
    assert built.status == 200 and not built.error, built
    assert built.image
    return built


def labels_of(image: dict[str, Any]) -> dict[str, str]:
    """An image's labels; the daemon lists none as `null`."""
    labels: dict[str, str] = image.get("Labels") or {}
    return labels


def create(live: LiveDocker, image: str, *cmd: str) -> tuple[int, str]:
    """`POST /containers/create`: the status and the id."""
    labels = {"modgudr.broker": live.install_id}
    body = json.dumps({"Image": image, "Cmd": list(cmd), "Labels": labels}).encode()
    status, _, answer = live.api("POST", "/containers/create", body, "application/json")
    return status, json.loads(answer).get("Id", "") if status == 201 else answer.decode()


def steps(built: Build) -> list[tuple[str, bool]]:
    """Each `Step n/m` of a build's output: its text, and whether it came from the cache."""
    found: list[tuple[str, bool]] = []
    for line in built.output.splitlines():
        if match := STEP.match(line):
            found.append((match[1], False))
        elif line.strip() == "---> Using cache":
            found[-1] = (found[-1][0], True)
    return found


def test_dockerignore_keeps_both_names_out_of_copy(live: LiveDocker, alpine: str) -> None:
    dockerfile = "\n".join(
        [*head(live), 'COPY [".", "/all"]', 'RUN echo "LISTING:[$(echo $(ls -A /all))]"']
    )
    built = live.build(build_context(dockerfile, {"a": b"a"}))
    assert built.status == 200 and not built.error, built
    assert "LISTING:[a]" in built.output.splitlines()


def test_the_same_build_again_comes_from_the_cache(live: LiveDocker, alpine: str) -> None:
    dockerfile = "\n".join([*head(live), 'COPY [".", "/all"]', 'RUN echo "cached"'])
    context = build_context(dockerfile, {"a": b"a"})
    first = live.build(context, labels={"modgudr.image.build": "1"})
    second = live.build(context, labels={"modgudr.image.build": "2"})
    for built in (first, second):
        assert built.status == 200 and not built.error, built
        assert built.image
    assert second.image != first.image
    # The Dockerfile's steps come first; the steps of the labels from the query follow them.
    found = steps(second)
    assert [text.split()[0] for text, _ in found[:4]] == ["FROM", "LABEL", "COPY", "RUN"]
    assert [cached for _, cached in found[1:4]] == [True, True, True], second.output


def test_the_query_labels_end_up_on_the_target_stages_last_image(
    live: LiveDocker, alpine: str
) -> None:
    built = three_stages(live)
    labelled = [(item["Id"], labels_of(item)) for item in live.images()]
    assert [image for image, labels in labelled if labels.get(STATE) == "done"] == [built.image]
    assert {labels["test.stage"] for _, labels in labelled if "test.stage" in labels} == {
        "one",
        "two",
    }


def test_building_images_go_while_the_done_image_stays(live: LiveDocker, alpine: str) -> None:
    built = three_stages(live)
    answers: list[int] = []
    while True:
        building = [
            item["Id"] for item in live.images() if labels_of(item).get(STATE) == "building"
        ]
        pass_answers = [live.api("DELETE", f"/images/{image}?noprune=1")[0] for image in building]
        answers += pass_answers
        if 200 not in pass_answers:
            break
    assert answers
    assert set(answers) <= {200, 409}, answers
    status, _, body = live.api("GET", f"/images/{built.image}/json")
    assert status == 200, body
    status, container = create(live, built.image, "sleep", "300")
    assert status == 201, container
    status, _, body = live.api("POST", f"/containers/{container}/start")
    assert status == 204, body
    _, _, body = live.api("GET", f"/containers/{container}/json")
    assert json.loads(body)["State"]["Running"] is True


def test_a_container_is_created_from_the_images_id(live: LiveDocker, alpine: str) -> None:
    built = three_stages(live)
    status, answer = create(live, built.image, "true")
    assert status == 201, answer


def test_an_image_in_use_by_a_stopped_container_is_kept(live: LiveDocker, alpine: str) -> None:
    built = three_stages(live)
    status, container = create(live, built.image, "true")
    assert status == 201, container
    status, _, body = live.api("POST", f"/containers/{container}/start")
    assert status == 204, body
    status, _, body = live.api("POST", f"/containers/{container}/wait")
    assert status == 200, body
    status, _, body = live.api("DELETE", f"/images/{built.image}?noprune=1")
    assert status == 409, body
    status, _, body = live.api("GET", f"/images/{built.image}/json")
    assert status == 200, body


def by_id(live: LiveDocker, how: str, digest: str) -> str:
    """A Dockerfile that names an image by its 64 hex digits, in `FROM` or in `COPY --from`."""
    if how == "FROM":
        return "\n".join([f"FROM {digest}", f"LABEL {BROKER}={live.install_id}", "RUN echo ok"])
    copy = f"COPY --from={digest} /etc/alpine-release /release"
    return "\n".join([*head(live), copy, "RUN cat /release"])


@pytest.mark.parametrize("how", ["FROM", "COPY --from"])
def test_an_id_without_the_prefix_names_a_local_image(
    live: LiveDocker, alpine: str, how: str
) -> None:
    built = live.build(build_context(by_id(live, how, alpine), {}))
    assert built.status == 200 and not built.error, built
    assert built.image
    assert "pull" not in built.output.lower()


@pytest.mark.parametrize("how", ["FROM", "COPY --from"])
def test_an_id_that_no_image_has_is_not_pulled(live: LiveDocker, alpine: str, how: str) -> None:
    built = live.build(build_context(by_id(live, how, secrets.token_hex(32)), {}))
    assert "invalid repository name" in built.error, built
    assert "pull" not in built.output.lower()


def test_a_declared_target_arch_takes_its_value_from_the_query(
    live: LiveDocker, alpine: str
) -> None:
    dockerfile = "\n".join([*head(live), "ARG TARGETARCH", 'RUN echo "ARCH:[$TARGETARCH]"'])
    built = live.build(build_context(dockerfile, {}), buildargs={"TARGETARCH": "testarch"})
    assert built.status == 200 and not built.error, built
    assert "ARCH:[testarch]" in built.output.splitlines()


#: Continuations, a split word, `COPY` in both forms, and every instruction that the reader accepts.
WRITTEN = """\
ARG FLAVOUR=plain
FROM alpine:3.22 AS build
ARG FLAVOUR
ARG VERSION=1
ARG TARGETARCH
ENV GREETING="hello world" \\
    UNUSED=x
WORKDIR /src
COPY a.txt sub/b.txt ./
COPY ["with space.txt", "/src/"]
RUN echo java.logging,\\
java.management > /src/modules \\
    # a comment inside the continuation
    && echo "$FLAVOUR $VERSION $TARGETARCH" > /src/args
RUN ["/bin/sh", "-c", "echo $GREETING > /src/greeting"]

from alpine:3.22 as Final
ARG VERSION
LABEL org.example.version="${VERSION}" \\
      org.example.title=shop \\
      org.example.note='single quoted'
ENV GREETING="hello world"
COPY --from=build --chown=65534:65534 /src /app
COPY --from=alpine:3.22 /etc/alpine-release /app/release
WORKDIR /app
EXPOSE 8080/tcp
VOLUME /data
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD test -f /app/modules
USER nobody
ENTRYPOINT ["/bin/sh", "-c"]
CMD echo $GREETING

FROM final AS later
RUN exit 1
"""
FILES = {"a.txt": b"a\n", "sub/b.txt": b"b\n", "with space.txt": b"space\n"}
CONFIG = (
    "Cmd",
    "Entrypoint",
    "Env",
    "User",
    "WorkingDir",
    "ExposedPorts",
    "Volumes",
    "StopSignal",
    "Healthcheck",
)
#: The files that the daemon makes for each container; no build writes them.
CONTAINER_FILES = frozenset({".dockerenv", "etc/hostname", "etc/hosts", "etc/resolv.conf"})


def with_mark(text: str, install_id: str) -> str:
    """`text` with the broker's mark after each `FROM`, so that the fixture finds every stage."""
    lines: list[str] = []
    for line in text.splitlines():
        lines.append(line)
        if line.split(" ", 1)[0].upper() == "FROM":
            lines.append(f"LABEL {BROKER}={install_id}")
    return "\n".join(lines) + "\n"


def config(live: LiveDocker, image: str) -> dict[str, Any]:
    """The parts of an image's `Config` that a Dockerfile sets, and its labels without the marks."""
    status, _, body = live.api("GET", f"/images/{image}/json")
    assert status == 200, body
    found: dict[str, Any] = json.loads(body)["Config"]
    picked = {key: found.get(key) for key in CONFIG}
    labels = labels_of(found)
    picked["Labels"] = {
        key: value for key, value in labels.items() if not key.startswith("modgudr.")
    }
    return picked


def files(live: LiveDocker, image: str) -> dict[str, tuple[Any, ...]]:
    """Every file of a container made from `image`: kind, mode, owner, link and a hash of the
    content. The times are left out, because the two builds ran at different times."""
    status, container = create(live, image, "true")
    assert status == 201, container
    status, _, body = live.api("GET", f"/containers/{container}/export")
    assert status == 200, body[:500]
    found: dict[str, tuple[Any, ...]] = {}
    with tarfile.open(fileobj=io.BytesIO(body)) as archive:
        for member in archive:
            if member.name.removeprefix("./") in CONTAINER_FILES:
                continue
            content = archive.extractfile(member) if member.isfile() else None
            digest = hashlib.sha256(content.read() if content else b"").hexdigest()
            found[member.name.removeprefix("./")] = (
                member.type,
                member.mode,
                member.uid,
                member.gid,
                member.linkname,
                digest,
            )
    return found


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def test_the_readers_dockerfile_builds_the_same_image(live: LiveDocker, alpine: str) -> None:
    profile = Profile.model_validate({"images": [f"{BASE}@{live.pull(BASE)}"]})
    status, _, body = live.api("GET", "/version")
    assert status == 200, body
    arch = json.loads(body)["Arch"]
    marks = {
        BROKER: live.install_id,
        "modgudr.image.owner": "test-owner",
        "modgudr.image.profile": "shop",
        STATE: "building",
    }
    buildargs = {"VERSION": "2", "TARGETARCH": arch}

    read = read_dockerfile(WRITTEN.encode(), profile, marks, "final", {"VERSION": "2"}, arch)
    assert read.bases == read.copies == profile.images
    assert read.buildargs == buildargs
    text = read.text({profile.images[0]: f"sha256:{alpine}"}).decode()
    ours = live.build(build_context(text, FILES), target="final", buildargs=read.buildargs)
    written = live.build(
        build_context(with_mark(WRITTEN, live.install_id), FILES),
        target="final",
        buildargs=buildargs,
    )
    for built in (ours, written):
        assert built.status == 200 and not built.error, built
        assert built.image

    ours_config = config(live, ours.image)
    assert ours_config == config(live, written.image)
    assert ours_config["Healthcheck"]["Test"] == ["CMD-SHELL", "test -f /app/modules"]
    assert ours_config["Labels"] == {
        "org.example.version": "2",
        "org.example.title": "shop",
        "org.example.note": "single quoted",
    }
    ours_files = files(live, ours.image)
    assert ours_files == files(live, written.image)
    expected = {
        "app/modules": b"java.logging,java.management\n",
        "app/args": f"plain 2 {arch}\n".encode(),
        "app/greeting": b"hello world\n",
        "app/a.txt": b"a\n",
        "app/b.txt": b"b\n",
        "app/with space.txt": b"space\n",
    }
    for name, content in expected.items():
        assert ours_files[name][-1] == sha256(content), name
    assert ours_files["app/modules"][2:4] == (65534, 65534)


# --- builds through the broker -------------------------------------------------------------------

PYTHON = "python:3.13-alpine"
NAME = "shop-server:local"
RELAY = "shop-relay:local"
MAC = "host.docker.internal"
#: The Mac's address on Docker Desktop's own network.
MAC_ADDRESS = "192.168.65.254"
#: The Mac, and Docker's own networks, have private addresses.
PRIVATE = {"allowedPrivateCidrs": ["172.16.0.0/12", "192.168.0.0/16"]}
LIMITS: Mapping[str, object] = {"maxContext": "200MiB", "timeoutMinutes": 10, "maxImages": 5}
REASON = "the build took longer than docker.builds.timeoutMinutes"

#: `PROBE <host>:<port> <result>` for each host and port after the first argument: `echoed` when
#: the peer sent back what it got. The first pair is tried for as many seconds as the first
#: argument says, as a forwarder listens a moment after its container has started.
PROBE = """\
import socket, sys, time
patience, *args = sys.argv[1:]
deadline = time.monotonic() + float(patience)
for host, port in zip(args[::2], args[1::2]):
    while True:
        try:
            with socket.create_connection((host, int(port)), timeout=3) as peer:
                peer.sendall(b"ping\\n")
                data = peer.recv(100)
            result = "echoed" if data == b"ping\\n" else f"answered {data!r}"
        except OSError as error:
            result = f"failed {type(error).__name__}"
        if result == "echoed" or time.monotonic() >= deadline:
            break
        time.sleep(0.5)
    deadline = 0
    print(f"PROBE {host}:{port} {result}", flush=True)
"""


def wait_until(condition: Callable[[], bool], what: str, seconds: float = 60) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, f"timed out: {what}"
        time.sleep(0.2)


class _Echo(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        with contextlib.suppress(OSError):
            while data := self.request.recv(1000):
                self.request.sendall(data)


@contextmanager
def echo_server() -> Iterator[int]:
    """A TCP echo server on the Mac's 127.0.0.1; yields its port."""
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Echo) as server:
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def context_folder(root: Path, dockerfile: str, extra: Mapping[str, bytes] | None = None) -> Path:
    """A folder with `Dockerfile` and `extra`, which `docker build` gets as its argument."""
    folder = root / f"context-{secrets.token_hex(4)}"
    folder.mkdir()
    (folder / "Dockerfile").write_text(dockerfile)
    for name, content in (extra or {}).items():
        (folder / name).write_bytes(content)
    return folder


@dataclass(frozen=True)
class Broker:
    """A broker in front of the real daemon, and `docker build` through it."""

    live: LiveDocker
    env: BrokerEnv
    project: Path
    sessions: FakeSessions

    @property
    def session(self) -> AgentSession:
        assert self.sessions.next is not None
        return self.sessions.next

    def environ(self) -> dict[str, str]:
        return {**self.live.environ(self.env.config.docker_socket), "DOCKER_BUILDKIT": "0"}

    def build(self, folder: Path, *flags: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["docker", "build", *flags, os.fspath(folder)],
            env=self.environ(),
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )

    def start(self, folder: Path, *flags: str) -> subprocess.Popen[str]:
        return subprocess.Popen(
            ["docker", "build", *flags, os.fspath(folder)],
            env=self.environ(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )

    def use_session(self, name: str) -> None:
        self.sessions.next = agent_session(self.project, name)

    def ended(self) -> bool:
        return any(r["type"] == "docker.session" for r in read_audit(self.env.audit_dir))


@contextmanager
def broker_for(
    live: LiveDocker,
    root: Path,
    profiles: Mapping[str, Mapping[str, object]],
    limits: Mapping[str, object] = LIMITS,
) -> Iterator[Broker]:
    """Every profile lists PYTHON, which also runs the forwarders."""
    image = f"docker.io/library/{PYTHON}@{live.pull(PYTHON)}"
    project = Path(os.path.realpath(make_project(root)))
    sessions = FakeSessions(agent_session(project))
    env = make_docker_env(
        root,
        scoped=[project],
        daemon=os.fspath(live.socket),
        profiles={name: {"images": [image], **profile} for name, profile in profiles.items()},
        max_containers=20,
        ceiling={"forwarderImage": image, "builds": dict(limits), **PRIVATE},
        docker_sessions=sessions,
        docker_install_id=live.install_id,
        watchdog_interval=0.5,
    )
    with BrokerThread(env):
        yield Broker(live, env, project, sessions)


def succeeded(done: subprocess.CompletedProcess[str]) -> str:
    """The output of a build that has to have worked."""
    output = done.stdout + done.stderr
    assert done.returncode == 0, output
    return done.stdout


def done_images(live: LiveDocker) -> list[dict[str, Any]]:
    return [item for item in live.images() if labels_of(item).get(STATE) == "done"]


def build_containers(live: LiveDocker) -> list[str]:
    """The containers from images of this test's builds: `RUN`'s, and those started by hand."""
    filters = quote(json.dumps({"label": [f"{BROKER}={live.install_id}"]}))
    status, _, body = live.api("GET", f"/containers/json?all=1&filters={filters}")
    assert status == 200, body
    return [container["Id"] for container in json.loads(body)]


def run_by_hand(live: LiveDocker, image: str) -> str:
    """A container that the developer starts on the real daemon, with no label of its own."""
    body = json.dumps({"Image": image, "Cmd": ["sleep", "300"]}).encode()
    status, _, answer = live.api("POST", "/containers/create", body, "application/json")
    assert status == 201, answer
    container = json.loads(answer)["Id"]
    status, _, answer = live.api("POST", f"/containers/{container}/start")
    assert status == 204, answer
    return container


def run_steps_cached(output: str) -> list[bool]:
    """Whether each `RUN` step of a build's output came from the cache."""
    found: list[tuple[str, bool]] = []
    for line in output.splitlines():
        if match := STEP.match(line):
            found.append((match[1], False))
        elif line.strip() == "---> Using cache":
            found[-1] = (found[-1][0], True)
    return [cached for text, cached in found if text.startswith("RUN")]


THREE_STAGES = f"""\
FROM {PYTHON} AS one
RUN echo one > /one
FROM {PYTHON} AS two
ARG TARGETARCH
COPY --from=one /one /one
RUN echo "ARCH:[$TARGETARCH]"
FROM {PYTHON} AS three
COPY --from=two /one /three
"""


def test_three_stages_are_built_with_the_marks_and_no_tag(
    live: LiveDocker, shortdir: Path, tmp_path: Path
) -> None:
    status, _, body = live.api("GET", "/version")
    assert status == 200, body
    arch = json.loads(body)["Arch"]
    with broker_for(live, shortdir, {"shop": {"builds": [NAME]}}) as broker:
        output = succeeded(
            broker.build(context_folder(tmp_path, THREE_STAGES), "-t", NAME, "--target", "two")
        )
    assert f"ARCH:[{arch}]" in output.splitlines()
    (image,) = done_images(live)
    marks = {key: value for key, value in labels_of(image).items() if key.startswith("modgudr.")}
    number = marks.pop("modgudr.image.build")
    assert number.isdigit()
    assert marks == {
        BROKER: live.install_id,
        "modgudr.image.owner": broker.session.key,
        "modgudr.image.profile": "shop",
        STATE: "done",
        "modgudr.image.name": NAME,
    }
    assert image.get("RepoTags") in (None, [], ["<none>:<none>"])


def test_the_cli_sends_the_recorded_query(live: LiveDocker, shortdir: Path, tmp_path: Path) -> None:
    """A socket that records what `docker build -t shop-server:local --target server` asks."""
    lines: list[str] = []

    class Recorder(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            data = b""
            while True:
                while b"\r\n\r\n" not in data:
                    received = self.request.recv(65536)
                    if not received:
                        return
                    data += received
                head, _, data = data.partition(b"\r\n\r\n")
                first = head.split(b"\r\n", 1)[0].decode()
                lines.append(first)
                method, target, _ = first.split(" ")
                if target.endswith("/_ping"):
                    body = b"" if method == "HEAD" else b"OK"
                    self.request.sendall(
                        b"HTTP/1.1 200 OK\r\nApi-Version: 1.47\r\nContent-Type: text/plain\r\n"
                        b"Content-Length: 2\r\n\r\n" + body
                    )
                    continue
                message = b'{"message":"recorded"}'
                self.request.sendall(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n"
                    b"Content-Length: %d\r\nConnection: close\r\n\r\n%b" % (len(message), message)
                )
                return

    path = shortdir / "rec.sock"
    with socketserver.ThreadingUnixStreamServer(os.fspath(path), Recorder) as server:
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            folder = context_folder(tmp_path, f"FROM {PYTHON} AS server\nRUN true\n")
            subprocess.run(
                ["docker", "build", "-t", NAME, "--target", "server", os.fspath(folder)],
                env={**live.environ(path), "DOCKER_BUILDKIT": "0"},
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        finally:
            server.shutdown()
    builds = [line for line in lines if " /v1." in line and "/build?" in line]
    assert len(builds) == 1, lines
    query = builds[0].split(" ")[1].partition("?")[2]
    assert sorted(parse_qsl(query, keep_blank_values=True)) == sorted(parse_qsl(CLI_TARGET)), (
        f"the CLI's query is another one than the recorded one: {query}"
    )


def probes(output: str) -> dict[str, str]:
    """What PROBE printed, by host and port."""
    found: dict[str, str] = {}
    for line in output.splitlines():
        if line.startswith("PROBE "):
            _, where, result = line.split(" ", 2)
            found[where] = result
    return found


def test_run_reaches_the_listed_host_only(live: LiveDocker, shortdir: Path, tmp_path: Path) -> None:
    with echo_server() as port:
        other = free_port()
        targets = [
            f"{MAC}:{port}",
            f"{MAC}:{other}",
            "example.com:443",
            "1.1.1.1:443",
            f"{MAC_ADDRESS}:{port}",
        ]
        arguments = " ".join(target.replace(":", " ") for target in targets)
        profiles = {
            "open": {"builds": [NAME], "egress": [f"{MAC}:{port}"]},
            "closed": {"builds": [RELAY]},
        }
        with broker_for(live, shortdir, profiles) as broker:
            for name, patience in ((NAME, 30), (RELAY, 0)):
                dockerfile = (
                    f"FROM {PYTHON}\nCOPY probe.py /probe.py\n"
                    f"RUN python3 /probe.py {patience} {arguments}\n"
                )
                folder = context_folder(tmp_path, dockerfile, {"probe.py": PROBE.encode()})
                found = probes(succeeded(broker.build(folder, "-t", name)))
                assert list(found) == targets
                works = [target for target, result in found.items() if result == "echoed"]
                # The profile without the entry reaches nothing, the listed host included.
                assert works == ([targets[0]] if name == NAME else []), found


def test_run_gets_the_memory_of_the_profile(
    live: LiveDocker, shortdir: Path, tmp_path: Path
) -> None:
    dockerfile = f"FROM {PYTHON}\nRUN python3 -c \"data = b'x' * (256 * 1024 * 1024)\"\n"
    with broker_for(live, shortdir, {"small": {"builds": [NAME], "memory": "64MiB"}}) as broker:
        done = broker.build(context_folder(tmp_path, dockerfile), "-t", NAME)
    output = done.stdout + done.stderr
    assert done.returncode != 0, output
    assert "returned a non-zero code" in output


def test_the_cache_is_the_sessions_own(live: LiveDocker, shortdir: Path, tmp_path: Path) -> None:
    dockerfile = f"FROM {PYTHON}\nRUN date +%s%N > /stamp\n"
    folder = context_folder(tmp_path, dockerfile)
    with broker_for(live, shortdir, {"shop": {"builds": [NAME]}}) as broker:
        first = succeeded(broker.build(folder, "-t", NAME))
        again = succeeded(broker.build(folder, "-t", NAME))
        broker.use_session("b")
        other = succeeded(broker.build(folder, "-t", NAME))
    assert run_steps_cached(first) == [False]
    assert run_steps_cached(again) == [True], again
    assert run_steps_cached(other) == [False], other


def test_copy_of_the_context_holds_neither_of_the_brokers_files(
    live: LiveDocker, shortdir: Path, tmp_path: Path
) -> None:
    dockerfile = f'FROM {PYTHON}\nCOPY . /all\nRUN echo "LISTING:[$(echo $(ls -A /all))]"\n'
    extra = {"a": b"a", ".dockerignore": b"ignored\n", "ignored": b"x"}
    with broker_for(live, shortdir, {"shop": {"builds": [NAME]}}) as broker:
        output = succeeded(broker.build(context_folder(tmp_path, dockerfile, extra), "-t", NAME))
    (listing,) = [line for line in output.splitlines() if line.startswith("LISTING:[")]
    names = listing.removeprefix("LISTING:[").removesuffix("]").split()
    assert "a" in names
    assert not {".modgudr.Dockerfile", ".dockerignore", "ignored"} & set(names), names


@pytest.mark.parametrize(
    ("name", "text"),
    [(NAME, "the build context is larger than"), ("shop-other:local", "no profile has")],
    ids=["over-the-limit", "unknown-name"],
)
def test_a_refused_build_says_why_while_the_cli_still_sends(
    live: LiveDocker, shortdir: Path, tmp_path: Path, name: str, text: str
) -> None:
    folder = context_folder(tmp_path, f"FROM {PYTHON}\n", {"large.bin": bytes(100 * 1024**2)})
    limits = {**LIMITS, "maxContext": "50MiB"}
    with broker_for(live, shortdir, {"shop": {"builds": [NAME]}}, limits) as broker:
        done = broker.build(folder, "-t", name)
    output = done.stdout + done.stderr
    assert done.returncode == 1, output
    assert "modgudr: " in output and text in output, output
    assert "broken pipe" not in output.lower(), output


def test_a_build_over_its_time_fails_with_the_reason(
    live: LiveDocker, shortdir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `timeoutMinutes: 10` is then 20 seconds.
    monkeypatch.setattr(front, "MINUTE", 2.0)
    dockerfile = f"FROM {PYTHON}\nRUN sleep 300\n"
    with broker_for(live, shortdir, {"shop": {"builds": [NAME]}}) as broker:
        done = broker.build(context_folder(tmp_path, dockerfile), "-t", NAME)
        output = done.stdout + done.stderr
        assert done.returncode == 1, output
        assert REASON in output, output
        wait_until(lambda: not build_containers(live), "RUN's container is gone")


def test_a_killed_client_leaves_no_container(
    live: LiveDocker, shortdir: Path, tmp_path: Path
) -> None:
    dockerfile = f"FROM {PYTHON}\nRUN sleep 300\n"
    with broker_for(live, shortdir, {"shop": {"builds": [NAME]}}) as broker:
        process = broker.start(context_folder(tmp_path, dockerfile), "-t", NAME)
        try:
            wait_until(lambda: bool(build_containers(live)), "RUN's container runs")
        finally:
            process.kill()
            process.wait(30)
        wait_until(lambda: not build_containers(live), "RUN's container is gone")


def test_an_ended_session_leaves_nothing_it_built(
    live: LiveDocker, shortdir: Path, tmp_path: Path
) -> None:
    profiles = {"shop": {"builds": [NAME], "egress": ["example.com:443"]}}
    with broker_for(live, shortdir, profiles) as broker:
        succeeded(broker.build(context_folder(tmp_path, THREE_STAGES), "-t", NAME))
        assert live.labelled("images") and live.labelled("networks")
        broker.sessions.end(broker.session)

        def gone() -> bool:
            kinds = ("images", "containers", "networks")
            return broker.ended() and not any(live.labelled(kind) for kind in kinds)

        wait_until(gone, "the session's images, containers and networks are gone")


def test_containers_started_by_hand_keep_their_images(
    live: LiveDocker, shortdir: Path, tmp_path: Path
) -> None:
    with broker_for(live, shortdir, {"shop": {"builds": [NAME]}}) as broker:
        succeeded(broker.build(context_folder(tmp_path, THREE_STAGES), "-t", NAME))
        (done,) = done_images(live)
        stage = next(
            item["Id"] for item in live.images() if labels_of(item).get(STATE) == "building"
        )
        started = [run_by_hand(live, image) for image in (done["Id"], stage)]
        broker.sessions.end(broker.session)
        wait_until(broker.ended, "the session's record")
        for container in started:
            status, _, body = live.api("GET", f"/containers/{container}/json")
            assert status == 200, body
            assert json.loads(body)["State"]["Running"] is True
        for image in (done["Id"], stage):
            status, _, body = live.api("GET", f"/images/{image}/json")
            assert status == 200, body


GREETING = f"""\
FROM {PYTHON}
RUN echo "hello from {NAME}" > /greeting
CMD ["cat", "/greeting"]
"""


def test_a_built_image_is_run_listed_and_removed(
    live: LiveDocker, shortdir: Path, tmp_path: Path
) -> None:
    with broker_for(live, shortdir, {"shop": {"builds": [NAME]}}) as broker:
        host = broker.env.config.docker_socket
        succeeded(broker.build(context_folder(tmp_path, GREETING), "-t", NAME))
        (done,) = done_images(live)

        # The container prints what the image holds.
        ran = live.docker("run", "--rm", NAME, host=host)
        assert ran.stdout.strip() == f"hello from {NAME}"

        # The profile's own image is listed too: ask for the name.
        listed = live.docker(
            "images", NAME, "--format", "{{.Repository}}:{{.Tag}} {{.ID}}", host=host
        )
        assert listed.stdout.split() == [NAME, done["Id"].removeprefix("sha256:")[:12]]

        inspected = live.docker(
            "image", "inspect", "--format", "{{.Id}} {{.RepoTags}}", NAME, host=host
        )
        assert inspected.stdout.strip() == f"{done['Id']} [{NAME}]"

        live.docker("rmi", NAME, host=host)
        assert done_images(live) == []
        assert live.docker("images", NAME, "--quiet", host=host).stdout == ""

        # Nothing of the name is left to run, and no registry has it.
        gone = live.docker("run", "--rm", NAME, host=host, check=False)
        assert gone.returncode != 0
        assert "build it with docker build" in gone.stderr
