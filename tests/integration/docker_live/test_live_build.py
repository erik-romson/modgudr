"""Facts about Docker's classic builder that the build design rests on.

These talk to the real daemon, without the broker, with `POST /v1.44/build?version=1`. Each test
is one fact; when one fails, the design built on it is open again.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import secrets
import tarfile
from typing import Any

import pytest

from modgudr.broker.docker.dockerfile import read_dockerfile
from modgudr.broker.docker.model import Profile
from tests.support.dockerlive import Build, LiveDocker, build_context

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
