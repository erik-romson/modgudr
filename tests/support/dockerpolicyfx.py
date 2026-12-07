"""A broker environment whose policy enables docker, and project directories with a project file.

Nothing here needs or contacts a daemon.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path

import yaml

from tests.support.brokerfx import COMPANY, BrokerEnv, make_env, write_file

_DIGEST = "0" * 64
IMAGE = f"docker.io/library/alpine:3.22@sha256:{_DIGEST}"

DOCKER_COMPANY = (
    COMPANY
    + f"""\
docker:
  registries: [docker.io]
  maxContainers: 6
  memory: 4GiB
  cpus: 2
  forwarderImage: docker.io/library/python:3.13-alpine@sha256:{_DIGEST}
"""
)

PROJECT = f"""\
profiles:
  db:
    images: [{IMAGE}]
"""


#: The scope's profiles unless a test gives others.
SHARED: Mapping[str, object] = {"shared": {"images": [IMAGE]}}


def make_docker_env(
    root: Path,
    *,
    scoped: Sequence[Path] = (),
    daemon: str = "~/docker.sock",
    profiles: Mapping[str, object] = SHARED,
    max_containers: int = 6,
    ceiling: Mapping[str, object] | None = None,
    **overrides: object,
) -> BrokerEnv:
    """`make_env` with docker enabled; the `scoped` directories get `profiles`, and `ceiling` goes
    into the company's `docker:` section.

    The platform is `darwin` wherever the tests run: elsewhere the broker refuses to start.
    """
    company = yaml.safe_load(DOCKER_COMPANY)
    company["docker"].update({"maxContainers": max_containers, **(ceiling or {})})
    env = make_env(root, company=yaml.safe_dump(company), **{"platform": "darwin", **overrides})
    user = f"docker:\n  daemon: {json.dumps(daemon)}\n"
    if scoped:
        paths = json.dumps([str(path) for path in scoped])
        user += (
            f"scopes:\n  shop:\n    paths: {paths}\n"
            f"    docker:\n      profiles: {json.dumps(profiles)}\n"
        )
    write_file(env.policy_dir / "55-docker.yaml", user)
    return env


def make_project(root: Path) -> Path:
    project = root / "project"
    project.mkdir()
    return project


def write_project(project: Path, text: str) -> str:
    """Write the project file and return its SHA-256."""
    path = project / ".modgudr" / "docker.yaml"
    write_file(path, text)
    path.parent.chmod(0o755)
    return hashlib.sha256(text.encode()).hexdigest()
