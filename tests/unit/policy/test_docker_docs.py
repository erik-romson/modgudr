"""The YAML of `docs/docker.md` fits the models it documents."""

from __future__ import annotations

import re
from pathlib import Path
from typing import cast

from modgudr.broker.docker.model import DockerCeiling, ProfileSet, ScopeConfig, UserDocker
from modgudr.broker.policy.yaml_strict import load_strict

DOC = Path(__file__).resolve().parents[3] / "docs" / "docker.md"
BLOCK = re.compile(r"^```yaml\n(.*?)^```$", re.MULTILINE | re.DOTALL)
DIGEST = "0" * 64


def parse_block(text: str) -> str:
    """Parse one block with the models of its kind and return the kind."""
    data = cast("dict[str, object]", load_strict(text, str(DOC)))
    if set(data) == {"profiles"}:
        ProfileSet.model_validate(data)
        return "project"
    if set(data) == {"docker", "scopes"}:
        UserDocker.model_validate(data["docker"])
        for scope in cast("dict[str, object]", data["scopes"]).values():
            ScopeConfig.model_validate(scope)
        return "user"
    assert set(data) == {"docker"}, f"a YAML block of an unknown kind: {sorted(data)}"
    DockerCeiling.model_validate(data["docker"])
    return "company"


def test_every_yaml_block_parses_with_the_models() -> None:
    blocks = BLOCK.findall(DOC.read_text(encoding="utf-8"))
    kinds = [parse_block(block.replace("<64 hex>", DIGEST)) for block in blocks]
    assert sorted(kinds) == ["company", "project", "user"]
