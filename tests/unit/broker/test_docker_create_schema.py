"""Every field of the daemon's create request has a rule in `docker/create.py`.

A field that a later API version adds fails here when the vendored spec is replaced.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from modgudr.broker.docker.create import BODY_KEYS, HOST_CONFIG_KEYS

SPEC = Path(__file__).parents[2] / "data" / "docker" / "engine-api-v1.57.yaml"


@pytest.fixture(scope="module")
def spec() -> dict[str, Any]:
    return yaml.load(SPEC.read_text(encoding="utf-8"), Loader=yaml.CSafeLoader)


def properties(spec: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    """The schema's properties, with those it inherits."""
    if "$ref" in schema:
        return properties(spec, spec["components"]["schemas"][schema["$ref"].rsplit("/", 1)[1]])
    found = dict(schema.get("properties", {}))
    for part in schema.get("allOf", ()):
        found.update(properties(spec, part))
    return found


def test_every_field_of_the_create_request_has_a_rule(spec: dict[str, Any]) -> None:
    content = spec["paths"]["/containers/create"]["post"]["requestBody"]["content"]
    body = properties(spec, content["application/json"]["schema"])
    host = properties(spec, body["HostConfig"])
    # The walk reached the container config, the host config and the resources it inherits.
    assert {"Image", "HostConfig", "NetworkingConfig"} <= body.keys()
    assert {"Binds", "Privileged", "Memory", "Devices"} <= host.keys()
    assert body.keys() - BODY_KEYS == set()
    assert host.keys() - HOST_CONFIG_KEYS == set()
    assert properties(spec, body["NetworkingConfig"]).keys() == {"EndpointsConfig"}
