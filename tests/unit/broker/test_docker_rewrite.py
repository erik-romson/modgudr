"""The ports a client sees on its containers: golden answers in the shapes of API 1.44 and 1.57.

Each file holds the daemon's list of `forwarders`, what the `daemon` answers about the workloads and
what the `client` gets.
"""

import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, cast

import pytest

from modgudr.broker.docker import containers
from modgudr.broker.docker.daemon import Daemon, DaemonError
from modgudr.broker.docker.execs import Execs
from modgudr.broker.docker.http import Request
from tests.support.dockerfx import INSTALL_ID, agent_session

DATA = Path(__file__).parents[2] / "data" / "docker"
VERSIONS = ["1.44", "1.57"]


def golden(name: str) -> dict[str, Any]:
    return json.loads((DATA / f"{name}.json").read_text())


class _Daemon:
    """Answers the broker's own questions: an inspect of `web`, and the list of forwarders."""

    def __init__(self, case: Mapping[str, Any]) -> None:
        self.case = case

    async def ask(self, method: str, path: str) -> tuple[int, bytes]:
        assert (method, path) == ("GET", "/containers/web/json")
        return 200, json.dumps(self.case["daemon"]).encode()

    async def call(self, method: str, path: str, query: Iterable[tuple[str, str]]) -> bytes:
        assert (method, path) == ("GET", "/containers/json")
        assert "modgudr.role=ingress" in json.loads(dict(query)["filters"])["label"]
        return json.dumps(self.case["forwarders"]).encode()


async def answered(case: Mapping[str, Any], path: str) -> bytes:
    """What the client gets for `GET path`."""
    route = containers.route("GET", path)
    assert route is not None
    allowed = await containers.allow(
        route,
        Request("GET", path, (), True, (), None),
        b"",
        daemon=cast("Daemon", _Daemon(case)),
        known=Execs(),
        install_id=INSTALL_ID,
        session=agent_session(Path("/project")),
        profiles={},
    )
    content = json.dumps(case["daemon"]).encode()
    return content if allowed.rewrite is None else allowed.rewrite(content)


@pytest.mark.parametrize("version", VERSIONS)
async def test_an_inspect_shows_the_forwarders_bindings(version: str) -> None:
    case = golden(f"inspect-v{version}")
    answer = json.loads(await answered(case, "/containers/web/json"))
    assert answer == case["client"]
    assert answer["NetworkSettings"]["Ports"] == {
        "80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "55001"}],
        "9443/tcp": None,
    }


@pytest.mark.parametrize("version", VERSIONS)
async def test_the_list_shows_the_forwarders_ports(version: str) -> None:
    case = golden(f"list-v{version}")
    answer = json.loads(await answered(case, "/containers/json"))
    assert answer == case["client"]
    assert [port.get("PublicPort") for port in answer[0]["Ports"]] == [None, 55001]


@pytest.mark.parametrize("version", VERSIONS)
async def test_without_a_forwarder_an_inspect_stays_as_it_is(version: str) -> None:
    case = {**golden(f"inspect-v{version}"), "forwarders": []}
    assert json.loads(await answered(case, "/containers/web/json")) == case["daemon"]


async def test_a_stopped_forwarder_publishes_nothing() -> None:
    case = golden("inspect-v1.57")
    case["forwarders"][0].update(State="exited", Ports=[])
    answer = json.loads(await answered(case, "/containers/web/json"))
    assert answer["NetworkSettings"]["Ports"] == {"80/tcp": None, "9443/tcp": None}
    assert answer["HostConfig"] == case["client"]["HostConfig"]


async def test_a_port_the_workload_does_not_expose_is_added() -> None:
    case = golden("inspect-v1.44")
    case["daemon"]["NetworkSettings"]["Ports"] = {}
    answer = json.loads(await answered(case, "/containers/web/json"))
    assert answer["NetworkSettings"]["Ports"] == {
        "80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "55001"}]
    }


async def test_an_unusable_inspect_is_an_error() -> None:
    case = golden("inspect-v1.57")
    del case["daemon"]["NetworkSettings"]
    with pytest.raises(DaemonError):
        await answered(case, "/containers/web/json")
