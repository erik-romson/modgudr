"""The forwarders on the real daemon: what a workload reaches, and what reaches a workload."""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import socketserver
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from tests.support.brokerfx import BrokerEnv, read_audit
from tests.support.brokerthread import BrokerThread
from tests.support.dockerfx import FakeSessions, agent_session
from tests.support.dockerlive import LiveDocker
from tests.support.dockerpolicyfx import make_docker_env, make_project

pytestmark = pytest.mark.docker_live

IMAGE = "python:3.13-alpine"
#: The Mac, and Docker's own networks, have private addresses.
PRIVATE = {"allowedPrivateCidrs": ["172.16.0.0/12", "192.168.0.0/16"]}
MAC = "host.docker.internal"
SERVER = ("python3", "-m", "http.server", "8000")

#: Prints `connected` when it is, and then what came back within 3 s.
PROBE = """
import socket, sys
try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3) as peer:
        print("connected", end=" ")
        peer.sendall(b"GET / HTTP/1.0\\r\\n\\r\\n")
        data = peer.recv(1000)
    print("answered", data.decode("latin-1").splitlines()[0]) if data else print("closed")
except OSError as error:
    print("failed", type(error).__name__)
"""
ECHOED = "connected answered GET / HTTP/1.0"
SERVED = "connected answered HTTP/1.0 200 OK"


def wait_until(condition: Callable[[], bool], what: str) -> None:
    """A forwarder or a server listens a moment after its container has started."""
    deadline = time.monotonic() + 30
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
    with socketserver.TCPServer(("127.0.0.1", 0), _Echo) as server:
        return server.server_address[1]


def http_status(port: int) -> int | None:
    """The answer to a GET on the Mac's 127.0.0.1."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("GET", "/")
        return connection.getresponse().status
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


@dataclass(frozen=True)
class Proxy:
    """A broker in front of the real daemon."""

    live: LiveDocker
    env: BrokerEnv
    project: Path
    sessions: FakeSessions

    def docker(self, *args: str, check: bool = True) -> tuple[int, str, str]:
        done = self.live.docker(*args, host=self.env.config.docker_socket, check=check)
        return done.returncode, done.stdout.strip(), done.stderr

    def run(self, profile: str, *flags: str) -> str:
        """A workload that serves HTTP on port 8000; returns its id."""
        label = ("--label", f"modgudr.profile={profile}")
        return self.docker("run", "-d", *label, *flags, IMAGE, *SERVER)[1]

    def probe(self, workload: str, address: str, port: int) -> str:
        """What PROBE prints in a workload."""
        return self.docker("exec", workload, "python3", "-c", PROBE, address, str(port))[1]

    def use_session(self, name: str) -> None:
        self.sessions.next = agent_session(self.project, name)


@contextmanager
def proxy(
    live: LiveDocker,
    root: Path,
    profiles: Mapping[str, Mapping[str, object]],
    ceiling: Mapping[str, object] = PRIVATE,
) -> Iterator[Proxy]:
    """Every profile lists IMAGE, which also runs the forwarders."""
    image = f"docker.io/library/{IMAGE}@{live.pull(IMAGE)}"
    project = Path(os.path.realpath(make_project(root)))
    sessions = FakeSessions(agent_session(project))
    env = make_docker_env(
        root,
        scoped=[project],
        daemon=os.fspath(live.socket),
        profiles={name: {"images": [image], **profile} for name, profile in profiles.items()},
        max_containers=20,
        ceiling={"forwarderImage": image, **ceiling},
        docker_sessions=sessions,
        docker_install_id=live.install_id,
    )
    with BrokerThread(env):
        yield Proxy(live, env, project, sessions)


def inspect(live: LiveDocker, container: str) -> dict[str, Any]:
    status, _, body = live.api("GET", f"/containers/{container}/json")
    assert status == 200, body
    return json.loads(body)


def find(live: LiveDocker, **labels: str) -> list[dict[str, Any]]:
    """The test's containers on the real daemon with these `modgudr.` labels."""
    found = [inspect(live, container) for container in live.labelled("containers")]
    wanted = {f"modgudr.{key}": value for key, value in labels.items()}
    return [c for c in found if wanted.items() <= c["Config"]["Labels"].items()]


def outside_address(container: Mapping[str, Any]) -> str:
    """Its address on the profile's outside network."""
    (address,) = [
        endpoint["IPAddress"]
        for name, endpoint in container["NetworkSettings"]["Networks"].items()
        if name.endswith("-out")
    ]
    assert address
    return address


def connections(live: LiveDocker, forwarder: Mapping[str, Any]) -> list[dict[str, Any]]:
    """What a forwarder has logged: an entry for each connection that ended."""
    return [json.loads(line) for line in live.docker("logs", forwarder["Id"]).stdout.splitlines()]


def exit_results(live: LiveDocker) -> list[tuple[str, str | None]]:
    """The result and the reason of each connection the one exit has logged."""
    (leave,) = find(live, role="exit")
    return [(entry["result"], entry["reason"]) for entry in connections(live, leave)]


def probe_from(live: LiveDocker, where: Sequence[str], address: str, port: int) -> str:
    """What PROBE prints, on the real daemon: `where` is the start of an exec or a run."""
    return live.docker(*where, "python3", "-c", PROBE, address, str(port)).stdout.strip()


def test_egress_reaches_the_listed_host_only(live: LiveDocker, shortdir: Path) -> None:
    with echo_server() as port:
        profiles = {"p1": {"egress": [f"{MAC}:{port}"]}, "p2": {}}
        with proxy(live, shortdir, profiles) as broker:
            one, two = broker.run("p1"), broker.run("p2")
            wait_until(lambda: broker.probe(one, MAC, port) == ECHOED, "egress through the door")
            for workload, address, number in (
                (one, "example.com", 80),
                (one, "1.1.1.1", 443),
                (two, MAC, port),
                # The default bridge's gateway.
                (two, "172.17.0.1", port),
            ):
                answer = broker.probe(workload, address, number)
                assert answer.startswith("failed"), (address, number, answer)
            # The next workload uses the same exit and door.
            before = [container["Id"] for container in find(live, role="exit")]
            broker.run("p1")
            assert [container["Id"] for container in find(live, role="exit")] == before


def test_the_exit_refuses_a_private_address(live: LiveDocker, shortdir: Path) -> None:
    with echo_server() as port:
        profiles = {"p1": {"egress": [f"{MAC}:{port}"]}}
        with proxy(live, shortdir, profiles, ceiling={}) as broker:
            one = broker.run("p1")

            def refused() -> bool:
                closed = broker.probe(one, MAC, port) == "connected closed"
                return closed and bool(exit_results(live))

            wait_until(refused, "the exit's refusal")
            ((result, reason), *_) = exit_results(live)
            assert (result, "private range" in (reason or "")) == ("refused", True)


def test_outside_networks_are_apart(live: LiveDocker, shortdir: Path) -> None:
    """Holds for ports that are not published. Docker lets every container reach a published one."""
    profiles = {"p1": {"egress": ["b.example.com:8000"]}, "p2": {}}
    with proxy(live, shortdir, profiles) as broker:
        broker.run("p2", "-p", "127.0.0.1::8000")
        one = broker.run("p1")
        (ingress,), (leave,), (door,) = (
            find(live, role="ingress"),
            find(live, role="exit"),
            find(live, role="door"),
        )
        targets = {
            "p1's door": (outside_address(door), 8000),
            "p1's exit": (outside_address(leave), 20000),
        }
        # Both listen, so a failed connection below means that the networks are apart.
        for name, (address, port) in targets.items():
            wait_until(
                lambda address=address, port=port: probe_from(
                    live, ("exec", door["Id"]), address, port
                ).startswith("connected"),
                f"{name}, from its own network",
            )
        assert broker.probe(one, "b.example.com", 8000).startswith("connected")

        label = ("--label", f"modgudr.broker={live.install_id}")
        origins = {
            "the default bridge": ("run", "--rm", "--network", "bridge", *label, IMAGE),
            "p2's outside network": ("exec", ingress["Id"]),
        }
        answers = {
            f"{origin} to {name}": probe_from(live, command, address, port)
            for origin, command in origins.items()
            for name, (address, port) in targets.items()
        }
        assert all(answer.startswith("failed") for answer in answers.values()), answers

        # No packet is routed between the networks of a container that is on both.
        for container in (door, ingress):
            routing = live.docker("exec", container["Id"], "cat", "/proc/sys/net/ipv4/ip_forward")
            assert routing.stdout.strip() == "0"


def test_published_ports(live: LiveDocker, shortdir: Path) -> None:
    fixed = free_port()
    with proxy(live, shortdir, {"p1": {"ports": [fixed]}}) as broker:
        chosen = broker.run("p1", "-p", "127.0.0.1::8000")
        address, _, port = broker.docker("port", chosen, "8000/tcp")[1].rpartition(":")
        assert address == "127.0.0.1"
        wait_until(lambda: http_status(int(port)) == 200, "the port Docker chose")

        listed = broker.run("p1", "-p", f"127.0.0.1:{fixed}:8000")
        assert broker.docker("port", listed, "8000/tcp")[1] == f"127.0.0.1:{fixed}"
        assert f"127.0.0.1:{fixed}->8000/tcp" in broker.docker("ps", "--format", "{{.Ports}}")[1]
        wait_until(lambda: http_status(fixed) == 200, "the fixed port")

        broker.use_session("b")
        flags = ("-d", "-p", f"127.0.0.1:{fixed}:8000")
        code, _, error = broker.docker("run", *flags, IMAGE, *SERVER, check=False)
        assert code != 0
        assert f"port {fixed} is in use on 127.0.0.1" in error
        assert find(live, owner="key-b") == []

        def conflict() -> bool:
            return 409 in [r.get("status") for r in read_audit(broker.env.audit_dir)]

        wait_until(conflict, "the record of the 409")
        broker.use_session("a")
        assert len(find(live, role="ingress")) == 2
        broker.docker("rm", "-f", listed)
        assert len(find(live, role="ingress")) == 1


def test_profiles_and_sessions_are_apart(live: LiveDocker, shortdir: Path) -> None:
    with proxy(live, shortdir, {"p1": {}, "p2": {}}) as broker:
        one, beside, other_profile = broker.run("p1"), broker.run("p1"), broker.run("p2")
        broker.use_session("b")
        other_session = broker.run("p1")
        broker.use_session("a")

        def names(workload: str) -> tuple[str, str]:
            """Its alias and its address on its profile network."""
            container = inspect(live, workload)
            (endpoint,) = container["NetworkSettings"]["Networks"].values()
            return container["Config"]["Labels"]["modgudr.alias"], endpoint["IPAddress"]

        for name in names(beside):
            wait_until(lambda name=name: broker.probe(one, name, 8000) == SERVED, name)
        for name in (*names(other_profile), *names(other_session)):
            answer = broker.probe(one, name, 8000)
            assert answer.startswith("failed"), (name, answer)
