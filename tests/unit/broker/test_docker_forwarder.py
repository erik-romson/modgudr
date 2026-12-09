"""The forwarder program: the address rule, and the program run as a subprocess on loopback."""

import ast
import json
import queue
import socket
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Generator, Mapping
from ipaddress import IPv4Network
from typing import Any

import pytest

from modgudr.broker.docker.addresses import exit_lists
from modgudr.broker.docker.forwarder import PROGRAM, exit_command, relay_command
from modgudr.broker.docker.model import DockerCeiling, Egress

#: How long to wait for anything the program does.
BOUND = 5.0
SUBNETS = (IPv4Network("198.51.100.0/24"), IPv4Network("192.0.2.0/24"))
NO_LISTS: Mapping[str, list[str]] = {
    "deny": [],
    "private": [],
    "allowPrivate": [],
    "denyNames": [],
}


def _rule(**keys: object) -> Callable[..., str | None]:
    """`refusal` with the lists of a ceiling that is default except for `keys`."""
    ceiling = DockerCeiling.model_validate(
        {
            "registries": ["docker.io"],
            "maxContainers": 6,
            "memory": "4GiB",
            "cpus": 2,
            "forwarderImage": "python:3.13-alpine@sha256:" + "1" * 64,
            **keys,
        }
    )
    namespace: dict[str, Any] = {"__name__": "forwarder"}
    exec(PROGRAM, namespace)
    namespace["use_lists"](exit_lists(ceiling, SUBNETS, ()))
    return namespace["refusal"]


@pytest.mark.parametrize(
    "address",
    [
        "10.1.2.3",
        "::ffff:127.0.0.1",
        "::ffff:10.1.2.3",
        "2001:db8::1",
        "127.0.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "100.64.0.1",
        "198.51.100.9",
        "192.0.2.9",
    ],
)
def test_addresses_a_default_ceiling_refuses(address: str) -> None:
    assert _rule()(address, set()) is not None


def test_a_public_address_is_refused_only_when_denied() -> None:
    assert _rule()("203.0.113.7", set()) is None
    assert _rule(deniedCidrs=["203.0.113.0/24"])("203.0.113.7", set()) is not None
    assert _rule()("203.0.113.7", {"203.0.113.7"}) is not None


def test_allowed_private_ranges() -> None:
    allowed = _rule(allowedPrivateCidrs=["10.1.2.0/24"])
    assert allowed("10.1.2.3", set()) is None
    assert allowed("::ffff:10.1.2.3", set()) is None
    assert allowed("10.1.3.3", set()) is not None


def test_deny_wins_over_allow_private() -> None:
    both = _rule(deniedCidrs=["10.1.2.3/32"], allowedPrivateCidrs=["10.1.2.0/24"])
    assert both("10.1.2.3", set()) == "denied range 10.1.2.3/32"
    assert both("10.1.2.4", set()) is None


def test_a_mapped_address_is_judged_as_ipv4() -> None:
    rule = _rule()
    assert rule("::ffff:127.0.0.1", set()) == rule("127.0.0.1", set())
    assert rule("::ffff:10.1.2.3", set()) == rule("10.1.2.3", set())


def test_the_program_imports_only_the_standard_library() -> None:
    names: list[str] = []
    for node in ast.walk(ast.parse(PROGRAM)):
        if isinstance(node, ast.Import):
            names += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            names.append(str(node.module))
    assert names
    assert {name.split(".")[0] for name in names} <= sys.stdlib_module_names


class _Echo:
    """Echoes on 127.0.0.1, and says `bye` after the peer's half-close."""

    def __init__(self) -> None:
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen()
        self.port: int = self.server.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                connection, _ = self.server.accept()
            except OSError:
                return
            with connection:
                while data := connection.recv(65536):
                    connection.sendall(data)
                connection.sendall(b"bye")


class _Forwarder:
    def __init__(self, command: list[str]) -> None:
        self.process = subprocess.Popen(
            [sys.executable, *command[1:]], stdout=subprocess.PIPE, text=True
        )
        self.lines: queue.Queue[str] = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            self.lines.put(line)

    def connect(self, port: int) -> socket.socket:
        """The first connection the program takes; before it listens, connects are refused."""
        deadline = time.monotonic() + BOUND
        while True:
            try:
                return socket.create_connection(("127.0.0.1", port), timeout=BOUND)
            except ConnectionRefusedError:
                assert self.process.poll() is None, "the forwarder exited"
                assert time.monotonic() < deadline, "the forwarder does not listen"
                time.sleep(0.02)

    def log(self) -> dict[str, Any]:
        return json.loads(self.lines.get(timeout=BOUND))

    def stop(self) -> None:
        self.process.kill()
        self.process.wait()


Start = Callable[[list[str]], _Forwarder]


@pytest.fixture
def echo() -> Generator[_Echo]:
    server = _Echo()
    yield server
    server.server.close()


@pytest.fixture
def start() -> Generator[Start]:
    started: list[_Forwarder] = []

    def run(command: list[str]) -> _Forwarder:
        started.append(_Forwarder(command))
        return started[-1]

    yield run
    for forwarder in started:
        forwarder.stop()


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("0.0.0.0", 0))
        return probe.getsockname()[1]


def _program(mode: str, config: Mapping[str, object]) -> list[str]:
    return ["python3", "-c", PROGRAM, mode, json.dumps(config)]


def _exit(listen: int, port: int, hosts: Mapping[str, list[str]], **lists: list[str]) -> list[str]:
    config = {**NO_LISTS, **lists, "routes": {str(listen): f"h:{port}"}, "hosts": hosts}
    return _program("exit", config)


def _receive(connection: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        piece = connection.recv(size - len(data))
        assert piece, f"closed after {data!r}"
        data += piece
    return data


def _round_trip(connection: socket.socket) -> None:
    """Bytes both ways, then a half-close that reaches the server, whose reply still arrives."""
    with connection:
        connection.sendall(b"hello")
        assert _receive(connection, 5) == b"hello"
        connection.shutdown(socket.SHUT_WR)
        assert _receive(connection, 3) == b"bye"
        assert connection.recv(1) == b""


def _closed_at_once(connection: socket.socket) -> None:
    with connection:
        assert connection.recv(1) == b""


def test_an_exit_relays_both_ways_with_half_close(echo: _Echo, start: Start) -> None:
    listen = _free_port()
    forwarder = start(_exit(listen, echo.port, {"h": ["127.0.0.1"]}))
    _round_trip(forwarder.connect(listen))
    line = forwarder.log()
    assert line["route"] == f"{listen}->h:{echo.port}"
    assert (line["address"], line["result"], line["bytes"]) == ("127.0.0.1", "relayed", 13)
    assert line["time"] and line["peer"].startswith("127.0.0.1:")
    assert "hello" not in json.dumps(line)


def test_a_rebinding_name_is_checked_at_each_connect(echo: _Echo, start: Start) -> None:
    listen = _free_port()
    hosts = {"h": ["127.0.0.1", "10.0.0.5"]}
    forwarder = start(_exit(listen, echo.port, hosts, private=["10.0.0.0/8"]))
    _round_trip(forwarder.connect(listen))
    assert forwarder.log()["result"] == "relayed"
    _closed_at_once(forwarder.connect(listen))
    line = forwarder.log()
    assert (line["address"], line["result"]) == ("10.0.0.5", "refused")
    assert line["reason"] == "private range 10.0.0.0/8"


def test_a_denied_range_is_refused(echo: _Echo, start: Start) -> None:
    listen = _free_port()
    forwarder = start(_exit(listen, echo.port, {"h": ["127.0.0.1"]}, deny=["127.0.0.0/8"]))
    _closed_at_once(forwarder.connect(listen))
    assert forwarder.log()["result"] == "refused"


@pytest.mark.parametrize(
    ("answer", "result"),
    [("127.0.0.1", "refused"), ("EAI_NONAME", "relayed"), ("EAI_AGAIN", "refused")],
)
def test_the_address_of_a_denied_name(echo: _Echo, start: Start, answer: str, result: str) -> None:
    listen = _free_port()
    hosts = {"h": ["127.0.0.1"], "db.prod.example.com": [answer]}
    forwarder = start(_exit(listen, echo.port, hosts, denyNames=["db.prod.example.com"]))
    if result == "relayed":
        _round_trip(forwarder.connect(listen))
    else:
        _closed_at_once(forwarder.connect(listen))
    assert forwarder.log()["result"] == result


def test_a_route_that_does_not_resolve(start: Start) -> None:
    listen = _free_port()
    forwarder = start(_exit(listen, 443, {"h": ["EAI_NONAME"]}))
    _closed_at_once(forwarder.connect(listen))
    assert forwarder.log()["result"] == "unresolved"


def test_a_destination_that_resets_is_logged_as_relayed_with_the_reason(start: Start) -> None:
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()

    def reset() -> None:
        connection, _ = server.accept()
        received = 0
        while received < 100:
            received += len(connection.recv(100 - received))
        # A zero linger makes the close send a reset instead of a finish.
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        connection.close()

    threading.Thread(target=reset, daemon=True).start()
    try:
        listen = _free_port()
        forwarder = start(_exit(listen, server.getsockname()[1], {"h": ["127.0.0.1"]}))
        with forwarder.connect(listen) as connection:
            connection.sendall(b"x" * 100)
            # The forwarder half-closes towards the client once the destination is gone.
            assert connection.recv(1) == b""
        line = forwarder.log()
    finally:
        server.close()
    assert line["result"] == "relayed"
    assert line["reason"].startswith("destination: ")
    assert line["bytes"] == 100


def test_a_relay_forwards_to_a_different_port(echo: _Echo, start: Start) -> None:
    listen = _free_port()
    assert listen != echo.port
    forwarder = start(relay_command("127.0.0.1", {listen: echo.port}))
    _round_trip(forwarder.connect(listen))
    assert forwarder.log()["route"] == f"{listen}->127.0.0.1:{echo.port}"


def test_the_exit_command_runs(echo: _Echo, start: Start) -> None:
    listen = _free_port()
    command = exit_command({listen: Egress("127.0.0.1", echo.port)}, NO_LISTS)
    assert command[:4] == ["python3", "-c", PROGRAM, "exit"]
    forwarder = start(command)
    _round_trip(forwarder.connect(listen))


def test_an_unknown_key_is_refused() -> None:
    config: dict[str, object] = {"target": "w", "ports": {}, "extra": 1}
    done = subprocess.run(
        [sys.executable, *_program("relay", config)[1:]],
        capture_output=True,
        text=True,
        timeout=BOUND,
    )
    assert done.returncode == 1
    assert "unknown or missing keys" in done.stderr
