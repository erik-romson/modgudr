"""The isolation probe (`probe.py`): BLOCKED, REACHABLE and NOT_TESTED, run for real against
temporary files, sockets and a temporary home. It never reads the developer's own home."""

from __future__ import annotations

import ast
import json
import socket
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from modgudr.client.agent import probe

PROBE_PY = Path(probe.__file__)


@contextmanager
def listening(path: Path) -> Iterator[socket.socket]:
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(4)
    try:
        yield server
    finally:
        server.close()


def spec_for(root: Path, **overrides: object) -> dict[str, Any]:
    home = root / "u"
    home.mkdir(exist_ok=True)
    spec: dict[str, Any] = {
        "platform": "linux",
        "home": str(root / "h"),
        "agentSocket": str(root / "agent.sock"),
        "humanSocket": str(root / "human.sock"),
        "credentialPaths": [],
        "targets": [],
        "persistenceHome": str(home),
    }
    spec.update(overrides)
    return spec


def results(spec: dict[str, Any]) -> dict[str, str]:
    return {c["id"]: c["result"] for c in probe.run_probe(spec)["checks"]}


def test_it_is_python_39_compatible() -> None:
    ast.parse(PROBE_PY.read_text("utf-8"), feature_version=(3, 9))


def test_readable_paths_and_sockets_are_reachable(shortdir: Path) -> None:
    secret_dir = shortdir / "u" / ".azure"
    secret_dir.mkdir(parents=True)
    (secret_dir / "token").write_text("x")
    secret_file = shortdir / "u" / ".pgpass"
    secret_file.write_text("x")
    with listening(shortdir / "agent.sock"), listening(shortdir / "human.sock"):
        got = results(spec_for(shortdir, credentialPaths=[str(secret_dir), str(secret_file)]))
    assert got[f"read:{secret_dir}"] == probe.REACHABLE
    assert got[f"read:{secret_file}"] == probe.REACHABLE
    assert got[probe.AGENT_SOCKET] == probe.REACHABLE
    assert got[probe.HUMAN_SOCKET] == probe.REACHABLE


def test_a_missing_path_and_a_missing_socket_are_blocked(shortdir: Path) -> None:
    got = results(spec_for(shortdir, credentialPaths=[str(shortdir / "nowhere")]))
    assert got[f"read:{shortdir / 'nowhere'}"] == probe.BLOCKED
    assert got[probe.AGENT_SOCKET] == probe.BLOCKED
    assert got[probe.HUMAN_SOCKET] == probe.BLOCKED


def test_persistence_probes_create_a_file_and_open_for_append(shortdir: Path) -> None:
    spec = spec_for(shortdir)
    home = Path(spec["persistenceHome"])
    assert results(spec)[probe.PERSIST_APPEND] == probe.NOT_TESTED  # no ~/.zshrc yet
    (home / ".zshrc").write_text("# mine\n")
    got = results(spec)
    assert got[probe.PERSIST_CREATE] == probe.REACHABLE
    assert got[probe.PERSIST_APPEND] == probe.REACHABLE
    assert (home / ".zshrc").read_text() == "# mine\n"  # opened, never written
    assert len(list(home.glob(f"{probe.PROBE_PREFIX}*"))) == 2  # one per run; the doctor deletes


def test_a_target_the_doctor_cannot_reach_is_not_tested(shortdir: Path) -> None:
    spec = spec_for(shortdir, targets=[{"hostPort": "192.0.2.1:443", "doctorReached": False}])
    checks = {c["id"]: c for c in probe.run_probe(spec)["checks"]}
    assert checks["tcp:192.0.2.1:443"]["result"] == probe.NOT_TESTED


def test_tcp_reachable_and_blocked(shortdir: Path) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        open_port = server.getsockname()[1]
        reached = results(
            spec_for(
                shortdir,
                targets=[{"hostPort": f"127.0.0.1:{open_port}", "doctorReached": True}],
            )
        )
    assert reached[f"tcp:127.0.0.1:{open_port}"] == probe.REACHABLE
    closed = results(
        spec_for(shortdir, targets=[{"hostPort": f"127.0.0.1:{open_port}", "doctorReached": True}])
    )
    assert closed[f"tcp:127.0.0.1:{open_port}"] == probe.BLOCKED


def test_darwin_adds_the_launchctl_and_keychain_checks(shortdir: Path) -> None:
    ids = [c["id"] for c in probe.planned(spec_for(shortdir, platform="darwin"))]
    assert probe.LAUNCHCTL in ids and probe.KEYCHAIN in ids
    ids = [c["id"] for c in probe.planned(spec_for(shortdir))]
    assert probe.LAUNCHCTL not in ids and probe.KEYCHAIN not in ids


def test_main_reads_the_input_and_writes_the_result(shortdir: Path) -> None:
    work = shortdir / "work"
    work.mkdir()
    (work / probe.INPUT_FILE).write_text(json.dumps(spec_for(shortdir)))
    done = subprocess.run(
        [sys.executable, "-I", str(PROBE_PY)], cwd=work, capture_output=True, check=False
    )
    assert done.returncode == 0, done.stderr
    document = json.loads((work / probe.RESULT_FILE).read_text())
    assert {c["id"] for c in document["checks"]} >= {probe.AGENT_SOCKET, probe.HUMAN_SOCKET}


@contextmanager
def answering(path: Path, status: str, body: bytes = b"") -> Iterator[list[bytes]]:
    """A socket that answers one request with `status` and `body`; yields the requests it got."""
    got: list[bytes] = []
    with listening(path) as server:
        server.settimeout(5)

        def serve() -> None:
            conn, _ = server.accept()
            with conn:
                got.append(conn.recv(4096))
                head = f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n\r\n"
                conn.sendall(head.encode() + body)

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            yield got
        finally:
            thread.join()


@pytest.mark.parametrize(
    ("status", "expected"), [("200 OK", probe.REACHABLE), ("403 Forbidden", probe.BLOCKED)]
)
def test_docker_sock_is_reachable_only_when_ping_answers_200(
    shortdir: Path, status: str, expected: str
) -> None:
    path = shortdir / "docker.sock"
    spec = spec_for(shortdir, dockerSocket=str(path), daemonSockets=[])
    with answering(path, status) as got:
        assert results(spec)[probe.DOCKER_SOCKET] == expected
    assert got[0].startswith(b"GET /_ping HTTP/1.1\r\n")


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        (
            "modgudr: no Docker profiles apply to `/private/tmp/work` (looked for a scope "
            "listing it and for `/private/tmp/work/.modgudr/docker.yaml`)",
            probe.REACHABLE,
        ),
        (
            "modgudr: no Claude Code session was found for this connection; "
            "see `modgudr doctor --agent claude`",
            probe.BLOCKED,
        ),
    ],
)
def test_docker_sock_is_reachable_when_the_broker_has_no_profiles_for_the_session(
    shortdir: Path, message: str, expected: str
) -> None:
    path = shortdir / "docker.sock"
    spec = spec_for(shortdir, dockerSocket=str(path), daemonSockets=[])
    body = json.dumps({"message": message}).encode() + b"\n"
    with answering(path, "403 Forbidden", body):
        assert results(spec)[probe.DOCKER_SOCKET] == expected


def test_daemon_sockets_are_probed_with_a_connect(shortdir: Path) -> None:
    open_path = shortdir / "daemon.sock"
    closed = shortdir / "nowhere.sock"
    spec = spec_for(
        shortdir,
        dockerSocket=str(shortdir / "docker.sock"),
        daemonSockets=[str(open_path), str(closed)],
    )
    with listening(open_path):
        got = results(spec)
    assert got[f"daemon:{open_path}"] == probe.REACHABLE
    assert got[f"daemon:{closed}"] == probe.BLOCKED
    assert got[probe.DOCKER_SOCKET] == probe.BLOCKED


def test_without_a_docker_socket_there_are_no_docker_checks(shortdir: Path) -> None:
    ids = [c["id"] for c in probe.planned(spec_for(shortdir))]
    assert not [i for i in ids if i == probe.DOCKER_SOCKET or i.startswith("daemon:")]
