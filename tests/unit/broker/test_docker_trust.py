"""The trust store: approvals, refusals of a bad store, and two writers at once."""

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from modgudr.broker.docker.trust import TrustStore, TrustStoreError

SHA = "a" * 64

#: Waits for a line on stdin (the barrier), then approves each project.
_APPROVER = """
import os, sys
from pathlib import Path
from modgudr.broker.docker.trust import TrustStore

store = TrustStore(Path(sys.argv[1]), uid=os.getuid(), warn=print)
print("ready", flush=True)
sys.stdin.readline()
for project in sys.argv[2:]:
    store.approve(Path(project), project.encode())
"""


@pytest.fixture
def home(shortdir: Path) -> Path:
    return shortdir.resolve()


def _store(home: Path) -> TrustStore:
    return TrustStore(home, uid=os.getuid(), warn=pytest.fail)


def _put(home: Path, text: str, mode: int = 0o600) -> Path:
    directory = home / "trust"
    directory.mkdir(mode=0o700, exist_ok=True)
    path = directory / "docker.json"
    path.write_text(text)
    path.chmod(mode)
    return path


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_a_missing_store_approves_nothing(home: Path) -> None:
    assert _store(home).approval(Path("/p/repo")) is None
    assert not (home / "trust").exists()


def test_approve_and_revoke(home: Path) -> None:
    store = _store(home)
    project = Path("/p/repo")
    assert store.approve(project, b"one\n") is None
    first = store.approval(project)
    assert first is not None
    assert first.sha256 == hashlib.sha256(b"one\n").hexdigest()

    assert store.approve(project, b"two\n") == first
    second = store.approval(project)
    assert second is not None

    directory = home / "trust"
    assert (directory / f"{first.sha256}.yaml").read_bytes() == b"one\n"
    assert (directory / f"{second.sha256}.yaml").read_bytes() == b"two\n"
    assert _mode(directory) == 0o700
    for name in ("docker.json", "docker.lock", f"{second.sha256}.yaml"):
        assert _mode(directory / name) == 0o600
    assert json.loads(store.path.read_text()) == {
        "version": 1,
        "approved": {"/p/repo": {"sha256": second.sha256, "approvedAt": second.approvedAt}},
    }
    assert not list(directory.glob(".tmp-*"))

    assert store.revoke(project) == second
    assert store.approval(project) is None
    assert store.revoke(project) is None


@pytest.mark.parametrize(
    ("text", "mode", "reason"),
    [
        ("{", 0o600, "not valid JSON"),
        ("[]", 0o600, "not a JSON object"),
        ('{"version": 2, "approved": {}}', 0o600, "unknown version 2"),
        ('{"version": true, "approved": {}}', 0o600, "unknown version True"),
        ('{"version": 1}', 0o600, "approved"),
        ('{"version": 1, "approved": {}, "x": 1}', 0o600, "unknown key"),
        (
            '{"version": 1, "approved": {"/p": {"sha256": "../x", "approvedAt": ""}}}',
            0o600,
            "sha256",
        ),
        ('{"version": 1, "approved": {}}', 0o620, "group- or world-writable"),
    ],
    ids=["json", "list", "version-2", "version-true", "missing", "extra", "hash", "writable"],
)
def test_a_bad_store_is_refused_and_not_overwritten(
    home: Path, text: str, mode: int, reason: str
) -> None:
    path = _put(home, text, mode)
    store = _store(home)
    for act in (
        lambda: store.approval(Path("/p")),
        lambda: store.approve(Path("/p"), b"x"),
        lambda: store.revoke(Path("/p")),
    ):
        with pytest.raises(TrustStoreError) as caught:
            act()
        assert str(caught.value).startswith(f"the trust store `{path}` cannot be read: ")
        assert reason in str(caught.value)
    assert path.read_text() == text


def test_an_unreadable_store_is_refused(home: Path) -> None:
    (home / "trust" / "docker.json").mkdir(parents=True, mode=0o700)
    with pytest.raises(TrustStoreError, match="not a regular file"):
        _store(home).approval(Path("/p"))


def test_two_processes_approving_at_once_lose_nothing(home: Path) -> None:
    groups = [[f"/p/{side}-{index}" for index in range(10)] for side in ("left", "right")]
    processes = [
        subprocess.Popen(
            [sys.executable, "-c", _APPROVER, str(home), *group],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        for group in groups
    ]
    try:
        for process in processes:
            assert process.stdout is not None
            assert process.stdout.readline() == "ready\n"
        for process in processes:
            assert process.stdin is not None
            process.stdin.write("go\n")
            process.stdin.flush()
        for process in processes:
            process.communicate(timeout=60)
            assert process.returncode == 0
    finally:
        for process in processes:
            process.kill()
            process.wait()
    approved = json.loads(_store(home).path.read_text())["approved"]
    assert sorted(approved) == sorted(groups[0] + groups[1])


def test_an_approval_of_the_hash_in_a_hand_written_store_is_read(home: Path) -> None:
    _put(home, json.dumps({"version": 1, "approved": {"/p": {"sha256": SHA, "approvedAt": "x"}}}))
    found = _store(home).approval(Path("/p"))
    assert found is not None
    assert found.sha256 == SHA
