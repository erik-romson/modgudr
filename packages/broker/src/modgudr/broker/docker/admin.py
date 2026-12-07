"""What `modgudr trust` asks the broker: show, approve and revoke a project file's approval."""

from __future__ import annotations

import difflib
import os
from collections.abc import Collection
from pathlib import Path

from .model import DockerPolicy
from .profiles import project_problems, scope_profiles
from .project import PROJECT_DIR, PROJECT_FILE, ProjectFile, project_file_path, read_project_file
from .trust import Approval, TrustStore

CHANGED_MESSAGE = "the file changed since you looked; run `modgudr trust` again"


class TrustRefused(Exception):
    def __init__(self, code: str, message: str, *, rule: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.rule = rule


def _missing(start_dir: Path) -> TrustRefused:
    return TrustRefused("not_found", f"no {PROJECT_DIR}/{PROJECT_FILE} in {start_dir}")


def _diff(approved: bytes, current: bytes) -> str:
    """A unified diff without line terminators inside a line: a carriage return in the file must
    not overwrite what the developer reads on the terminal."""
    lines = difflib.unified_diff(
        approved.decode("utf-8").splitlines(keepends=True),
        current.decode("utf-8").splitlines(keepends=True),
        fromfile="approved",
        tofile="current",
    )
    return "\n".join(part for line in lines for part in line.splitlines())


def show_project(
    start_dir: Path, policy: DockerPolicy, trust: TrustStore, target_hosts: Collection[str]
) -> dict[str, object]:
    """The state of `start_dir`'s project file against its approval."""
    approval = trust.approval(start_dir)
    project = read_project_file(start_dir, uid=os.getuid())
    if project is None:
        if approval is None:
            raise _missing(start_dir)
        status = "removed"
    elif approval is None:
        status = "new"
    else:
        status = "approved" if approval.sha256 == project.sha256 else "changed"
    diff = ""
    if status != "approved":
        approved = b"" if approval is None else trust.copy(approval.sha256)
        diff = _diff(approved, b"" if project is None else project.content)
    scoped = scope_profiles(start_dir, policy)
    names = [] if project is None else list(project.profiles)
    return {
        "path": str(project_file_path(start_dir)),
        "status": status,
        "sha256": None if project is None else project.sha256,
        "approvedSha256": None if approval is None else approval.sha256,
        "diff": diff,
        "profiles": names,
        "overrides": [name for name in names if name in scoped],
        #: What applies after a revoke of a removed file.
        "scopeProfiles": list(scoped) if project is None else [],
        "problems": (
            [] if project is None else project_problems(project, policy.ceiling, target_hosts)
        ),
    }


def approve_project(
    start_dir: Path,
    sha256: str,
    policy: DockerPolicy,
    trust: TrustStore,
    target_hosts: Collection[str],
) -> tuple[ProjectFile, Approval | None]:
    """Approve the file as it is now, when it is the one `sha256` names and it fits the ceiling.
    Returns the file and the approval it replaces."""
    project = read_project_file(start_dir, uid=os.getuid())
    if project is None:
        raise _missing(start_dir)
    if project.sha256 != sha256:
        raise TrustRefused("denied", CHANGED_MESSAGE, rule="changed")
    problems = project_problems(project, policy.ceiling, target_hosts)
    if problems:
        raise TrustRefused("denied", "; ".join(problems), rule="ceiling")
    return project, trust.approve(start_dir, project.content)


def revoke_project(start_dir: Path, trust: TrustStore) -> Approval:
    """Remove the approval, whether or not the file is there, and return it."""
    previous = trust.revoke(start_dir)
    if previous is None:
        raise TrustRefused("not_found", f"no approval for `{start_dir}`")
    return previous
