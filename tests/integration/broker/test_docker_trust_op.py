"""`trust-show`, `trust-approve` and `trust-revoke` on `human.sock`, with an in-process broker."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from modgudr.broker.app import Broker
from modgudr.broker.docker.profiles import ProfileRefused, effective_profiles
from tests.support.brokerfx import BrokerEnv, call, error, read_audit, result_data, running
from tests.support.dockerpolicyfx import (
    IMAGE,
    PROJECT,
    make_docker_env,
    make_project,
    write_project,
)


@pytest.fixture
def project(shortdir: Path) -> Path:
    return Path(os.path.realpath(make_project(shortdir)))


@pytest.fixture
def env(shortdir: Path, project: Path) -> BrokerEnv:
    return make_docker_env(shortdir, scoped=[project])


@pytest.fixture
async def broker(env: BrokerEnv) -> AsyncIterator[Broker]:
    async with running(env) as b:
        yield b


def records(env: BrokerEnv, record_type: str) -> list[dict[str, object]]:
    return [r for r in read_audit(env.audit_dir) if r["type"] == record_type]


async def trust(env: BrokerEnv, op: str, project: Path, **args: str) -> list[dict[str, object]]:
    return await call(env.human_socket, f"trust-{op}", args={"project": str(project), **args})


async def show(env: BrokerEnv, project: Path) -> dict[str, object]:
    return result_data(await trust(env, "show", project))


def profiles_of(broker: Broker, project: Path) -> list[str]:
    docker = broker.policy.docker
    assert docker is not None
    return list(
        effective_profiles(project, docker, broker.trust, docker.ceiling, broker.facts.deny_hosts)
    )


async def test_a_new_file_is_shown_and_approved(
    env: BrokerEnv, broker: Broker, project: Path
) -> None:
    sha256 = write_project(project, PROJECT)
    shown = await show(env, project)
    assert shown["path"] == str(project / ".modgudr" / "docker.yaml")
    assert (shown["status"], shown["sha256"], shown["approvedSha256"]) == ("new", sha256, None)
    assert (shown["profiles"], shown["overrides"], shown["problems"]) == (["db"], [], [])
    assert "+  db:" in str(shown["diff"])
    assert records(env, "trust") == []

    frames = await trust(env, "approve", project, sha256=sha256)
    assert result_data(frames)["sha256"] == sha256
    (record,) = records(env, "trust")
    assert record["auditId"] == frames[1]["auditId"]
    assert (record["action"], record["path"]) == ("approve", shown["path"])
    assert (record["sha256"], record["previous"]) == (sha256, None)

    after = await show(env, project)
    assert (after["status"], after["approvedSha256"], after["diff"]) == ("approved", sha256, "")
    assert profiles_of(broker, project) == ["shared", "db"]


async def test_a_file_changed_after_show_is_not_approved(
    env: BrokerEnv, broker: Broker, project: Path
) -> None:
    old = write_project(project, PROJECT)
    await show(env, project)
    write_project(project, PROJECT + "# edited\n")
    err = error(await trust(env, "approve", project, sha256=old))
    assert err["code"] == "denied"
    assert err["message"] == "the file changed since you looked; run `modgudr trust` again"
    assert records(env, "trust") == []
    assert records(env, "denied")[-1]["rule"] == "changed"
    assert (await show(env, project))["status"] == "new"


async def test_a_changed_file_has_a_diff(env: BrokerEnv, broker: Broker, project: Path) -> None:
    old = write_project(project, PROJECT)
    result_data(await trust(env, "approve", project, sha256=old))
    new = write_project(project, PROJECT + "    ports: [8080]\n")
    shown = await show(env, project)
    assert (shown["status"], shown["sha256"], shown["approvedSha256"]) == ("changed", new, old)
    assert "+    ports: [8080]" in str(shown["diff"]).split("\n")
    result_data(await trust(env, "approve", project, sha256=new))
    assert records(env, "trust")[-1]["previous"] == old


async def test_a_carriage_return_does_not_reach_the_diff(
    env: BrokerEnv, broker: Broker, project: Path
) -> None:
    write_project(project, PROJECT + "    ports: [8080]\r# hidden\n")
    diff = str((await show(env, project))["diff"])
    assert "\r" not in diff
    assert "+    ports: [8080]" in diff.split("\n")


async def test_a_profile_named_like_a_scope_profile_is_an_override(
    env: BrokerEnv, broker: Broker, project: Path
) -> None:
    write_project(project, PROJECT.replace("  db:", "  shared:"))
    assert (await show(env, project))["overrides"] == ["shared"]


async def test_a_profile_over_the_ceiling_is_not_approved(
    env: BrokerEnv, broker: Broker, project: Path
) -> None:
    sha256 = write_project(project, PROJECT + "    memory: 8GiB\n")
    problems = (await show(env, project))["problems"]
    assert isinstance(problems, list) and "memory" in problems[0]
    err = error(await trust(env, "approve", project, sha256=sha256))
    assert err["code"] == "denied"
    assert "profile 'db': memory:" in str(err["message"])
    assert "limit" in str(err["message"])
    assert records(env, "trust") == []


async def test_a_removed_file_is_revoked_and_the_scope_applies_again(
    env: BrokerEnv, broker: Broker, project: Path
) -> None:
    sha256 = write_project(project, PROJECT)
    result_data(await trust(env, "approve", project, sha256=sha256))
    (project / ".modgudr" / "docker.yaml").unlink()

    shown = await show(env, project)
    assert (shown["status"], shown["sha256"], shown["approvedSha256"]) == ("removed", None, sha256)
    assert shown["scopeProfiles"] == ["shared"]
    assert "-  db:" in str(shown["diff"])
    with pytest.raises(ProfileRefused):
        profiles_of(broker, project)
    refused = error(await trust(env, "approve", project, sha256=sha256))
    assert refused["message"] == f"no .modgudr/docker.yaml in {project}"

    result_data(await trust(env, "revoke", project))
    record = records(env, "trust")[-1]
    assert (record["action"], record["sha256"], record["previous"]) == ("revoke", None, sha256)
    assert len(records(env, "trust")) == 2
    assert profiles_of(broker, project) == ["shared"]


async def test_revoking_without_an_approval_is_refused(
    env: BrokerEnv, broker: Broker, project: Path
) -> None:
    err = error(await trust(env, "revoke", project))
    assert err["message"] == f"no approval for `{project}`"
    assert records(env, "trust") == []
    assert records(env, "bad_request")[-1]["op"] == "trust-revoke"


async def test_a_revoked_file_that_exists_is_refused_like_a_new_one(
    env: BrokerEnv, broker: Broker, project: Path
) -> None:
    sha256 = write_project(project, PROJECT)
    result_data(await trust(env, "approve", project, sha256=sha256))
    result_data(await trust(env, "revoke", project))
    assert (await show(env, project))["status"] == "new"
    with pytest.raises(ProfileRefused, match="is not approved"):
        profiles_of(broker, project)


async def test_the_project_is_taken_as_a_real_path(
    env: BrokerEnv, broker: Broker, project: Path, shortdir: Path
) -> None:
    sha256 = write_project(project, PROJECT)
    link = shortdir / "link"
    link.symlink_to(project)
    result_data(await trust(env, "approve", link, sha256=sha256))
    assert (await show(env, project))["status"] == "approved"
    relative = error(await trust(env, "show", Path("project")))
    assert relative["code"] == "bad_request"


async def test_unusable_inputs_are_refused(env: BrokerEnv, broker: Broker, project: Path) -> None:
    missing = error(await trust(env, "show", project))
    assert missing["message"] == f"no .modgudr/docker.yaml in {project}"
    write_project(project, f"profiles:\n  db:\n    images: [{IMAGE}]\n    extra: 1\n")
    unknown = error(await trust(env, "show", project))
    assert unknown["code"] == "bad_request" and "extra" in str(unknown["message"])
    store = env.home / "trust"
    store.mkdir(mode=0o700)
    (store / "docker.json").write_text("{")
    broken = error(await trust(env, "revoke", project))
    assert broken["code"] == "internal" and "trust store" in str(broken["message"])
    assert records(env, "trust") == []
