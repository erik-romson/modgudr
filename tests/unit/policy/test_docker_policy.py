"""The `docker:` policy: the ceiling, the user's section, scopes and `check_profile`."""

import os
import shutil
from ipaddress import IPv4Network
from pathlib import Path

import pytest

from modgudr.broker.docker.model import Egress, ProfileSet, check_profile
from modgudr.broker.policy.load import Policy, PolicyError, load_policy
from tests.support.policyfx import DATA, ME, copy_valid, fake_registry, put, root_company_fstat

USER_FILE = "55-docker.yaml"
DIGEST = "sha256:" + "0" * 64


def docker_set(dst: Path) -> Path:
    """The valid set with the `docker:` company file and 5x file over it."""
    policy_dir = copy_valid(dst)
    for source in (DATA / "valid" / "docker").glob("*.yaml"):
        shutil.copyfile(source, policy_dir / source.name)
        (policy_dir / source.name).chmod(0o644)
    return policy_dir


def load(policy_dir: Path) -> Policy:
    return load_policy(
        policy_dir,
        fake_registry(),
        uid=ME,
        fstat=root_company_fstat(policy_dir),
        user_home=policy_dir.parent / "u",
    )


def refusal(policy_dir: Path) -> str:
    with pytest.raises(PolicyError) as info:
        load(policy_dir)
    return str(info.value)


def invalid(name: str) -> str:
    return (DATA / "invalid" / f"{name}.yaml").read_text()


def test_the_schema_loads(shortdir: Path) -> None:
    policy = load(docker_set(shortdir))
    docker = policy.docker
    assert docker is not None
    home = shortdir / "u"
    assert docker.daemon == home / ".docker" / "run" / "docker.sock"
    assert docker.ceiling.memory == 4 * 1024**3
    assert docker.ceiling.cpus == 2
    assert docker.ceiling.maxContainers == 6
    builds = docker.ceiling.builds
    assert builds is not None
    assert (builds.maxContext, builds.timeoutMinutes, builds.maxImages) == (536870912, 30, 4)
    assert docker.ceiling.deniedCidrs == (IPv4Network("203.0.113.0/24"),)
    assert docker.ceiling.forwarderImage.tag == "3.13-alpine"
    assert docker.registries["registry.example.com"].username == "ci-reader"
    assert list(docker.scopes) == ["shop"]
    shop = docker.scopes["shop"]
    assert shop.paths == (os.path.realpath(home / "projects" / "shop"),)
    assert list(shop.docker.profiles) == ["oracle", "phone"]
    oracle, phone = shop.docker.profiles["oracle"], shop.docker.profiles["phone"]
    assert oracle.memory == 3 * 1024**3
    assert (oracle.egress, oracle.ports) == ((), ())
    assert (oracle.publish, oracle.sealed) == ("loopback", False)
    assert oracle.images[0].name == "docker.io/gvenzl/oracle-free"
    assert phone.egress == (Egress("api.example.com", 443),)
    assert phone.ports == (8080, 9443)
    assert "sf" in policy.targets


def test_without_docker_the_policy_has_none(shortdir: Path) -> None:
    assert load(copy_valid(shortdir)).docker is None


def test_a_file_with_only_scopes_loads(shortdir: Path) -> None:
    policy_dir = docker_set(shortdir)
    put(
        policy_dir,
        "56-scopes.yaml",
        "scopes:\n  tools:\n    paths: [/srv/tools]\n    docker:\n      profiles:\n"
        f"        breaker:\n          images: [alpine@{DIGEST}]\n",
    )
    docker = load(policy_dir).docker
    assert docker is not None
    # A profile may be named like a later-slice key.
    assert list(docker.scopes["tools"].docker.profiles) == ["breaker"]


@pytest.mark.parametrize("key", ["docker", "scopes"])
def test_docker_without_the_company_section_is_refused(shortdir: Path, key: str) -> None:
    policy_dir = copy_valid(shortdir)
    text = {"docker": "docker:\n  daemon: /d.sock\n", "scopes": "scopes: {}\n"}[key]
    put(policy_dir, USER_FILE, text)
    assert f"{USER_FILE}: {key}: the company file does not enable docker" in refusal(policy_dir)


def test_a_file_with_nothing_in_it_is_refused(shortdir: Path) -> None:
    policy_dir = copy_valid(shortdir)
    put(policy_dir, USER_FILE, "{}\n")
    assert f"{USER_FILE}: needs at least one of" in refusal(policy_dir)


PROFILE = "scopes.shop.docker.profiles.db"

USER_CASES = [
    ("no-digest", f"{PROFILE}.images.0", "has no digest"),
    ("registry-not-allowed", f"{PROFILE}.images", "'quay.io'"),
    ("egress-ip", f"{PROFILE}.egress.0", "is not a DNS name"),
    ("egress-wildcard", f"{PROFILE}.egress.0", "is not a DNS name"),
    ("egress-no-port", f"{PROFILE}.egress.0", "expected host:port"),
    ("egress-denied-host", f"{PROFILE}.egress", "is denied"),
    ("low-port", f"{PROFILE}.ports.0", "greater than or equal to 1024"),
    ("publish-lan", f"{PROFILE}.publish", "publishLan"),
    ("memory-over", f"{PROFILE}.memory", "over the company's limit"),
    ("cpus-over", f"{PROFILE}.cpus", "over the company's limit"),
    ("unknown-profile-key", f"{PROFILE}.volumes", "unknown key"),
    ("later-slice-key", f"{PROFILE}.breaker", "not supported in this version"),
    ("duplicate-key", "sealed", "duplicate key"),
    ("scope-targets", "scopes.shop.targets", "not supported in this version"),
    ("same-path", "scopes.other.paths", "already listed by the scope 'shop'"),
    ("relative-path", "scopes.shop.paths.0", "expected an absolute path"),
    ("bad-scope-name", "scopes.Shop", "invalid name"),
]


@pytest.mark.parametrize(("case", "key", "message"), USER_CASES)
def test_invalid_user_file(shortdir: Path, case: str, key: str, message: str) -> None:
    policy_dir = docker_set(shortdir)
    put(policy_dir, USER_FILE, invalid(f"docker-user--{case}"))
    text = refusal(policy_dir)
    assert USER_FILE in text and key in text and message in text


COMPANY_CASES = [
    ("public-allowed-private", "docker.allowedPrivateCidrs.0", "private ranges"),
    ("loopback-allowed-private", "docker.allowedPrivateCidrs.0", "private ranges"),
    ("host-bits", "docker.deniedCidrs.0", "host bits"),
    ("ipv6", "docker.deniedCidrs.0", "IPv6 is refused"),
    ("no-registries", "docker.registries", "at least 1"),
    ("unknown-key", "docker.volumes", "unknown key"),
    ("empty", "docker", "valid dictionary"),
    ("builds-missing-key", "docker.builds.maxImages", "required key is missing"),
    ("builds-unknown-key", "docker.builds.cache", "unknown key"),
    ("builds-zero-timeout", "docker.builds.timeoutMinutes", "greater than 0"),
]


@pytest.mark.parametrize(("case", "key", "message"), COMPANY_CASES)
def test_invalid_company_section(shortdir: Path, case: str, key: str, message: str) -> None:
    policy_dir = docker_set(shortdir)
    put(policy_dir, "00-company.yaml", invalid(f"docker-company--{case}"))
    text = refusal(policy_dir)
    assert "00-company.yaml" in text and key in text and message in text
    assert "does not enable docker" not in text


def test_a_missing_daemon_is_refused(shortdir: Path) -> None:
    policy_dir = docker_set(shortdir)
    put(policy_dir, USER_FILE, invalid("docker-user--no-daemon"))
    assert "docker.daemon: required key is missing" in refusal(policy_dir)


def test_two_files_may_not_set_the_daemon(shortdir: Path) -> None:
    policy_dir = docker_set(shortdir)
    put(policy_dir, "56-more.yaml", "docker:\n  daemon: /other.sock\n")
    assert f"56-more.yaml: docker.daemon: is already set in {USER_FILE}" in refusal(policy_dir)


def test_scopes_and_registries_are_defined_once(shortdir: Path) -> None:
    policy_dir = docker_set(shortdir)
    text = (policy_dir / USER_FILE).read_text().replace("  daemon: ~/.docker/run/docker.sock\n", "")
    put(policy_dir, "56-more.yaml", text)
    refused = refusal(policy_dir)
    assert f"scopes.shop: scope is already defined in {USER_FILE}" in refused
    assert f"docker.registries.registry.example.com: is already defined in {USER_FILE}" in refused


def profiles(**keys: object) -> ProfileSet:
    return ProfileSet.model_validate({"profiles": {"p": {"images": [f"alpine@{DIGEST}"], **keys}}})


def test_check_profile_and_the_target_hosts(shortdir: Path) -> None:
    docker = load(docker_set(shortdir)).docker
    assert docker is not None
    profile = profiles(egress=["DB.example.net:5432"]).profiles["p"]
    hosts = ("db.example.net",)
    assert check_profile(profile, docker.ceiling, None) == []
    [problem] = check_profile(profile, docker.ceiling, hosts)
    assert problem.startswith("egress: db.example.net:5432 is the host of a target")
    open_ceiling = docker.ceiling.model_copy(update={"egressToTargets": True})
    assert check_profile(profile, open_ceiling, hosts) == []


def test_a_wildcard_target_host_covers_its_subdomains(shortdir: Path) -> None:
    docker = load(docker_set(shortdir)).docker
    assert docker is not None
    hosts = ("*.azmk8s.io",)
    open_ceiling = docker.ceiling.model_copy(update={"egressToTargets": True})
    for host, covered in [
        ("x.azmk8s.io", True),
        ("a.b.azmk8s.io", True),
        ("azmk8s.io", False),
        ("notazmk8s.io", False),
    ]:
        profile = profiles(egress=[f"{host}:443"]).profiles["p"]
        problems = check_profile(profile, docker.ceiling, hosts)
        assert bool(problems) is covered, host
        assert all("is the host of a target" in problem for problem in problems)
        assert check_profile(profile, open_ceiling, hosts) == []


def test_a_denied_wildcard_covers_subdomains_only(shortdir: Path) -> None:
    docker = load(docker_set(shortdir)).docker
    assert docker is not None
    for host, denied in [
        ("a.prod.example.com", True),
        ("a.b.prod.example.com", True),
        ("prod.example.com", False),
        ("notprod.example.com", False),
        ("login.example.com", True),
    ]:
        profile = profiles(egress=[f"{host}:443"]).profiles["p"]
        assert bool(check_profile(profile, docker.ceiling, None)) is denied, host


@pytest.mark.parametrize(
    "egress",
    ["127.1:80", "0x7f000001:80", "[::1]:80", "db.example.com.:80", "db:0", "db:65536"],
)
def test_egress_entries_that_are_refused(egress: str) -> None:
    with pytest.raises(ValueError, match=r"DNS name|host:port"):
        profiles(egress=[egress])


@pytest.mark.parametrize(
    "name",
    [
        "shop",
        "docker.io/library/shop:local",
        "library/shop:local",
        "ghcr.io/a/b:1",
        f"shop:local@{DIGEST}",
        "Shop:local",
    ],
)
def test_build_names_that_are_refused(name: str) -> None:
    with pytest.raises(ValueError, match=r"builds"):
        profiles(builds=[name])


def test_a_build_name_with_a_namespace_is_accepted() -> None:
    assert profiles(builds=["acme/shop:local"]).profiles["p"].builds == ("acme/shop:local",)


def test_check_profile_and_builds(shortdir: Path) -> None:
    docker = load(docker_set(shortdir)).docker
    assert docker is not None
    without = docker.ceiling.model_copy(update={"builds": None})
    ok = profiles(builds=["shop:local"]).profiles["p"]
    assert check_profile(ok, docker.ceiling, None) == []
    [problem] = check_profile(ok, without, None)
    assert problem.startswith("builds:") and "docker.builds" in problem
    sealed = profiles(builds=["shop:local"], sealed=True).profiles["p"]
    [problem] = check_profile(sealed, docker.ceiling, None)
    assert problem.startswith("builds:") and "sealed" in problem
    listed = ProfileSet.model_validate(
        {"profiles": {"p": {"images": [f"alpine:3.22@{DIGEST}"], "builds": ["alpine:3.22"]}}}
    ).profiles["p"]
    [problem] = check_profile(listed, docker.ceiling, None)
    assert problem.startswith("builds:") and "alpine:3.22" in problem
