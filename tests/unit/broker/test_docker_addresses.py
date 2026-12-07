"""The address lists every exit gets."""

from ipaddress import IPv4Network

from modgudr.broker.docker.addresses import exit_lists
from modgudr.broker.docker.model import DockerCeiling

SUBNETS = (IPv4Network("172.30.0.0/24"), IPv4Network("172.31.0.0/24"))
TARGETS = ("db.internal.example.com", "*.azmk8s.io")
FIRST = [
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "172.30.0.0/24",
    "172.31.0.0/24",
]


def _ceiling(**keys: object) -> DockerCeiling:
    return DockerCeiling.model_validate(
        {
            "registries": ["docker.io"],
            "maxContainers": 6,
            "memory": "4GiB",
            "cpus": 2,
            "forwarderImage": "python:3.13-alpine@sha256:" + "1" * 64,
            **keys,
        }
    )


def test_a_default_ceiling() -> None:
    assert exit_lists(_ceiling(), SUBNETS, ()) == {
        "deny": FIRST,
        "private": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"],
        "allowPrivate": [],
        "denyNames": [],
    }


def test_the_ceiling_adds_after_the_fixed_ranges() -> None:
    ceiling = _ceiling(deniedCidrs=["203.0.113.0/24"], allowedPrivateCidrs=["10.1.2.0/24"])
    lists = exit_lists(ceiling, SUBNETS, ())
    assert lists["deny"] == [*FIRST, "203.0.113.0/24"]
    assert lists["allowPrivate"] == ["10.1.2.0/24"]


def test_denied_names_are_the_hosts_without_a_wildcard() -> None:
    ceiling = _ceiling(deniedHosts=["*.prod.example.com", "login.example.com"])
    assert exit_lists(ceiling, SUBNETS, TARGETS)["denyNames"] == [
        "login.example.com",
        "db.internal.example.com",
    ]


def test_egress_to_targets_leaves_the_target_hosts_out() -> None:
    ceiling = _ceiling(
        deniedHosts=["*.prod.example.com", "login.example.com"], egressToTargets=True
    )
    assert exit_lists(ceiling, SUBNETS, TARGETS)["denyNames"] == ["login.example.com"]
