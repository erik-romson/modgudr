"""The IPv4 ranges the egress rules name, and the lists every exit gets."""

from __future__ import annotations

from collections.abc import Collection
from ipaddress import IPv4Network
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    # `model` imports this module.
    from .model import DockerCeiling

#: Reached only through the ceiling's `allowedPrivateCidrs`.
PRIVATE_RANGES: tuple[IPv4Network, ...] = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
    IPv4Network("100.64.0.0/10"),
)

#: Never reached, whatever the policy says.
NEVER_REACHED: tuple[IPv4Network, ...] = (
    IPv4Network("0.0.0.0/8"),
    IPv4Network("127.0.0.0/8"),
    IPv4Network("169.254.0.0/16"),
    IPv4Network("224.0.0.0/4"),
    IPv4Network("240.0.0.0/4"),
)


def exit_lists(
    ceiling: DockerCeiling,
    subnets: Collection[IPv4Network],
    target_hosts: Collection[str],
) -> dict[str, list[str]]:
    """The address lists of an exit; `subnets` are those of the profile's two networks.

    A wildcard host has no address to look up: it stays a check on names (`check_profile`).
    """
    names = list(ceiling.deniedHosts)
    if not ceiling.egressToTargets:
        names += sorted(host.lower().rstrip(".") for host in target_hosts)
    return {
        "deny": [str(network) for network in (*NEVER_REACHED, *subnets, *ceiling.deniedCidrs)],
        "private": [str(network) for network in PRIVATE_RANGES],
        "allowPrivate": [str(network) for network in ceiling.allowedPrivateCidrs],
        "denyNames": list(dict.fromkeys(name for name in names if "*" not in name)),
    }
