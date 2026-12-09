"""The program the forwarder containers run, and the command lines that start it.

`PROGRAM` is stdlib-only Python, run as `python3 -c PROGRAM <mode> <json>`:

- `relay` (egress doors and ingress forwarders): each listen port goes to a port of one name.
- `exit`: each listen port goes to one `host:port`, whose addresses are checked at every connect;
  the checked address is dialled, never the name again, so a name that rebinds gains nothing.

Both modes take `hosts`, which only tests set: answers by name, used instead of DNS.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence

from .model import Egress

PROGRAM = r"""
import ipaddress
import json
import socket
import sys
import threading
import time

KEYS = {
    "relay": {"target", "ports"},
    "exit": {"routes", "deny", "private", "allowPrivate", "denyNames"},
}
NO_ADDRESS = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}
HOSTS = {}
LOCK = threading.Lock()


def use_lists(lists):
    global DENY, PRIVATE, ALLOW_PRIVATE, DENY_NAMES
    DENY = [ipaddress.ip_network(entry) for entry in lists["deny"]]
    PRIVATE = [ipaddress.ip_network(entry) for entry in lists["private"]]
    ALLOW_PRIVATE = [ipaddress.ip_network(entry) for entry in lists["allowPrivate"]]
    DENY_NAMES = list(lists["denyNames"])


def lookup(name):
    answers = HOSTS.get(name)
    if answers is None:
        found = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
        return list(dict.fromkeys(info[4][0] for info in found))
    with LOCK:
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
    if answer in ("EAI_NONAME", "EAI_AGAIN"):
        raise socket.gaierror(getattr(socket, answer), answer)
    return [answer]


def refusal(address, denied):
    ip = ipaddress.ip_address(address)
    if ip.version == 6:
        if ip.ipv4_mapped is None:
            return "IPv6 address"
        ip = ip.ipv4_mapped
    for network in DENY:
        if ip in network:
            return f"denied range {network}"
    if not any(ip in network for network in ALLOW_PRIVATE):
        for network in PRIVATE:
            if ip in network:
                return f"private range {network}"
    if str(ip) in denied:
        return "address of a denied host"
    return None


def denied_addresses():
    denied = set()
    for name in DENY_NAMES:
        try:
            denied.update(lookup(name))
        except socket.gaierror as error:
            if error.errno not in NO_ADDRESS:
                raise OSError(f"lookup of the denied host {name} failed: {error}") from error
        except (OSError, UnicodeError) as error:
            raise OSError(f"lookup of the denied host {name} failed: {error}") from error
    return denied


def log(entry):
    line = json.dumps(entry) + "\n"
    with LOCK:
        sys.stdout.write(line)
        sys.stdout.flush()


def dial(mode, host, port, entry):
    # The connection to the destination, or None with the reason in `entry`.
    try:
        addresses = lookup(host)
    except (OSError, UnicodeError) as error:
        entry.update(result="unresolved", reason=str(error))
        return None
    if mode == "exit":
        try:
            denied = denied_addresses()
        except OSError as error:
            entry.update(result="refused", reason=str(error))
            return None
        reasons = {address: refusal(address, denied) for address in addresses}
        passing = [address for address, reason in reasons.items() if reason is None]
        if not passing:
            entry.update(
                address=", ".join(reasons),
                result="refused",
                reason=", ".join(reasons.values()),
            )
            return None
        addresses = passing
    entry["address"] = addresses[0]
    try:
        return socket.create_connection((addresses[0], port))
    except OSError as error:
        entry.update(result="failed", reason=f"connect: {error}")
        return None


def pass_on(source, sink, passed, entry, sides):
    # One direction. Its end, however it comes, reaches the sink as a half-close. A broken
    # connection is not a failure of the relay: the entry stays `relayed`, with the reason.
    try:
        while data := source.recv(65536):
            try:
                sink.sendall(data)
            except OSError as error:
                entry["reason"] = entry["reason"] or f"{sides[1]}: {error}"
                break
            passed.append(len(data))
    except OSError as error:
        entry["reason"] = entry["reason"] or f"{sides[0]}: {error}"
    try:
        sink.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def handle(mode, client, peer, listen, host, port):
    entry = {
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "peer": f"{peer[0]}:{peer[1]}",
        "route": f"{listen}->{host}:{port}",
        "address": None,
        "result": "relayed",
        "reason": None,
        "bytes": 0,
    }
    with client:
        server = dial(mode, host, port, entry)
        if server is not None:
            with server:
                passed = []
                up = threading.Thread(
                    target=pass_on, args=(client, server, passed, entry, ("client", "destination"))
                )
                up.start()
                pass_on(server, client, passed, entry, ("destination", "client"))
                up.join()
                entry["bytes"] = sum(passed)
        # Logged before the close, so the line is out when the peer sees the end.
        log(entry)


def serve(mode, server, listen, host, port):
    while True:
        client, peer = server.accept()
        arguments = (mode, client, peer, listen, host, port)
        threading.Thread(target=handle, args=arguments, daemon=True).start()


def main():
    mode = sys.argv[1]
    config = json.loads(sys.argv[2])
    if mode not in KEYS or set(config) - {"hosts"} != KEYS[mode]:
        sys.exit(f"forwarder: unknown mode, or unknown or missing keys: {mode} {sorted(config)}")
    HOSTS.update(config.get("hosts", {}))
    if mode == "exit":
        use_lists(config)
        routes = {}
        for listen, route in config["routes"].items():
            host, _, port = route.rpartition(":")
            routes[int(listen)] = (host, int(port))
    else:
        routes = {
            int(listen): (config["target"], int(port))
            for listen, port in config["ports"].items()
        }
    # Every port listens before the first connection is taken.
    servers = [(socket.create_server(("0.0.0.0", listen)), listen) for listen in routes]
    threads = [
        threading.Thread(target=serve, args=(mode, server, listen, *routes[listen]))
        for server, listen in servers
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


if __name__ == "__main__":
    main()
"""


def _command(mode: str, config: Mapping[str, object]) -> list[str]:
    return ["python3", "-c", PROGRAM, mode, json.dumps(config)]


def relay_command(target: str, ports: Mapping[int, int]) -> list[str]:
    """A door or an ingress forwarder: `ports` maps a listen port to a port of `target`."""
    listens = {str(listen): port for listen, port in ports.items()}
    return _command("relay", {"target": target, "ports": listens})


def exit_command(
    routes: Mapping[int, Egress],
    lists: Mapping[str, Sequence[str]],
    hosts: Mapping[str, Sequence[str]] | None = None,
) -> list[str]:
    """An exit: `routes` maps a listen port to its destination, `lists` is `exit_lists`. Only tests
    give `hosts`."""
    destinations = {str(listen): str(route) for listen, route in routes.items()}
    config: dict[str, object] = {"routes": destinations, **lists}
    if hosts is not None:
        config["hosts"] = hosts
    return _command("exit", config)
