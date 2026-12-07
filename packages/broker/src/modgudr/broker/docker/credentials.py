"""The registry credentials of pulls: from the broker's store, never from the client.

A registry with an entry under `docker.registries` gets the entry's secret, which needs an unlocked
store and, like every stored secret, a destination pin that names the registry. A registry without
an entry is pulled anonymously.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Awaitable, Callable

from ...spi import Destination, SecretRef, StoreError
from ..ops import LOCKED_MESSAGE
from ..pins import PinError, Pins, check_destinations, env_pin, parse_host
from ..policy.load import Policy
from ..scrub import Scrubber
from ..secrets import SecretService, SessionLocked
from .refusal import Refusal

#: The port of a registry that names none.
HTTPS = 443


def registry_auth(username: str, password: str, registry: str, scrubber: Scrubber) -> str:
    """The value of `X-Registry-Auth`. It and the password are registered with the scrubber."""
    config = {"username": username, "password": password, "serveraddress": registry}
    header = base64.urlsafe_b64encode(json.dumps(config).encode()).decode("ascii")
    scrubber.add(password)
    scrubber.add(header)
    return header


class RegistryCredentials:
    def __init__(
        self,
        *,
        policy: Policy,
        secrets: SecretService,
        check_session: Callable[[], Awaitable[None]],
    ) -> None:
        """`policy` has `docker:`. `check_session` locks when a deadline has passed."""
        assert policy.docker is not None
        self._policy = policy
        self._entries = policy.docker.registries
        self._secrets = secrets
        self._check_session = check_session

    async def header(self, registry: str) -> str | None:
        """The `X-Registry-Auth` of a pull from `registry`, or None for an anonymous one. Raises
        Refusal."""
        entry = self._entries.get(registry)
        if entry is None:
            return None
        await self._check_session()
        session = self._secrets.session
        epoch = session.epoch
        locked = Refusal(403, "locked", f"modgudr: {LOCKED_MESSAGE}")
        if not session.unlocked:
            raise locked
        ref = SecretRef.parse(entry.secret)
        try:
            fetched = await self._secrets.current(ref)
            if fetched.pin_error is not None:
                raise fetched.pin_error
            pins = fetched.pins or Pins()
            pin = parse_host(registry)
            destination = Destination(pin.host, pin.port or HTTPS)
            check_destinations(pins, [destination], HTTPS, secret=str(ref), target=registry)
            # A pull has no environment, but an unusable environment pin still refuses the secret.
            env_pin(self._policy, self._policy.default_env, pins.env, secret=str(ref))
        except SessionLocked:
            raise locked from None
        except StoreError as exc:
            message = f"secret {ref} of registry {registry} cannot be resolved: {exc}"
            raise Refusal(502, "secret", f"modgudr: {message}") from None
        except PinError as exc:
            raise Refusal(403, "pinning", f"modgudr: {exc.message}") from None
        if not session.is_current(epoch):
            raise locked
        return registry_auth(entry.username, fetched.secret.value, registry, self._secrets.scrubber)
