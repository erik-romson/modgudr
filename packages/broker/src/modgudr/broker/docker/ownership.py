"""Which containers are a session's own.

A container is owned when its labels hold this broker's install id, the session's key and the
workload role. To the session, every other container does not exist.
"""

from __future__ import annotations

from collections.abc import Mapping

from pydantic import BaseModel, ValidationError

from . import labels
from .daemon import Daemon, DaemonError, error_answer
from .identity import AgentSession
from .refusal import Refusal


class _Config(BaseModel):
    Labels: dict[str, str] | None


class _Inspected(BaseModel):
    Id: str
    Config: _Config


def owns(
    install_id: str, session: AgentSession, container_labels: Mapping[str, object] | None
) -> bool:
    """Whether a container with these labels is one of the session's workloads."""
    wanted = labels.workload_labels(install_id, session)
    return container_labels is not None and all(
        container_labels.get(key) == value for key, value in wanted.items()
    )


async def owned_id(daemon: Daemon, install_id: str, session: AgentSession, ref: str) -> str:
    """The full id of the session's container that `ref` (a name, an id or the start of one)
    means. Raises Refusal (404) when it means none of them, and DaemonError."""
    status, content = await daemon.ask("GET", f"/containers/{ref}/json")
    # 400 is the daemon's answer to the start of more than one id.
    if status not in (200, 400, 404):
        raise error_answer(status, content)
    if status == 200:
        try:
            found = _Inspected.model_validate_json(content)
        except ValidationError as exc:
            raise DaemonError("the Docker daemon's answer is not usable") from exc
        if owns(install_id, session, found.Config.Labels):
            return found.Id
    # The daemon's own text, so that another's container looks like no container.
    raise Refusal(404, "ownership", f"No such container: {ref}")
