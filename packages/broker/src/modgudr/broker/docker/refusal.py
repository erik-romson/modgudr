"""The answer to a request the proxy does not forward."""

from __future__ import annotations


class Refusal(Exception):
    """A request the proxy answers itself. The message is for the client."""

    def __init__(self, status: int, rule: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.rule = rule
