"""The raw stream that a connection becomes after a `101`: bytes both ways, never parsed."""

from __future__ import annotations

import asyncio
import socket
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Literal

#: The most that is read at once.
_PIECE = 64 * 1024


@dataclass
class Direction:
    """One way through the proxy."""

    source: asyncio.StreamReader
    sink: asyncio.StreamWriter
    #: How many bytes went through.
    passed: int = 0


async def relay(to_daemon: Direction, to_client: Direction) -> Literal["client", "daemon"]:
    """Pass bytes on until both directions are done. One is done when its source ends, which its
    sink is told with a half-close, or when its sink takes no more.

    Returns who ended the stream: the daemon when it ended its output, as it does when the process
    ends, or the client when it was gone before that. A client's half-close ends only its input.
    Raises OSError when a side is gone before the stream begins.
    """
    async with (
        _sender(to_daemon.sink) as daemon,
        _sender(to_client.sink) as client,
        asyncio.TaskGroup() as group,
    ):
        group.create_task(_pass_on(to_daemon, daemon))
        output = group.create_task(_pass_on(to_client, client))
    return "daemon" if output.result() else "client"


@asynccontextmanager
async def _sender(writer: asyncio.StreamWriter) -> AsyncGenerator[socket.socket]:
    """A second handle on the writer's socket, once everything written before is sent.

    When a send of the writer's own fails, asyncio closes the connection and drops what the other
    side sent before it left. A process that ends without reading all its input would lose the end
    of its output that way.
    """
    writer.transport.set_write_buffer_limits(0)
    await writer.drain()
    duplicate: socket.socket = writer.get_extra_info("socket").dup()
    with duplicate:
        yield duplicate


async def _pass_on(direction: Direction, sink: socket.socket) -> bool:
    """Whether the sink took everything, the end included."""
    loop = asyncio.get_running_loop()
    while True:
        try:
            data = await direction.source.read(_PIECE)
        except OSError:
            # The source is gone, which is an end too.
            data = b""
        try:
            if not data:
                sink.shutdown(socket.SHUT_WR)
                return True
            await loop.sock_sendall(sink, data)
        except OSError:
            return False
        direction.passed += len(data)
