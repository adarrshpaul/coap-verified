from __future__ import annotations

import asyncio
import contextlib
import socket
from typing import Any


def more_space(transport: Any) -> None:
    """Linux has space for about 220 small datagrams, too few if all devices of a plant come back at the
    same moment. The system can permit less than this."""
    with contextlib.suppress(Exception):
        transport.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)


def close_socket(transport: Any) -> None:
    """Sends what waits, and then frees the port.

    ``close`` of asyncio alone is not sufficient on Windows. If a message is on its way at that
    moment, asyncio drops the messages behind it and never closes the socket.
    """
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        transport.close()
        return

    def finish(tries: int) -> None:
        if tries and transport.get_write_buffer_size():
            loop.call_later(0.01, finish, tries - 1)
            return
        transport.close()
        # No effect if the socket is closed. The delay is for the last message.
        loop.call_later(0.05, transport.abort)

    finish(100)
