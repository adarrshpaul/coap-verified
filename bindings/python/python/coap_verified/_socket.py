from __future__ import annotations

import asyncio
from typing import Any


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
