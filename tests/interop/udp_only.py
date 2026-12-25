"""An aiocoap server on one UDP port.

By default, an aiocoap server also opens TCP on the same port and WebSocket on the port plus 3000. Another program can
have one of those ports, and then a test fails by chance.
"""

import aiocoap
from aiocoap import defaults

OTHERS = {"tcpserver", "tcpclient", "tlsserver", "tlsclient", "ws"}


async def udp_server(site, port):
    transports = [t for t in defaults.get_default_servertransports() if t not in OTHERS]
    return await aiocoap.Context.create_server_context(site, bind=("127.0.0.1", port), transports=transports)
