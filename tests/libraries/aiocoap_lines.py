"""Reads one datagram in hex per line, and writes how aiocoap reads it. See run.py."""

import sys

from aiocoap import Message, error

for text in sys.stdin:
    try:
        m = Message.decode(bytes.fromhex(text.strip()))
        options = ",".join(f"{int(o.number)}={o.encode().hex()}" for o in m.opt.option_list())
        print(int(m.mtype), int(m.code), m.mid, m.token.hex(), options, m.payload.hex())
    except error.Error:
        print("error")
    except Exception:
        # Not one of the errors that the library documents.
        print("other-error")
