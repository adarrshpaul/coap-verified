"""Independent aiocoap clients and our server, with a bad network between them.

A UDP relay loses 15% of the packets, repeats 5%, and delays each one by 0 to 160 ms, which also
changes their order. It needs no root rights and no Linux, unlike `tc netem`. The checks:

- a request never runs two times, also when the client or the network repeats it;
- each body that arrives is complete and correct (SHA-256), in both directions;
- at least 95% of the exchanges succeed, and the others fail with a clear timeout.

python chaos.py [SEED]           with the relay
python chaos.py --direct         without it, for scripts/netem.sh: the Linux kernel loses packets
"""

import asyncio
import collections
import hashlib
import random
import sys

import aiocoap
from aiocoap import POST, Message
from coap_verified import App
from programs import Relay

CLIENTS, REQUESTS, LARGE = 30, 6, 6000

direct = sys.argv[1:] == ["--direct"]
seed = int(sys.argv[1]) if len(sys.argv) > 1 and not direct else random.randrange(1 << 32)
rng = random.Random(seed)
stats = collections.Counter()
ran = collections.Counter()
app = App()


@app.post("/work/{id}")
def work(request):
    ran[request.params["id"]] += 1
    # The answer depends on the full upload and is as large as the upload.
    return hashlib.sha256(request.payload).digest() + request.payload


async def client(number, port):
    context = await aiocoap.Context.create_client_context()
    for i in range(REQUESTS):
        name = f"{number}-{i}"
        size = LARGE if i == 0 else 20
        body = random.Random(name).randbytes(size)
        request = Message(code=POST, uri=f"coap://127.0.0.1:{port}/work/{name}", payload=body)
        try:
            answer = await context.request(request).response
        except aiocoap.error.TimeoutError:
            stats["timeouts"] += 1
            continue
        if not answer.code.is_successful():
            # For example 4.08, if a block came after its upload had ended.
            stats[f"answer {answer.code}"] += 1
            continue
        assert answer.payload == hashlib.sha256(body).digest() + body, f"{name}: wrong body"
        stats["correct"] += 1
    await context.shutdown()


async def main():
    loop = asyncio.get_running_loop()
    # aiocoap has no Echo option for plain messages, so it would get blocks of 64 bytes only.
    server = await app.serve_udp(host="127.0.0.1", port=0, verify_addresses=False)
    port = server.port
    if not direct:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: Relay(server.port, rng, stats), local_addr=("127.0.0.1", 0)
        )
        port = transport.get_extra_info("sockname")[1]
    await asyncio.gather(*(client(n, port) for n in range(CLIENTS)))
    total = CLIENTS * REQUESTS
    print("tc netem:" if direct else f"seed {seed}:", f" {total} exchanges", dict(stats), f"most runs of one request: {max(ran.values())}")
    assert max(ran.values()) == 1, "a request ran two times"
    assert stats["correct"] >= total * 0.95, "too many exchanges failed"


asyncio.run(main())
