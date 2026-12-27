#!/usr/bin/env python3
"""How much does one request cost if a server talks to many clients? Run build.sh first, then this: scale.py [ROUNDS]

Each server starts again for each measurement. The table has the median, then the smallest and the largest value."""
import json
import os
import signal
import socket
import statistics
import subprocess
import sys
import time

BIN = "target/servers/"
SERVERS = {
    "coap-verified": ["target/release/examples/compare_server"],
    "libcoap": [BIN + "libcoap"],
    "libcoap, 100 idle sessions": [BIN + "libcoap", "100"],
    "no CoAP, one fixed answer": [BIN + "load"],
}
LOADS = [(64, 128_000), (1_000, 100_000), (4_000, 80_000), (10_000, 60_000), (20_000, 40_000)]  # clients, requests
results = {}


def measure(command, clients, requests):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        port = str(s.getsockname()[1])
    server = subprocess.Popen([command[0], port, *command[1:]], stdout=subprocess.DEVNULL)
    time.sleep(0.3)
    try:
        load = [BIN + "load", port, "4", str(clients), str(requests)]
        r = json.loads(subprocess.run(load, check=True, capture_output=True, text=True, timeout=60).stdout)
    finally:
        server.send_signal(signal.SIGKILL)
        _, server.returncode, usage = os.wait4(server.pid, 0)
    cpu = (usage.ru_utime + usage.ru_stime) / max(r["done"], 1) * 1e6
    return r["done"] / r["seconds"], cpu, r["lost"] + r["wrong"]


rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 3
for turn in range(rounds):
    for clients, requests in LOADS:
        for name in list(SERVERS)[turn % 4 :] + list(SERVERS)[: turn % 4]:
            results.setdefault((name, clients), []).append(measure(SERVERS[name], clients, requests))


def cell(values, digits=0):
    middle, low, high = (f"{x:,.{digits}f}" for x in (statistics.median(values), min(values), max(values)))
    return f"{middle} ({low}–{high})"


for title, i, digits in (("Requests per second", 0, 0), ("Processor time for one request, µs", 1, 1)):
    print(f"\n| {title} | " + " | ".join(f"{c:,} clients" for c, _ in LOADS) + " |\n|---|" + "---|" * len(LOADS))
    for name in SERVERS:
        print(f"| {name} | " + " | ".join(cell([v[i] for v in results[name, c]], digits) for c, _ in LOADS) + " |")
print("\nLost or wrong:", {f"{n}, {c}": sum(v[2] for v in r) for (n, c), r in results.items() if any(v[2] for v in r)})
