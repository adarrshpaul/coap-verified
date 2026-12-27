#!/usr/bin/env python3
"""Measures CoAP servers with the same clients: speed, processor time and memory. Use build.sh to start it.

Each round starts each server again, and each round has a different order. The table has the median, then the
smallest and the largest value. Processor time and memory come from the operating system when the server ends.
"""
import argparse
import atexit
import json
import os
import platform
import signal
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--rounds", type=int, default=3)
parser.add_argument("--load", required=True, help="the program from load.c")
parser.add_argument("--out", required=True)
parser.add_argument("servers", nargs="+", help="NAME=[VARIABLE=VALUE] COMMAND, and the port comes for PORT")
args = parser.parse_args()

# Name: (threads of the clients, peers, requests). go-coap takes 4,096 peers if you do not change it.
LOADS = {"busy": (4, 64, 256_000), "alone": (1, 1, 20_000), "many": (4, 4_000, 4_000)}
WITHOUT_COAP = "no CoAP, one fixed answer"


def message(mid, code, path):
    number = mid.to_bytes(2, "big")
    return b"\x44" + bytes([code]) + number + number * 2 + bytes([0xB0 + len(path)]) + path


class Server:
    def __init__(self, command):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        words = [str(self.port) if w == "PORT" else w for w in command.split()]
        env = dict(os.environ)
        while "=" in words[0]:
            name, value = words.pop(0).split("=", 1)
            env[name] = value
        self.process = subprocess.Popen(words, env=env, stdout=subprocess.DEVNULL)
        atexit.register(self.process.kill)
        self.client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.client.connect(("127.0.0.1", self.port))
        self.client.settimeout(0.2)
        for _ in range(50):
            try:
                self.first = self.ask(message(1, 1, b"temperature"))
                return
            except OSError:
                time.sleep(0.05)
        self.stop()
        sys.exit(f"no answer from {command}")

    def ask(self, data):
        self.client.send(data)
        return self.client.recv(1500)

    def stop(self):
        """Returns (seconds of processor time, MiB at the maximum)."""
        self.client.close()
        self.process.send_signal(signal.SIGKILL)
        _, status, usage = os.wait4(self.process.pid, 0)
        self.process.returncode = status
        size = usage.ru_maxrss / (1024 if sys.platform == "darwin" else 1) / 1024
        return usage.ru_utime + usage.ru_stime, size


def load(port, name):
    out = subprocess.run([args.load, str(port), *map(str, LOADS[name])], check=True, capture_output=True, text=True)
    return json.loads(out.stdout)


def repeat(command, others):
    """Sends one POST two times, with other requests of the same client between them."""
    server = Server(command)
    post = message(2, 2, b"count")
    first = server.ask(post)
    for mid in range(3, 3 + others):
        server.ask(message(mid, 1, b"temperature"))
    try:
        text = "no, same answer" if server.ask(post) == first else "**runs again**"
    except TimeoutError:
        text = "no, but no answer"
    server.stop()
    return text


servers = dict(s.split("=", 1) for s in args.servers)
answers = {}
for name, command in servers.items():
    server = Server(command)
    answers[name] = server.first
    server.stop()
if len(set(answers.values())) != 1:
    sys.exit(f"the servers give different bytes: {answers}")

results = {}
for turn in range(args.rounds):
    order = list(servers)
    order = order[turn % len(order) :] + order[: turn % len(order)]
    for name in order:
        for kind in LOADS:
            server = Server(servers[name])
            r = load(server.port, kind)
            r["cpu"], r["mib"] = server.stop()
            results.setdefault((name, kind), []).append(r)
    print(f"round {turn + 1} of {args.rounds}", file=sys.stderr)


def cell(name, kind, value, digits=0):
    values = [value(r) for r in results[name, kind]]
    middle, low, high = (f"{x:,.{digits}f}" for x in (statistics.median(values), min(values), max(values)))
    return f"{middle} ({low}–{high})"


threads, peers, requests = LOADS["busy"]
lines = [
    f"{platform.system()} {platform.machine()}, {os.cpu_count()} processors, {args.rounds} rounds. "
    "Median (smallest–largest).",
    "",
    f"| Server | Requests per second, {peers} clients | Processor time for one request, µs | "
    "Median answer time, one client, µs | 99% below, µs "
    f"| Memory after {requests:,} requests, MiB | Memory after {LOADS['many'][1]:,} clients, MiB | Lost or wrong |",
    "|---|---|---|---|---|---|---|---|",
]
for name in servers:
    bad = sum(r["lost"] + r["wrong"] for kind in LOADS for r in results[name, kind])
    cells = [
        cell(name, "busy", lambda r: r["done"] / r["seconds"]),
        cell(name, "busy", lambda r: r["cpu"] / r["done"] * 1e6, 1),
        cell(name, "alone", lambda r: r["p50_us"], 1),
        cell(name, "alone", lambda r: r["p99_us"], 1),
        cell(name, "busy", lambda r: r["mib"], 1),
        cell(name, "many", lambda r: r["mib"], 1),
        str(bad),
    ]
    lines.append(f"| {name} | " + " | ".join(cells) + " |")

GAPS = (0, 100, 20_000)
lines += [
    "",
    "Does a repeated POST run again (RFC 7252 section 4.5 says that it should not)?",
    "",
    "| Server | " + " | ".join(f"after {n:,} other requests" if n else "at once" for n in GAPS) + " |",
    "|---|" + "---|" * len(GAPS),
]
for name, command in servers.items():
    if name != WITHOUT_COAP:
        lines.append(f"| {name} | " + " | ".join(repeat(command, n) for n in GAPS) + " |")
text = "\n".join(lines) + "\n"
Path(args.out).write_text(text)
print(text)
