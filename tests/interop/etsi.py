"""Runs the ETSI CoAP plugtest list with the checker of Eclipse Californium against our server.

python3 etsi.py CHECKER_JAR [JAVA]
The jar is org.eclipse.californium:cf-plugtest-checker:3.14.0 from Maven Central.
Needs target/debug/examples/plugtest_server. Each test gets a new server.

The checker counts its requests in one thread and reads the answers in another one. From the count
it calculates the block number that it then checks. An answer that arrives in microseconds can be
faster than the count: with 19 of 20 requests counted, CB01 reports "szx=3/128, num=18", which the
server never sent. So each answer takes DELAY longer, as on a real network.
"""

import pathlib
import re
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parents[2]
JAR = str(pathlib.Path(sys.argv[1]).resolve())
JAVA = sys.argv[2] if len(sys.argv) > 2 else "java"
TESTS = [
    *(f"CC{n:02}" for n in range(1, 24)),
    *(f"CL{n:02}" for n in range(1, 10)),
    *(f"CB{n:02}" for n in range(1, 7)),
    *("CO01_12", "CO02_05", "CO04", "CO06", "CO07", "CO08", "CO09", "CO10"),
]


DELAY = 0.005


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    return s


def relay(front, back, server, stop):
    client = None
    while not stop.is_set():
        for s in select.select([front, back], [], [], 0.1)[0]:
            data, sender = s.recvfrom(65536)
            if s is front:
                client = sender
                back.sendto(data, server)
            elif client:
                time.sleep(DELAY)
                front.sendto(data, client)


def run(name):
    # The server takes a free port itself, so no other process can take it first.
    server = subprocess.Popen(
        [ROOT / "target/debug/examples/plugtest_server", "127.0.0.1:0"], stdout=subprocess.PIPE, text=True
    )
    stop = threading.Event()
    with udp() as front, udp() as back:
        port = int(server.stdout.readline().rpartition(":")[2])
        thread = threading.Thread(target=relay, args=(front, back, ("127.0.0.1", port), stop))
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as folder:
                url = f"coap://127.0.0.1:{front.getsockname()[1]}"
                command = [JAVA, "-jar", JAR, f"--tests={name}", url]
                done = subprocess.run(
                    command, cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=90
                )
        except subprocess.TimeoutExpired as e:
            return name, "timeout", str(e.stdout)
        finally:
            stop.set()
            thread.join()
            server.kill()
            server.wait()
    result = re.search(rf"{name}: (.*)", done.stdout.partition("==== SUMMARY ====")[2])
    return name, result.group(1) if result else "no result", done.stdout


with ThreadPoolExecutor(6) as pool:
    results = list(pool.map(run, TESTS))
failed = [r for r in results if not r[1].startswith("PASSED")]
for name, result, _ in results:
    print(f"{'ok  ' if result.startswith('PASSED') else 'FAIL'} {name} {result}")
for name, _, output in failed:
    lines = [x for x in output.splitlines() if re.search("FAIL|rror", x)]
    print(f"--- {name}", *(lines or output.splitlines()[-15:]), sep="\n")
print(f"{len(results) - len(failed)} of {len(results)} ETSI tests passed")
sys.exit(bool(failed))
