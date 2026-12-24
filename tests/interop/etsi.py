"""Runs the ETSI CoAP plugtest list with the checker of Eclipse Californium against our server.

python3 etsi.py CHECKER_JAR [JAVA]
The jar is org.eclipse.californium:cf-plugtest-checker:3.14.0 from Maven Central.
Needs target/debug/examples/plugtest_server. Each test gets a new server.
"""

import pathlib
import re
import socket
import subprocess
import sys
import tempfile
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


def run(name):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{s.getsockname()[1]}"
    server = subprocess.Popen(
        [ROOT / "target/debug/examples/plugtest_server", address], stdout=subprocess.PIPE, text=True
    )
    try:
        server.stdout.readline()
        with tempfile.TemporaryDirectory() as folder:
            command = [JAVA, "-jar", JAR, f"--tests={name}", f"coap://{address}"]
            done = subprocess.run(
                command, cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=90
            )
    except subprocess.TimeoutExpired as e:
        return name, "timeout", str(e.stdout)
    finally:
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
