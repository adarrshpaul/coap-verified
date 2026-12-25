"""The program under test: our library in Rust, TypeScript or Python.

`OURS=typescript python tests/interop/rd.py` tests the npm package. Build it first with
`npm run build` in bindings/typescript. `OURS=python` tests the installed Python package.
"""

import os
import pathlib
import shutil
import socket
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
LANGUAGE = os.environ.get("OURS", "rust")


def ours(name):
    """The start of the command for the example program `name`."""
    if LANGUAGE == "rust":
        return [str(ROOT / "target/debug/examples" / name)]
    if LANGUAGE == "typescript":
        return [shutil.which("node") or "node", str(ROOT / "tests/interop/ours.mjs"), name]
    if LANGUAGE == "python":
        # A different interpreter, if the package is not in the one that runs the test.
        return [os.environ.get("OURS_PYTHON", sys.executable), str(ROOT / "tests/interop/ours.py"), name]
    raise SystemExit(f"OURS must be rust, typescript or python, and not {LANGUAGE}")


def wait_for(port, process, seconds=30):
    """Returns when `process` listens on this UDP port. Before that, the system refuses datagrams."""
    end = time.time() + seconds
    while time.time() < end and process.poll() is None:
        with socket.socket(type=socket.SOCK_DGRAM) as s:
            s.settimeout(0.2)
            s.connect(("127.0.0.1", port))
            try:
                s.send(b"?")
                s.recv(1)
            except socket.timeout:
                return
            except ConnectionRefusedError:
                time.sleep(0.05)
    raise SystemExit("our server did not start")
