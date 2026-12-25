"""The program under test: our library in Rust, TypeScript or Python.

`OURS=typescript python tests/interop/rd.py` tests the npm package. Build it first with
`npm run build` in bindings/typescript. `OURS=python` tests the installed Python package.
"""

import os
import pathlib
import shutil
import sys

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
