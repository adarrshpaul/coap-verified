#!/usr/bin/env python3
"""Runs or compiles code of README.md, so that what a new user copies keeps working.

    (cd bindings/typescript && npm ci && npm run build) && pip install ./bindings/python
    python3 tests/readme.py

It takes each block that starts with the name of its file, such as `// server.mjs`. The two
"Try it in one minute" pairs run as written, over UDP on port 5683. The cloud functions get one
request in the form of AWS Lambda. The Rust program for functions is compiled, with the crates of its
`cargo add` lines. The library tests skip it: they do not have those crates.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")


def files(start, end):
    """The named code blocks between two headings."""
    part = README[README.index(f"\n{start}\n"):README.index(f"\n{end}\n")]
    blocks = re.findall(r"```(?:js|python)\n((?://|#) (\S+)\n.*?)```", part, re.S)
    return {name: code for code, name in blocks}


def folder(code):
    """A folder with these files, where `coap-verified` is the package of this repository."""
    path = Path(tempfile.mkdtemp())
    for name, text in code.items():
        (path / name).write_text(text, encoding="utf-8")
    (path / "node_modules").mkdir()
    (path / "node_modules" / "coap-verified").symlink_to(ROOT / "bindings" / "typescript")
    return path


def try_it(path, program, server, client):
    lamp = subprocess.Popen([program, server], cwd=path)
    try:
        time.sleep(3)
        done = subprocess.run([program, client], cwd=path, capture_output=True, text=True, timeout=30)
    finally:
        lamp.kill()
        lamp.wait()
    assert done.stdout.split() == ["off", "on"], f"{client} printed {done.stdout!r} {done.stderr[-2000:]}"
    print(f"ok  {server} and {client}")


# GET /temperature, Confirmable, message ID 0x1234.
GET = bytes([0x40, 0x01, 0x12, 0x34, 0xBB]) + b"temperature"

LAMBDA = """
import base64, json, sys
event = lambda token: {{"version": "2.0", "headers": {{"authorization": "Bearer " + token}},
    "requestContext": {{"http": {{"method": "POST"}}}}, "body": base64.b64encode({get!r}).decode(), "isBase64Encoded": True}}
"""


def cloud(path):
    env = dict(os.environ, COAP_TOKEN="a-token-for-this-test")
    body = """
import {{ handler }} from './app.mjs';
const event = (token) => ({{ version: '2.0', headers: {{ authorization: `Bearer ${{token}}` }},
  requestContext: {{ http: {{ method: 'POST' }} }}, body: '{body}', isBase64Encoded: true }});
const good = await handler(event(process.env.COAP_TOKEN));
const bad = await handler(event('wrong'));
console.log(JSON.stringify([good.statusCode, good.body, bad.statusCode]));
"""
    import base64

    (path / "call.mjs").write_text(body.format(body=base64.b64encode(GET).decode()), encoding="utf-8")
    (path / "call.py").write_text(
        LAMBDA.format(get=GET)
        + "from main import handler\n"
        + "good, bad = handler(event('a-token-for-this-test'), None), handler(event('wrong'), None)\n"
        + "print(json.dumps([good['statusCode'], good['body'], bad['statusCode']]))\n",
        encoding="utf-8",
    )
    for program, call in (("node", "call.mjs"), (sys.executable, "call.py")):
        done = subprocess.run([program, call], cwd=path, env=env, capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, done.stderr[-2000:]
        status, reply, refused = json.loads(done.stdout)
        answer = base64.b64decode(reply)
        assert (status, refused) == (200, 401), (call, status, refused)
        # 2.05 Content, and the text of the README.
        assert answer[1] == 0x45 and answer.endswith(b"22.3 C"), (call, answer)
        print(f"ok  the cloud function for {call.split('.')[1]} answers, and refuses a wrong token")


def rust_function():
    program = re.search(r"```rust,ignore\n(// src/main\.rs\n.*?)```", README, re.S).group(1)
    extra = re.search(r"^cargo add coap-verified (.+)$", README, re.M).group(1).split()
    tokio = re.search(r"^cargo add tokio (.+)$", README, re.M).group(1).split()
    path = Path(tempfile.mkdtemp())

    def cargo(*args):
        subprocess.run(["cargo", *args], cwd=path, check=True)

    cargo("init", "--quiet", "--name", "readme-function")
    cargo("add", "--quiet", "--path", str(ROOT))
    cargo("add", "--quiet", *extra)
    cargo("add", "--quiet", "tokio", *tokio)
    (path / "src" / "main.rs").write_text(program, encoding="utf-8")
    cargo("check", "--quiet", "--target-dir", str(ROOT / "target" / "readme"))
    print("ok  the Rust program for functions compiles")


quick = files("## Try it in one minute", "## A handler")
assert set(quick) == {"server.mjs", "client.mjs", "server.py", "client.py"}, sorted(quick)
path = folder(quick)
try_it(path, "node", "server.mjs", "client.mjs")
try_it(path, sys.executable, "server.py", "client.py")

functions = files("## Use it in the cloud", "### 2. Upload it")
assert {"app.mjs", "main.py"} <= set(functions), sorted(functions)
cloud(folder(functions))
rust_function()
