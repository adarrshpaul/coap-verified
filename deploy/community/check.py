#!/usr/bin/env python3
"""Checks a deployment of coap-verified in a real cloud account, and writes a result that you can share.

    cd deploy/aws        # or gcp, azure, after `tofu apply`
    python3 ../community/check.py aws

It reads the address and the keys from `tofu output`. The result file has no address, name or key.
Needs coap-client from libcoap 4.3.5 or later with OpenSSL. It sends about 60 small requests.

It uses the first device name. With OSCORE, give it a name that no real device has: the check uses
high sequence numbers, and the function then refuses the lower numbers of a real device.
"""
import argparse
import json
import os
import platform
import re
import secrets
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("cloud", choices=["aws", "gcp", "azure", "local"])
parser.add_argument("--outputs", help="a file with the text of `tofu output -json`, in place of running it")
parser.add_argument("--result", default="coap-result.json")
args = parser.parse_args()

version = subprocess.run(["coap-client", "-h"], capture_output=True, text=True)
found = re.search(r"v(\d+)\.(\d+)\.(\d+)\w*", version.stdout + version.stderr)
if found and tuple(map(int, found.groups())) < (4, 3, 5):
    sys.exit(f"This coap-client has the version {found[0]}, which cannot read a key in hex. Use libcoap 4.3.5 or later.")

if args.outputs:
    text = Path(args.outputs).read_text()
else:
    text = subprocess.run(["tofu", "output", "-json"], check=True, capture_output=True, text=True).stdout
outputs = {name: o["value"] for name, o in json.loads(text).items()}
endpoint = outputs["endpoint"].removeprefix("coaps://").rstrip("/")
keys = outputs["device_keys"]
name = sorted(keys)[0]
oscore = outputs.get("oscore_keys", {}).get(name)
folder = tempfile.TemporaryDirectory()
if oscore:
    config = Path(folder.name, "oscore.conf")
    config.touch(mode=0o600)
    config.write_text(
        f'master_secret,hex,"{oscore["secret"]}"\nsender_id,hex,"{oscore["id"]}"\nrecipient_id,hex,"53"\n'
        "replay_window,integer,32\naead_alg,integer,10\nhkdf_alg,integer,-10\n"
    )


def ask(path, payload=None, user=name, key=None, protect=True, first=0):
    """Returns (text, seconds)."""
    command = ["coap-client", "-B", "20", "-u", user, "-k", "0x" + (key or keys[name])]
    if payload is not None:
        command += ["-m", "post", "-e", payload]
    if oscore and protect:
        # Each process starts at its own number: the server refuses a number that it saw before.
        numbers = Path(folder.name, f"{first}.seq")
        numbers.write_text(str(first))
        command += ["-E", f"{config},{numbers}"]
    start = time.monotonic()
    done = subprocess.run([*command, f"coaps://{endpoint}/{path}"], capture_output=True, text=True, timeout=40)
    return (done.stdout + done.stderr).strip(), time.monotonic() - start


# Higher than in each earlier run, and below the limit of 40 bits (RFC 8613 section 7.2.1).
number = int(time.time()) << 6 if oscore else 0
results, details = {}, {}


def check(title, good, detail=""):
    results[title] = bool(good)
    # The answers can hold names and addresses, so only this screen shows them.
    print(("ok      " if good else "FAILED  ") + title + (f"\n        {detail!r}" if not good else ""))


text, seconds = ask("me", first=number)
details["first_request_seconds"] = round(seconds, 2)
check("the function knows the name of the device", text == name, text)

# The other checks prove nothing if a correct request does not work.
if results["the function knows the name of the device"]:
    times, wrong = [], ""
    for i in range(20):
        text, seconds = ask("me", first=number + 1 + i)
        times.append(seconds)
        wrong = wrong or (text if text != name else "")
    check("20 requests, each with a new session", not wrong, wrong)
    details["session_and_request_seconds"] = {"median": round(statistics.median(times), 3), "max": round(max(times), 3)}

    with ThreadPoolExecutor(8) as pool:
        answers = list(pool.map(lambda i: ask("telemetry", f"{i}", first=number + 21 + i)[0], range(24)))
    bad = [a for a in answers if a]
    check("24 commands, 8 at the same time", not bad, bad[:1])

    text, _ = ask("me", key=secrets.token_hex(16), first=number + 50)
    check("a wrong key gets no answer", name not in text, text)
    text, _ = ask("me", user="not-a-device", first=number + 51)
    check("an unknown name gets no answer", name not in text, text)
    if oscore:
        text, _ = ask("me", protect=False)
        check("the function refuses a request without OSCORE", "4.01" in text, text)
        text, _ = ask("me", first=number)
        check("an old number is refused", "4.01" in text, text)

git = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, cwd=Path(__file__).parent)
report = {
    "cloud": args.cloud,
    "date": time.strftime("%Y-%m-%d", time.gmtime()),
    "commit": git.stdout.strip(),
    "client": f"libcoap {found[0][1:] if found else 'unknown'} on {platform.system()}",
    "oscore": bool(oscore),
    "checks": results,
    **details,
}
Path(args.result).write_text(json.dumps(report, indent=2) + "\n")
print(f"\n{os.path.abspath(args.result)}: no address, name or key is in this file. Read it before you share it.")
sys.exit(not all(results.values()))
