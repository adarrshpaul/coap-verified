"""Gives the same packets to several CoAP parsers and writes one table.

python tests/libraries/run.py NAME=COMMAND... [--packets N] [--out FILE]

1. Packets with a known result: `vectors/coap-udp.csv`. The RFC text decides, not one of the libraries. Our own
   library must have no wrong line, or the run fails.
2. Random changes of these packets and of `tests/cve_class_regressions`: nobody decides here. The table counts how often two libraries read a packet differently, and
   the script prints examples, so that a person can look at them.
"""

import argparse
import collections
import csv
import pathlib
import random
import shlex
import subprocess
from concurrent.futures import ThreadPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parents[2]
OURS = "coap-verified"


def known():
    for row in csv.DictReader(open(ROOT / "vectors/coap-udp.csv")):
        yield row["hex"], row["result"] == "ok", row["rule"], row["what"]


def seeds(rules):
    files = sorted((ROOT / "tests/cve_class_regressions/packets").glob("*.bin"))
    return [x[0] for x in rules] + [f.read_bytes().hex() for f in files]


def mutated(seeds, count):
    r = random.Random(1)
    for _ in range(count):
        b = bytearray(bytes.fromhex(r.choice(seeds))[:200])
        for _ in range(r.randint(1, 4)):
            at = r.randrange(len(b) + 1)
            match r.randrange(4):
                case 0 if at < len(b):
                    b[at] ^= 1 << r.randrange(8)
                case 1 if at < len(b):
                    b[at] = r.choice([0, 1, 0xBB, 0xD0, 0xE0, 0xFF])
                case 2:
                    b.insert(at, r.randrange(256))
                case _:
                    del b[at:at + r.randint(1, 3)]
        yield bytes(b).hex()


def read(command, packets):
    p = subprocess.run(shlex.split(command), input="\n".join(packets) + "\n", capture_output=True, text=True, timeout=300)
    lines = p.stdout.split("\n")[:-1]
    if p.returncode or len(lines) != len(packets):
        raise SystemExit(f"{command}: {len(lines)} answers for {len(packets)} packets\n{p.stderr[-2000:]}")
    return lines


def accepted(line):
    return line not in ("error", "other-error")


def main():
    a = argparse.ArgumentParser()
    a.add_argument("libraries", nargs="+")
    a.add_argument("--packets", type=int, default=100_000)
    a.add_argument("--out")
    a = a.parse_args()
    commands = dict(x.split("=", 1) for x in a.libraries)
    rules = list(known())
    packets = [x[0] for x in rules] + list(mutated(seeds(rules), a.packets))
    with ThreadPoolExecutor() as pool:
        answers = dict(zip(commands, pool.map(lambda c: read(c, packets), commands.values())))

    out = [f"| Library | Correct, of {len(rules)} packets with a known result | Random packets read differently from {OURS}, of {a.packets} |", "|---|---|---|"]
    details = []
    failed = False
    for name, lines in answers.items():
        wrong = [(r, line) for r, line in zip(rules, lines) if accepted(line) != r[1]]
        failed |= name == OURS and bool(wrong)
        ours = answers[OURS][len(rules):]
        other = [(p, x, y) for p, x, y in zip(packets[len(rules):], ours, lines[len(rules):]) if accepted(x) != accepted(y) or accepted(x) and x != y]
        out.append(f"| {name} | {len(rules) - len(wrong)} | {'' if name == OURS else len(other)} |")
        for (hexa, ok, rule, what), line in wrong:
            details.append(f"- {name} {'accepts' if accepted(line) else 'refuses'}: {what} ({rule})")
        kinds = collections.Counter()
        for p, x, y in other:
            kind = ("we accept" if accepted(x) else "we refuse") + ", " + (name + " accepts" if accepted(y) else name + " refuses")
            kinds[kind] += 1
            if kinds[kind] <= 4:
                print(f"{name}: {kind}\n  {p}\n  {x}\n  {y}")
        print(name, dict(kinds))
    text = "\n".join(out + ["", "Results that differ from the RFC text:", ""] + (details or ["- none"])) + "\n"
    print(text)
    if a.out:
        pathlib.Path(a.out).write_text(text)
    if failed:
        raise SystemExit("our own parser reads a packet with a known result wrongly")


main()
