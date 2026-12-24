#!/bin/sh
# Shows line and branch coverage of the parser. Fails if a branch has no test.
# Needs cargo-llvm-cov and the llvm-tools component.
set -eu
cd "$(dirname "$0")/.."
# Branch coverage is unstable. This lets the stable compiler accept it.
export RUSTC_BOOTSTRAP=1
report=target/coverage.json
cargo llvm-cov --branch --features group --json --output-path "$report" \
    --test codec_properties --test parser_regressions --test precise_rules \
    --test rfc7252_unit_tests --test registry --lib
python3 - "$report" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))["data"][0]
missing = 0
for f in data["files"]:
    name = f["filename"].rsplit("/src/", 1)[-1]
    s = f["summary"]
    parser = name in ("codec.rs", "option.rs", "block.rs", "message.rs")
    print(f"{'parser' if parser else '      '} {name:20} lines {s['lines']['percent']:6.2f}%  branches {s['branches']['percent']:6.2f}%")
    if parser:
        # Each test program has its own copy of the code. Add the counts of the copies.
        counts = {}
        for b in f.get("branches", []):
            old = counts.get(tuple(b[:4]), (0, 0))
            counts[tuple(b[:4])] = (old[0] + b[4], old[1] + b[5])
        for (line, column, *_), (true, false) in sorted(counts.items()):
            if not (true and false):
                missing += 1
                print(f"       src/{name}:{line}:{column} true {true} times, false {false} times")
print("each parser branch went both ways" if not missing else f"{missing} branches without a test")
sys.exit(missing > 0)
PY
