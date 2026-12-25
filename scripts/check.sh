#!/bin/sh
# The quick check before a commit. GitHub does the long ones. `scripts/check.sh clean` gives the space back.
set -eu
cd "$(dirname "$0")/.."
if [ "${1:-}" = clean ]; then
    cargo clean
    rm -rf fuzz/target fuzz/corpus
    # cargo-mutants leaves its copies of this project here if you stop it.
    rm -rf "${TMPDIR:-/tmp}"/cargo-mutants-coap-verified-*.tmp
    exit
fi
cargo fmt --all --check
cargo clippy --all-targets --features group,dtls,algorithms -- -D warnings
PROPTEST_CASES=200 MODEL_RUNS=200 SCENARIO_RUNS=200 cargo test --quiet --features group,dtls,algorithms
size=$(du -sm target | cut -f1)
echo "ok, the build output uses $size MB"
[ "$size" -lt 3000 ] || echo "run: scripts/check.sh clean"
