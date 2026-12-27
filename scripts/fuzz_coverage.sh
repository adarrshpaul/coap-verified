#!/bin/sh
# Shows how much of each file the inputs in fuzz/corpus and fuzz/seeds reach. What no input reaches, fuzzing does not test.
# FUZZ_TARGETS selects targets. Needs the llvm-tools component, or its folder in LLVM_BIN, and what scripts/fuzz.sh needs.
set -eu
cd "$(dirname "$0")/.."
LIBCOAP_PREFIX=$(scripts/libcoap.sh)
export LIBCOAP_PREFIX
host=$(rustc -vV | sed -n 's/^host: //p')
bin=${LLVM_BIN:-$(rustc --print sysroot)/lib/rustlib/$host/bin}
targets=${FUZZ_TARGETS:-$(sed -n 's/^name = "\([a-z_]*\)"$/\1/p' fuzz/Cargo.toml)}
out=$PWD/fuzz/target/coverage
rm -rf "$out/profiles"
RUSTFLAGS="-Cinstrument-coverage --cfg fuzzing" LLVM_PROFILE_FILE="$out/build-%m.profraw" \
    cargo build --quiet --manifest-path fuzz/Cargo.toml --features libcoap --release --target "$host" --target-dir "$out"
set --
for target in $targets; do
    program=$out/$host/release/$target
    mkdir -p "fuzz/corpus/$target"
    # A crash here is a known one: scripts/fuzz.sh reports it.
    find "fuzz/corpus/$target" fuzz/seeds -type f -print0 |
        LLVM_PROFILE_FILE="$out/profiles/$target-%p.profraw" xargs -0 -n 500 "$program" > "$out/$target.log" 2>&1 ||
        echo "$target: a run stopped, see $out/$target.log"
    set -- "$@" -object "$program"
done
"$bin/llvm-profdata" merge -sparse "$out"/profiles/*.profraw -o "$out/all.profdata"
"$bin/llvm-cov" report -instr-profile "$out/all.profdata" "$@" \
    -ignore-filename-regex='(registry|rustc|rustlib|fuzz_targets|toolchains)/' -show-region-summary=false
