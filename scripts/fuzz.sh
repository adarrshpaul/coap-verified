#!/bin/sh
# Runs each fuzz target at the same time, with AddressSanitizer, two times: scripts/fuzz.sh [SECONDS]
# Needs cargo-fuzz (cargo install cargo-fuzz), cmake, git and a C compiler.
set -eu
seconds=${1:-60}
cd "$(dirname "$0")/.."

# libcoap 4.3.5b. The commit is fixed, so that each computer compares with the same code.
commit=851533c3cf63d16984d370ce39d586ecb3694971
source=$PWD/fuzz/target/libcoap-$commit
export LIBCOAP_PREFIX="$source/install"
if [ ! -f "$LIBCOAP_PREFIX/lib/libcoap-3.a" ]; then
    rm -rf "$source"
    git init -q "$source"
    git -C "$source" fetch -q --depth 1 https://github.com/obgm/libcoap "$commit"
    git -C "$source" checkout -q FETCH_HEAD
    cmake -S "$source" -B "$source/build" -DCMAKE_BUILD_TYPE=Release -DENABLE_DTLS=OFF \
        -DENABLE_DOCS=OFF -DENABLE_EXAMPLES=OFF -DCMAKE_INSTALL_LIBDIR=lib \
        -DCMAKE_INSTALL_PREFIX="$LIBCOAP_PREFIX" > /dev/null
    cmake --build "$source/build" -j 4 --target install > /dev/null
fi

# The sanitizer flags are unstable. This lets the stable compiler accept them.
export RUSTC_BOOTSTRAP=1
targets="parse_vs_libcoap codec endpoint client edhoc fixed qblock group"
failed=0

# First with debug assertions and overflow checks. Then as users get it, without them: a check
# that exists only in debug builds protects nobody (libcoap had this fault, CVE-2026-29013).
for mode in checked release; do
    flags="--features libcoap --target-dir fuzz/target/$mode"
    [ "$mode" = release ] && flags="$flags --release"
    # shellcheck disable=SC2086
    cargo fuzz build $flags
    pids=
    for target in $targets; do
        mkdir -p "fuzz/corpus/$target"
        # shellcheck disable=SC2086
        cargo fuzz run $flags "$target" "fuzz/corpus/$target" fuzz/seeds/messages fuzz/seeds/crashes -- \
            -max_total_time="$seconds" -max_len=600 -print_final_stats=1 \
            > "fuzz/target/$target-$mode.log" 2>&1 &
        pids="$pids $!"
    done
    for target in $targets; do
        pid=${pids# }
        pid=${pid%% *}
        pids=${pids# "$pid"}
        log=fuzz/target/$target-$mode.log
        if wait "$pid"; then
            echo "ok   $mode $target: $(sed -n 's/^stat::number_of_executed_units: *//p' "$log") inputs"
        else
            echo "FAIL $mode $target"
            tail -n 40 "$log"
            failed=1
        fi
    done
done
exit $failed
