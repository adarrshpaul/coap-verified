#!/bin/sh
# Runs each fuzz target at the same time, with AddressSanitizer, two times: scripts/fuzz.sh [SECONDS]
# FUZZ_TARGETS and FUZZ_MODES select a part of the work.
# Needs cargo-fuzz (cargo install cargo-fuzz), cmake, git and a C compiler.
set -eu
seconds=${1:-60}
cd "$(dirname "$0")/.."

LIBCOAP_PREFIX=$(scripts/libcoap.sh)
export LIBCOAP_PREFIX

# The sanitizer flags are unstable. This lets the stable compiler accept them.
export RUSTC_BOOTSTRAP=1
targets=${FUZZ_TARGETS:-parse_vs_libcoap codec endpoint client connection connection_ws formats proxy rd edhoc fixed qblock group oscore bodies renew ace dtls}
failed=0
failures=fuzz/target/failures.txt
mkdir -p fuzz/target
: > "$failures"

# Says what failed, if it fails again in a new process, and which small input is enough.
explain() {
    grep -a -m 1 -A 2 -E 'panicked at|ERROR: (Address|lib)' "$log" || tail -n 40 "$log"
    place=$(sed -n 's/.*panicked at \(.*\):$/\1/p' "$log" | head -n 1)
    echo "${place:-no panic, see the log}: $target ($mode)" >> "$failures"
    crash=$(sed -n 's/.*Test unit written to //p' "$log" | tail -n 1)
    [ -f "$crash" ] || return 0
    # shellcheck disable=SC2086
    if cargo fuzz run $flags "$target" "$crash" -- -rss_limit_mb=2048 -timeout=10 > "$log.again" 2>&1; then
        echo "It does not fail again alone: $crash"
        return 0
    fi
    # shellcheck disable=SC2086
    cargo fuzz tmin $flags "$target" "$crash" -- -max_total_time=60 > "$log.tmin" 2>&1 || true
    small=$(find "$(dirname "$crash")" -name "minimized-from-*" -newer "$crash" -type f -size -2 | head -n 1)
    echo "It fails each time. Input in base64: $(base64 < "${small:-$crash}" | tr -d '\n' | cut -c 1-1500)"
}

# First with debug assertions and overflow checks. Then as users get it, without them: a check
# that exists only in debug builds protects nobody (libcoap had this fault, CVE-2026-29013).
for mode in ${FUZZ_MODES:-checked release}; do
    flags="--features libcoap --target-dir fuzz/target/$mode"
    [ "$mode" = release ] && flags="$flags --release"
    # shellcheck disable=SC2086
    cargo fuzz build $flags
    pids=
    for target in $targets; do
        mkdir -p "fuzz/corpus/$target"
        words=
        [ -f "fuzz/$target.dict" ] && words="-dict=fuzz/$target.dict"
        # shellcheck disable=SC2086
        cargo fuzz run $flags "$target" "fuzz/corpus/$target" fuzz/seeds/messages fuzz/seeds/crashes -- \
            -max_total_time="$seconds" -rss_limit_mb=2048 -timeout=10 -max_len=600 -print_final_stats=1 $words \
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
            explain
            failed=1
        fi
    done
done

# Keeps only the inputs that reach something that no other input reaches.
if [ -n "${FUZZ_SHRINK:-}" ]; then
    for target in $targets; do
        # shellcheck disable=SC2086
        cargo fuzz cmin $flags "$target" "fuzz/corpus/$target" > "fuzz/target/$target-cmin.log" 2>&1 ||
            echo "could not shrink $target"
    done
fi
if [ "$failed" = 1 ]; then
    echo "Different failures, by place:"
    sort -u "$failures"
fi
exit $failed
