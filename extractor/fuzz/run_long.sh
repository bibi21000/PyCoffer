#!/bin/sh
# Long coverage-guided fuzzing campaign of the survival extractor (D6,
# discipline 4).
#
#   ./fuzz/run_long.sh [SECONDS_PER_TARGET]
#
# Requires clang with libFuzzer and ASan (gcc has no libFuzzer; for a short
# smoke campaign with gcc use fuzz/run.sh). Builds the three targets with
# -fsanitize=fuzzer,address,undefined and runs each one against a
# **persistent** corpus stored in FUZZ_CORPUS_HOME (default
# ~/.cache/pycoffer-fuzz/mode<N>): every run grows it, then merges it back
# minimized, so coverage accumulates from campaign to campaign. The corpus
# is seeded on first use from fuzz/corpus/ (regenerated on demand by
# fuzz/make_seeds.py from the committed golden vectors).
#
# Crash / leak / timeout inputs are kept in fuzz/artifacts/. A dated report
# (versions, stats per target, corpus sizes) is written to
# fuzz/report-<stamp>.txt. Any crash stops the run with exit code 1.
#
# The whole loop runs on a schedule in CI (.github/workflows/fuzz-long.yml,
# every monday) so the long campaign is re-run whenever the format or the
# extractor changes.
set -eu
cd "$(dirname "$0")/.."
SECS="${1:-3600}"
CC="${CC:-clang}"
PYTHON="${PYTHON:-python3}"
CORPUS_HOME="${FUZZ_CORPUS_HOME:-$HOME/.cache/pycoffer-fuzz}"
MAX_LEN="${MAX_LEN:-1048576}"
RSS_MB="${RSS_MB:-4096}"
STAMP="$(date -u +%Y%m%d-%H%M%S)"
REPORT="fuzz/report-$STAMP.txt"
ARTIFACTS="$PWD/fuzz/artifacts"

if ! $CC --version 2>/dev/null | head -1 | grep -qi clang; then
    echo "run_long.sh needs clang (libFuzzer); for gcc use: sh fuzz/run.sh" >&2
    exit 1
fi

mkdir -p "$ARTIFACTS"
{
    echo "long fuzzing campaign of the survival extractor"
    echo "date : $STAMP UTC"
    echo "commit : $(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
    echo "compiler : $($CC --version | head -1)"
    echo "seconds per target : $SECS, max_len : $MAX_LEN, rss : ${RSS_MB}MB"
} > "$REPORT"

if [ ! -f fuzz/corpus/container/seed_coffer.bin ]; then
    echo "== regenerate the fuzzing corpus from the golden vectors =="
    $PYTHON fuzz/make_seeds.py > /dev/null
fi

status=0
for m in 0 1 2; do
    case $m in
        0) corpus=fuzz/corpus/container
           desc='container : META framing, chunk headers, SecretBox MAC, zstd' ;;
        1) corpus=fuzz/corpus/tar
           desc='tar : PAX records, typeflags, name checks, file writing' ;;
        *) corpus=fuzz/corpus/pax
           desc='raw PAX parser' ;;
    esac
    store="$CORPUS_HOME/mode$m"
    echo "== mode $m ($desc) =="
    {
        echo "=== target mode$m : $desc"
        echo "corpus : $store"
    } >> "$REPORT"
    mkdir -p "$store"
    if [ -z "$(ls -A "$store" 2>/dev/null)" ]; then
        cp "$corpus"/* "$store"/
    fi
    echo "== build mode $m =="
    $CC -std=c99 -O1 -g -fno-omit-frame-pointer \
        -fsanitize=fuzzer,address,undefined -DFUZZ_MODE=$m \
        -o extractor_fuzz_$m fuzz/extractor_fuzz.c tweetnacl.c zstddeclib.c
    echo "== fuzz mode $m ($store, ${SECS}s) =="
    log="$(mktemp)"
    if ! ./extractor_fuzz_$m "artifact_prefix=$ARTIFACTS/" \
            -max_total_time="$SECS" -max_len="$MAX_LEN" \
            -rss_limit_mb="$RSS_MB" -timeout=25 -print_final_stats=1 \
            "$store" > "$log" 2>&1; then
        echo "CRASH or sanitizer report in mode $m : see $ARTIFACTS/" >&2
        tail -30 "$log" >> "$REPORT"
        status=1
        rm -f "$log"
        break
    fi
    grep '^stat::' "$log" | tail -8 >> "$REPORT" || true
    echo "corpus now $(ls -1 "$store" | wc -l) files" >> "$REPORT"
    rm -f "$log"
    echo "== merge mode $m corpus =="
    if ./extractor_fuzz_$m -merge=1 "$store.merged" "$store" \
            > /dev/null 2>&1 && [ -d "$store.merged" ]; then
        rm -rf "$store.prev"
        mv "$store" "$store.prev"
        mv "$store.merged" "$store"
        rm -rf "$store.prev"
    else
        rm -rf "$store.merged"
    fi
    echo "merged corpus : $(ls -1 "$store" | wc -l) files" >> "$REPORT"
done
echo "report : $REPORT"
cat "$REPORT"
exit $status
