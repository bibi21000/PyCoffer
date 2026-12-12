#!/bin/sh
# Fuzzing campaign of the survival extractor (D6, discipline 4).
#
#   ./fuzz/run.sh [SECONDS_PER_MODE]
#
# Builds the harness three times (container / tar / pax targets) with the
# address and undefined sanitizers and runs each target against the seeds
# of fuzz/corpus/. Any crash or sanitizer report stops the run and leaves
# the offending input in extractor_fuzz_crash_mode<N>.bin (cwd of the
# harness, i.e. extractor/).
#
# For the long multi-day campaign use the coverage-guided tool instead:
#
#   clang -DFUZZ_MODE=1 -fsanitize=fuzzer,address,undefined -g -O1 \
#       -o fuzz_tar fuzz/extractor_fuzz.c tweetnacl.c zstddeclib.c
#   ./fuzz_tar fuzz/corpus/tar
# (same for FUZZ_MODE=0 with fuzz/corpus/container and FUZZ_MODE=2 with
# fuzz/corpus/pax)
set -eu
cd "$(dirname "$0")/.."
SECS="${1:-30}"
CC="${CC:-cc}"
CFLAGS="${CFLAGS:--std=c99 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined}"
PYTHON="${PYTHON:-python3}"
if [ ! -f fuzz/corpus/container/seed_coffer.bin ]; then
    echo "== regenerate the fuzzing corpus from the golden vectors =="
    $PYTHON fuzz/make_seeds.py > /dev/null
fi
rm -rf /tmp/extractor_fuzz_dest
for m in 0 1 2; do
    case $m in
        0) corpus=fuzz/corpus/container ;;
        1) corpus=fuzz/corpus/tar ;;
        *) corpus=fuzz/corpus/pax ;;
    esac
    echo "== build mode $m =="
    $CC $CFLAGS -DFUZZ_MODE=$m -o extractor_fuzz_$m \
        fuzz/extractor_fuzz.c tweetnacl.c zstddeclib.c
    echo "== fuzz mode $m ($corpus, ${SECS}s) =="
    ./extractor_fuzz_$m "$corpus" "$SECS" > /dev/null
done
rm -rf /tmp/extractor_fuzz_dest
echo "all modes done"
