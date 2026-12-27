#!/bin/sh
# Builds seed inputs and runs every fuzzer for a while. Any crash, sanitizer
# report or broken invariant stops the run, and the input that caused it is
# left in the build directory as crash-*, leak-* or timeout-*.
#
#   cmake -S . -B build-fuzz -DCMAKE_CXX_COMPILER=clang++ -DPM_BUILD_FUZZERS=ON
#   cmake --build build-fuzz
#   fuzz/run.sh build-fuzz [seconds per fuzzer, default 60]
set -eu
BUILD=$(cd "$1" && pwd)
SECONDS_EACH=${2:-60}
SRC=$(cd "$(dirname "$0")/.." && pwd)
SEEDS="$BUILD/fuzz-seeds"
rm -rf "$SEEDS"
mkdir -p "$SEEDS/certificate" "$SEEDS/android_record" "$SEEDS/attestation_der" "$SEEDS/identify" "$SEEDS/text"

# A real certificate, from an overwrite of a small image.
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
truncate -s 1M "$W/disk.img"
"$BUILD/pmark" erase --image "$W/disk.img" --confirm disk.img --out "$W/certs" --samples 4 >/dev/null 2>&1
cp "$W"/certs/*.json "$SEEDS/certificate/"
printf '{"schema":"purgemark.android-record/v1","key":{"attestation_chain":["AA==","AA=="]}}' \
    > "$SEEDS/android_record/minimal.json"

# The attestation test certificates, one DER file per certificate.
for pem in "$SRC"/tests/data/android/*.pem; do
    name=$(basename "$pem" .pem)
    awk -v out="$W/$name" '/BEGIN CERT/{n++; f=sprintf("%s-%d.pem", out, n)} f{print > f} /END CERT/{f=""}' "$pem"
done
for p in "$W"/*-*.pem; do
    openssl x509 -in "$p" -outform DER -out "$SEEDS/attestation_der/$(basename "$p" .pem).der"
done

head -c 4096 /dev/urandom > "$SEEDS/identify/random"
printf 'purgemark-challenge:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' > "$SEEDS/text/challenge"
printf 'Disk\033[2A\r\302\205\342\200\256 caf\303\251' > "$SEEDS/text/escapes"

cd "$BUILD"
for f in certificate android_record attestation_der identify text; do
    echo "== fuzz_$f for ${SECONDS_EACH}s"
    mkdir -p "corpus-$f"
    "./fuzz_$f" -max_total_time="$SECONDS_EACH" -max_len=65536 -timeout=10 -print_final_stats=1 \
        "corpus-$f" "$SEEDS/$f" 2>&1 | grep -E "^(#[0-9]+ +DONE|stat::number_of_executed_units|==[0-9]+==|SUMMARY|Test unit written|INFO: Seed)" || true
    ls crash-* leak-* timeout-* oom-* 2>/dev/null && { echo "fuzz_$f found a problem" >&2; exit 1; }
done
echo "all fuzzers ran clean"
