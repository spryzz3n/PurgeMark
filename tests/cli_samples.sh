#!/bin/sh
# --samples takes a whole number from 1 to 1000000, and anything else is refused
# before the disk is touched. Works on image files.
#
#   tests/cli_samples.sh path/to/pmark
set -u
PMARK=$1
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
FAIL=0
expect() { if [ "$1" = "$2" ]; then echo "  ok: $3"; else echo "  FAIL: $3 (got $1, want $2)"; FAIL=1; fi; }

dd if=/dev/urandom of="$W/disk.img" bs=1024 count=4096 2>/dev/null
cp "$W/disk.img" "$W/before.img"

for bad in 0 12abc -1 4294967296 1000001 1e3 " 5" ""; do
    "$PMARK" erase --image "$W/disk.img" --confirm disk.img --out "$W/certs" --samples "$bad" 2>"$W/err"
    expect $? 2 "--samples '$bad' is refused"
    cmp -s "$W/disk.img" "$W/before.img"
    expect $? 0 "--samples '$bad': the image is untouched"
done
grep -q "from 1 to 1000000" "$W/err"
expect $? 0 "the message gives the range"

for good in 1 1000000; do
    "$PMARK" erase --image "$W/disk.img" --confirm disk.img --out "$W/certs-$good" --samples "$good" >/dev/null 2>&1
    expect $? 0 "--samples $good works"
done
# 1000000 is more than a 4 MiB image has room for: every 64 KiB slot is read once.
grep -q '"samples": 64' "$W"/certs-1000000/*.json
expect $? 0 "a count past the disk's size reads every slot"

exit $FAIL
