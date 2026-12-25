#!/bin/sh
# Text that isn't valid UTF-8 must be refused before anything is written, or
# escaped, so a finished erase always leaves a certificate. Works on image files.
#
#   tests/cli_invalid_text.sh path/to/pmark
set -u
PMARK=$1
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
FAIL=0
expect() { if [ "$1" = "$2" ]; then echo "  ok: $3"; else echo "  FAIL: $3 (got $1, want $2)"; FAIL=1; fi; }
certs() { find "$W/certs" -name 'purgemark-*.json' 2>/dev/null | wc -l | tr -d ' '; }

BAD=$(printf 'Ravi \377')
dd if=/dev/urandom of="$W/disk.img" bs=1024 count=1024 2>/dev/null
cp "$W/disk.img" "$W/before.img"

for opt in --operator --org; do
    "$PMARK" erase --image "$W/disk.img" --confirm disk.img --out "$W/certs" "$opt" "$BAD" 2>"$W/err"
    expect $? 2 "$opt with invalid UTF-8 is refused"
    grep -q -e "$opt is not valid UTF-8" "$W/err"
    expect $? 0 "$opt is named in the message"
    cmp -s "$W/disk.img" "$W/before.img"
    expect $? 0 "$opt: the image is untouched"
done
expect "$(certs)" 0 "a refused erase leaves no certificate"

"$PMARK" erase --image "$W/disk.img" --confirm disk.img --out "$W/certs" --operator "रवि" 2>/dev/null
expect $? 0 "a valid non-ASCII name still works"
expect "$(certs)" 1 "and gets a certificate"

# The file name ends up in the certificate as the serial.
NAME=$(printf 'disk\377.img')
mv "$W/disk.img" "$W/$NAME"
"$PMARK" erase --image "$W/$NAME" --confirm "$NAME" --out "$W/certs" 2>/dev/null
expect $? 0 "an image name with invalid UTF-8 can be erased"
expect "$(certs)" 2 "and gets a certificate"
for c in "$W"/certs/*.json; do
    "$PMARK" verify-cert "$c" --allow-untrusted >/dev/null
    expect $? 0 "certificate verifies"
done
grep -q -F 'image:disk\\xFF.img' "$W"/certs/*.json
expect $? 0 "the bad byte is escaped in the certificate"

exit $FAIL
