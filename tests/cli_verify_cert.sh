#!/bin/sh
# verify-cert only passes a certificate when it knows who signed it, unless told
# to accept any signer. Works on image files.
#
#   tests/cli_verify_cert.sh path/to/pmark path/to/sign_test_cert
set -u
PMARK=$1
SIGN=$2
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
FAIL=0
expect() { if [ "$1" = "$2" ]; then echo "  ok: $3"; else echo "  FAIL: $3 (got $1, want $2)"; FAIL=1; fi; }

dd if=/dev/zero of="$W/disk.img" bs=1024 count=1024 2>/dev/null
"$PMARK" keygen "$W/op" >/dev/null 2>&1
"$PMARK" keygen "$W/other" >/dev/null 2>&1
"$PMARK" erase --image "$W/disk.img" --confirm disk.img --out "$W/self" >/dev/null 2>&1
"$PMARK" erase --image "$W/disk.img" --confirm disk.img --out "$W/signed" --key "$W/op.key" >/dev/null 2>&1
SELF=$(ls "$W"/self/*.json)
SIGNED=$(ls "$W"/signed/*.json)

"$PMARK" verify-cert "$SELF" >/dev/null 2>&1
expect $? 1 "self-attested without --trusted-key fails"
"$PMARK" verify-cert "$SIGNED" >/dev/null 2>&1
expect $? 1 "operator key without --trusted-key fails"
"$PMARK" verify-cert "$SIGNED" --trusted-key "$W/op.pub" >/dev/null 2>&1
expect $? 0 "operator key with the right --trusted-key passes"
"$PMARK" verify-cert "$SIGNED" --trusted-key "$W/other.pub" >/dev/null 2>&1
expect $? 1 "operator key with another --trusted-key fails"
"$PMARK" verify-cert "$SELF" --trusted-key "$W/op.pub" >/dev/null 2>&1
expect $? 1 "self-attested with --trusted-key fails"
"$PMARK" verify-cert "$SELF" --allow-untrusted >/dev/null 2>&1
expect $? 0 "self-attested with --allow-untrusted passes"
"$PMARK" verify-cert "$SIGNED" --trusted-key "$W/op.pub" --allow-untrusted >/dev/null 2>&1
expect $? 2 "both flags together is a usage error"
"$PMARK" verify-cert "$SELF" 2>/dev/null | grep -q -e "--allow-untrusted"
expect $? 0 "the output says how to pass"

sed 's/"sanitized"/"failed"/' "$SIGNED" > "$W/edited.json"
"$PMARK" verify-cert "$W/edited.json" --allow-untrusted >/dev/null 2>&1
expect $? 1 "an edited certificate fails even with --allow-untrusted"

# Anyone can sign a certificate, so its contents are untrusted input.
"$SIGN" wrong-type > "$W/wrong-type.json"
"$PMARK" verify-cert "$W/wrong-type.json" --allow-untrusted >"$W/out" 2>&1
expect $? 1 "a field of the wrong type is reported, not a crash"
grep -q "malformed" "$W/out"
expect $? 0 "and called malformed"
"$PMARK" keygen "$W/third" >/dev/null 2>&1
for kind in newline escape; do
    "$SIGN" "$kind" > "$W/$kind.json"
    "$PMARK" verify-cert "$W/$kind.json" --trusted-key "$W/third.pub" >"$W/out" 2>&1
    expect $? 1 "$kind in the model: still not trusted"
    expect "$(grep -c "^trust" "$W/out")" 1 "$kind in the model: one trust line"
    expect "$(grep -c "$(printf '\033')" "$W/out")" 0 "$kind in the model: no raw control characters"
done

exit $FAIL
