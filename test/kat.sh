#!/bin/sh
# Known-answer test: regenerate the three signatures of test/kat.json and compare their SHA-256.
# usage: sh test/kat.sh build/ctsig
set -e
BIN=${1:-build/ctsig}
SEED=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
TMP=$(mktemp -d "${TMPDIR:-/tmp}/ctfts.XXXXXX"); trap 'rm -rf "$TMP"' EXIT
printf 'abc' > "$TMP/msg"

sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

KEYS=$("$BIN" keygen $SEED)
SK=$(printf '%s\n' "$KEYS" | awk '$1=="sk"{print $2}')
PK=$(printf '%s\n' "$KEYS" | awk '$1=="pk"{print $2}')
[ "$PK" = "202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c" ] || { echo "kat: public key differs"; exit 1; }

check() {  # scheme, expected size, expected SHA-256
    "$BIN" sign "$1" "$SK" "$TMP/msg" "$TMP/sig" - det > /dev/null
    [ "$(wc -c < "$TMP/sig" | tr -d ' ')" = "$2" ] || { echo "kat: $1: wrong size"; exit 1; }
    [ "$(sha "$TMP/sig")" = "$3" ] || { echo "kat: $1: signature differs"; exit 1; }
    [ "$("$BIN" verify "$1" "$PK" "$TMP/msg" "$TMP/sig" -)" = "valid" ] || { echo "kat: $1: does not verify"; exit 1; }
    echo "kat: $1 ok ($2 bytes)"
}
check slh   7856 2298d75c43b71cecf2477f10c7965c9be945e9b79b7edfa988b4ba71d4135bae
check ct-l0 5875 1cac8908e294b9e99b89ba16b819fc6add0e8b865825e278d8b2c23d2cec0783
check ct-l1 5875 8cd50c5a46eb5c74d671505ba5eb50aedd6cec87cfb1ba0e0d5427dc269fc45b
