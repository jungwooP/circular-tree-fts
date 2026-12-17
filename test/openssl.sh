#!/bin/sh
# Interoperability test for the baseline: the scheme `slh` must give, byte for byte, the keys and the
# deterministic signatures of SLH-DSA-SHA2-128s in OpenSSL (3.5 or later), and each side must accept
# the other's signatures.  Skipped when the installed OpenSSL has no SLH-DSA.
# usage: sh test/openssl.sh build/ctsig [openssl]
set -e
BIN=${1:-build/ctsig}
OSSL=${2:-openssl}
if ! "$OSSL" list -signature-algorithms 2>/dev/null | grep -q SLH-DSA-SHA2-128s; then
    echo "openssl: no SLH-DSA in this OpenSSL, test skipped"; exit 0
fi
SEED=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
TMP=$(mktemp -d "${TMPDIR:-/tmp}/ctfts.XXXXXX"); trap 'rm -rf "$TMP"' EXIT

KEYS=$("$BIN" keygen $SEED)
SK=$(printf '%s\n' "$KEYS" | awk '$1=="sk"{print $2}')
PK=$(printf '%s\n' "$KEYS" | awk '$1=="pk"{print $2}')
"$OSSL" genpkey -algorithm SLH-DSA-SHA2-128s -pkeyopt hexseed:$SEED -out "$TMP/sk.pem" 2>/dev/null
"$OSSL" pkey -in "$TMP/sk.pem" -pubout -out "$TMP/pk.pem"
# the raw private key is the last 64 bytes of the DER encoding
THEIRS=$("$OSSL" pkey -in "$TMP/sk.pem" -outform DER | tail -c 64 | od -An -tx1 | tr -d ' \n')
[ "$THEIRS" = "$SK" ] || { echo "openssl: key generation differs"; exit 1; }
echo "openssl: same key pair"

check() {  # message file, context (hex, or - for none)
    if [ "$2" = "-" ]; then CTX=""; else CTX="-pkeyopt hexcontext-string:$2"; fi
    "$OSSL" pkeyutl -sign -inkey "$TMP/sk.pem" -in "$1" -out "$TMP/theirs" -pkeyopt deterministic:1 $CTX
    "$BIN" sign slh "$SK" "$1" "$TMP/ours" "$2" det > /dev/null
    cmp -s "$TMP/theirs" "$TMP/ours" || { echo "openssl: signatures differ ($1)"; exit 1; }
    "$OSSL" pkeyutl -verify -pubin -inkey "$TMP/pk.pem" -in "$1" -sigfile "$TMP/ours" $CTX > /dev/null 2>&1 \
        || { echo "openssl: OpenSSL rejects our signature ($1)"; exit 1; }
    "$OSSL" pkeyutl -sign -inkey "$TMP/sk.pem" -in "$1" -out "$TMP/hedged" $CTX
    [ "$("$BIN" verify slh "$PK" "$1" "$TMP/hedged" "$2")" = "valid" ] \
        || { echo "openssl: we reject a signature of OpenSSL ($1)"; exit 1; }
    echo "openssl: $(wc -c < "$1" | tr -d ' ')-byte message ok"
}
printf 'abc' > "$TMP/m1"
awk 'BEGIN { for (i = 0; i < 250; i++) printf "%03d ", i }' > "$TMP/m2"
awk 'BEGIN { for (i = 0; i < 20000; i++) printf "%04d ", i % 9973 }' > "$TMP/m3"
check "$TMP/m1" -
check "$TMP/m2" 6374782d31
check "$TMP/m3" -
