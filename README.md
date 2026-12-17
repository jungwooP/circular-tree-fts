# Circular-tree few-time signatures

A C implementation of the circular-tree few-time signature (CT-FTS) inside SLH-DSA-SHA2-128s.

SLH-DSA signs the message digest with a few-time signature called FORS. CT-FTS replaces FORS and
leaves everything else as in FIPS 205: keys, hypertree and WOTS+ are untouched. The few-time part
of a signature shrinks from 2,912 to 931 bytes, and a full signature from 7,856 to 5,875 bytes.

The idea is a hash tree with as many roots as leaves. Root number r is the Merkle root over the
leaves read cyclically from r, so the tree holds t Merkle trees in t log t inner nodes. Two roots
share nodes only up to the level of the lowest set bit of the difference of their numbers. When
many leaves of one layer share the trees of the next, each route into a tree gets its own root,
and a signature that arrives along another route gives away much less of the path. The paper has
the construction, the security proof and the measurements.

|                                  | SLH-DSA-SHA2-128s | with CT-FTS |
|----------------------------------|------------------:|------------:|
| signature                        |           7,856 B |     5,875 B |
| few-time part                    |           2,912 B |       931 B |
| few-time signing, hash calls     |           172,019 |   180,617.8 |
| few-time verification, hash calls|               183 |         320 |
| signing time                     |           98.3 ms |     99.6 ms |
| verification time                |            125 us |      133 us |

The CT-FTS signer rebuilds its trees with 144,265 calls and then searches for a counter, which
takes 36,353 attempts on average, so its call count is an expected value. Times are medians on
one core of an Apple M1 Pro.

## Build and test

```
make
make test
```

The code needs GCC or Clang, because it uses `unsigned __int128`. `make test` runs the built-in
self-test and the known-answer test of `test/kat.sh`, once for the normal build and once for a
build in portable C only, and takes two to three minutes. If the installed OpenSSL is version 3.5
or later, it also checks the baseline against it: the `slh` scheme must produce the same key pair
and the same deterministic signatures as OpenSSL's SLH-DSA-SHA2-128s, byte for byte, and each
side must accept the other's signatures.

## Use

The program knows three schemes: `slh` is plain SLH-DSA-SHA2-128s, `ct-l0` is the 931-byte scheme
with the mixed-radix encoder, and `ct-l1` is the same scheme with the division-free encoder.

```
./build/ctsig keygen <96 hex digits: SK.seed, SK.prf, PK.seed>
./build/ctsig sign   ct-l0 <sk hex> message.bin signature.bin
./build/ctsig verify ct-l0 <pk hex> message.bin signature.bin
./build/ctsig bench  20
```

`sign` is deterministic unless you add `- rand` at the end. `bench 20` signs and verifies 20
messages per scheme and prints times and hash counts.

## Files

```
src/ctsig.h      the three schemes
src/sha256.h     SHA-256, with the ARMv8 SHA-2 instructions when available
src/main.c       command line, self-test, benchmark
test/kat.json    one test vector per scheme
test/kat.sh      recomputes the test vector and compares
test/openssl.sh  compares the baseline with OpenSSL
```

## A warning

This is a research prototype. It is not constant time, it does not wipe secrets, and nobody has
audited it. Do not use it to protect anything.

## Paper

Jungwoo Park, Hyunwoo Yoo and Duhyun Kwon.
Circular-Tree Few-Time Signatures: A 931-Byte Replacement for FORS in SLH-DSA-128s.
