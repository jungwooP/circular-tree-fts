/* SHA-256, HMAC-SHA-256 and the midstate helper used by the tweakable hashes.
 *
 * Two compression functions with the same interface:
 *   - portable C (FIPS 180-4), always available;
 *   - ARMv8 SHA2 instructions, used when the compiler targets them and CT_PORTABLE is not defined.
 * `selftest` in main.c compares both against known answers. */
#ifndef CT_SHA256_H
#define CT_SHA256_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const uint32_t SHA256_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static inline uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_compress_portable(uint32_t h[8], const uint8_t *p, size_t nblocks) {
    uint32_t w[64];
    while (nblocks--) {
        for (int i = 0; i < 16; i++) w[i] = rd32(p + 4 * i);
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) +
                          SHA256_K[i] + w[i];
            uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
        p += 64;
    }
}

#if !defined(CT_PORTABLE) && defined(__aarch64__) &&                                               \
    (defined(__ARM_FEATURE_SHA2) || defined(__ARM_FEATURE_CRYPTO))
#include <arm_neon.h>
#define CT_SHA256_IMPL "ARMv8 SHA2 instructions"
static inline __attribute__((always_inline)) void sha256_compress(uint32_t h[8], const uint8_t *p,
                                                                  size_t nblocks) {
    uint32x4_t s0 = vld1q_u32(h), s1 = vld1q_u32(h + 4);
    while (nblocks--) {
        uint32x4_t a0 = s0, a1 = s1, m[4];
        for (int i = 0; i < 4; i++) m[i] = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 16 * i)));
        for (int i = 0; i < 16; i++) {
            uint32x4_t wk = vaddq_u32(m[i & 3], vld1q_u32(SHA256_K + 4 * i)), t = s0;
            s0 = vsha256hq_u32(s0, s1, wk);
            s1 = vsha256h2q_u32(s1, t, wk);
            if (i < 12)
                m[i & 3] = vsha256su1q_u32(vsha256su0q_u32(m[i & 3], m[(i + 1) & 3]),
                                           m[(i + 2) & 3], m[(i + 3) & 3]);
        }
        s0 = vaddq_u32(s0, a0);
        s1 = vaddq_u32(s1, a1);
        p += 64;
    }
    vst1q_u32(h, s0);
    vst1q_u32(h + 4, s1);
}
#else
#define CT_SHA256_IMPL  "portable C"
#define sha256_compress sha256_compress_portable
#endif

typedef struct {
    uint32_t h[8];
    uint8_t buf[64];
    uint64_t len; /* bytes absorbed so far */
} sha256_t;

static void sha256_init(sha256_t *s) {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(s->h, iv, sizeof iv);
    s->len = 0;
}

static void sha256_update(sha256_t *s, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    size_t fill = (size_t)(s->len & 63);
    s->len += n;
    if (fill) {
        size_t take = 64 - fill < n ? 64 - fill : n;
        memcpy(s->buf + fill, p, take);
        p += take;
        n -= take;
        if (fill + take < 64) return;
        sha256_compress(s->h, s->buf, 1);
    }
    if (n >= 64) {
        sha256_compress(s->h, p, n / 64);
        p += n & ~(size_t)63;
        n &= 63;
    }
    memcpy(s->buf, p, n);
}

static void sha256_final(sha256_t *s, uint8_t out[32]) {
    uint64_t bits = s->len * 8;
    size_t fill = (size_t)(s->len & 63);
    s->buf[fill++] = 0x80;
    if (fill > 56) {
        memset(s->buf + fill, 0, 64 - fill);
        sha256_compress(s->h, s->buf, 1);
        fill = 0;
    }
    memset(s->buf + fill, 0, 56 - fill);
    wr32(s->buf + 56, (uint32_t)(bits >> 32));
    wr32(s->buf + 60, (uint32_t)bits);
    sha256_compress(s->h, s->buf, 1);
    for (int i = 0; i < 8; i++) wr32(out + 4 * i, s->h[i]);
}

static void sha256(uint8_t out[32], const void *data, size_t n) {
    sha256_t s;
    sha256_init(&s);
    sha256_update(&s, data, n);
    sha256_final(&s, out);
}

/* HMAC-SHA-256 with a key of at most 64 bytes, over the concatenation a || b. */
static void hmac_sha256(uint8_t out[32], const uint8_t *key, size_t klen, const uint8_t *a,
                        size_t alen, const uint8_t *b, size_t blen) {
    uint8_t pad[64], inner[32];
    sha256_t s;
    memset(pad, 0x36, 64);
    for (size_t i = 0; i < klen; i++) pad[i] ^= key[i];
    sha256_init(&s);
    sha256_update(&s, pad, 64);
    sha256_update(&s, a, alen);
    sha256_update(&s, b, blen);
    sha256_final(&s, inner);
    memset(pad, 0x5c, 64);
    for (size_t i = 0; i < klen; i++) pad[i] ^= key[i];
    sha256_init(&s);
    sha256_update(&s, pad, 64);
    sha256_update(&s, inner, 32);
    sha256_final(&s, out);
}

/* One hash call that continues from a state which has absorbed exactly 64 bytes:
 * out = SHA-256(first block || tail), with |tail| <= 55, i.e. one compression. */
static inline void sha256_tail1(uint8_t out[32], const uint32_t mid[8], const uint8_t *tail,
                                size_t n) {
    uint8_t blk[64];
    uint32_t h[8];
    memcpy(h, mid, 32);
    memcpy(blk, tail, n);
    blk[n] = 0x80;
    memset(blk + n + 1, 0, 55 - n);
    uint64_t bits = (64 + (uint64_t)n) * 8;
    wr32(blk + 56, (uint32_t)(bits >> 32));
    wr32(blk + 60, (uint32_t)bits);
    sha256_compress(h, blk, 1);
    for (int i = 0; i < 8; i++) wr32(out + 4 * i, h[i]);
}

#endif
