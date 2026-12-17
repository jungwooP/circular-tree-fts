/* SLH-DSA-SHA2-128s (FIPS 205) and the same scheme with FORS replaced by the circular-tree FTS.
 *
 * Research prototype: written for clarity and for measurements.  It is NOT constant time, it does
 * not wipe secrets, and it has not been audited.  Do not use it to protect anything.
 *
 * Three schemes share the hypertree (d = 7 layers of XMSS trees of height 9, WOTS+ with w = 16):
 *   SCHEME_SLH     SLH-DSA-SHA2-128s exactly as in FIPS 205; signatures of 7,856 bytes
 *   SCHEME_CT_L0   FORS replaced by the 931-byte circular-tree FTS with the mixed-radix encoder;
 *                  signatures of 5,875 bytes
 *   SCHEME_CT_L1   the same with the division-free bit-field encoder
 * The specification of the CT schemes is Appendix A of the paper (see README.md); the names below
 * follow it.
 */
#ifndef CTSIG_H
#define CTSIG_H

#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "sha256.h"

#define N                16 /* bytes per hash value */
#define HP               9  /* height of one XMSS tree */
#define HT_D             7  /* XMSS layers */
#define WLEN             35 /* WOTS+ chains (32 message digits + 3 checksum digits, w = 16) */
#define FORS_K           14
#define FORS_A           12
#define HT_BYTES         (HT_D * (WLEN + HP) * N)    /* 4,928 */
#define FORS_BYTES       (FORS_K * (FORS_A + 1) * N) /* 2,912 */
#define SLH_SIG_BYTES    (N + FORS_BYTES + HT_BYTES) /* 7,856 */
#define CT_TREES         11                          /* start tree + 10 layers */
#define CT_WORDS         58
#define CT_COUNTER_BYTES 3
#define CT_FTS_BYTES     (CT_WORDS * N + CT_COUNTER_BYTES) /* 931 */
#define CT_SIG_BYTES     (N + CT_FTS_BYTES + HT_BYTES)     /* 5,875 */
#define SK_BYTES         (4 * N)
#define PK_BYTES         (2 * N)

enum { SCHEME_SLH = 0, SCHEME_CT_L0 = 1, SCHEME_CT_L1 = 2 };

/* Address types.  0..6 are those of FIPS 205; 0x11..0x15 are used only inside an FTS instance. */
enum {
    T_WOTS_HASH = 0,
    T_WOTS_PK = 1,
    T_TREE = 2,
    T_FORS_TREE = 3,
    T_FORS_ROOTS = 4,
    T_WOTS_PRF = 5,
    T_FORS_PRF = 6,
    T_CT_PRF = 0x11,
    T_CT_GUARD = 0x12,
    T_CT_LEAF = 0x13,
    T_CT_CHAIN = 0x14,
    T_CT_NODE = 0x15,
    C_RAND = 0x20,
    C_DIGEST = 0x21,
    C_ATTEMPT = 0x22,
    NCOUNT = 0x23
};

/* Number of hash / PRF calls by address type (and by kind for the message hashing). */
static uint64_t ct_calls[NCOUNT];

static inline void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)(v >> 32));
    wr32(p + 4, (uint32_t)v);
}
static inline uint64_t rd64(const uint8_t *p) { return ((uint64_t)rd32(p) << 32) | rd32(p + 4); }
static inline double now_seconds(void) {
    struct timespec ts;
#ifdef CLOCK_MONOTONIC_RAW
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts); /* nanosecond resolution on macOS and Linux */
#else
    clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
    return (double)ts.tv_sec + 1e-9 * (double)ts.tv_nsec;
}

/* ---------------------------------------- keys and tweakable hashes */

typedef struct {
    uint32_t mid[8]; /* SHA-256 state after the block PK.seed || 0^48 */
    uint8_t sk_seed[N], sk_prf[N], pk_seed[N], pk_root[N];
} keys_t;

static void keys_set_public(keys_t *k, const uint8_t pk[PK_BYTES]) {
    uint8_t blk[64] = {0};
    sha256_t s;
    memcpy(k->pk_seed, pk, N);
    memcpy(k->pk_root, pk + N, N);
    memcpy(blk, pk, N);
    sha256_init(&s);
    sha256_compress(s.h, blk, 1);
    memcpy(k->mid, s.h, 32);
}
static void keys_set_secret(keys_t *k, const uint8_t sk[SK_BYTES]) {
    memcpy(k->sk_seed, sk, N);
    memcpy(k->sk_prf, sk + N, N);
    keys_set_public(k, sk + 2 * N);
}

/* Compressed address (FIPS 205, 11.2):
 * layer (1 byte) || tree (8) || type (1) || three words (4 each). */
typedef struct {
    uint8_t b[22];
} adrs_t;
static inline void adrs_init(adrs_t *a, int layer, uint64_t tree) {
    memset(a->b, 0, 22);
    a->b[0] = (uint8_t)layer;
    wr64(a->b + 1, tree);
}
static inline void adrs_type(adrs_t *a, int type) {
    a->b[9] = (uint8_t)type;
    memset(a->b + 10, 0, 12);
}
static inline void adrs_word(adrs_t *a, int k, uint32_t v) { wr32(a->b + 10 + 4 * k, v); }

/* F, H, T_l and PRF of FIPS 205 for SHA2 at category 1:
 * Trunc_n(SHA-256(PK.seed || 0^48 || ADRSc || M)). */
static inline void thash(const keys_t *k, uint8_t *out, const adrs_t *a, const uint8_t *in,
                         size_t n) {
    uint8_t d[32];
    ct_calls[a->b[9]]++;
    if (n <= 33) {
        uint8_t t[55];
        memcpy(t, a->b, 22);
        memcpy(t + 22, in, n);
        sha256_tail1(d, k->mid, t, 22 + n);
    } else {
        sha256_t s;
        memcpy(s.h, k->mid, 32);
        s.len = 64;
        sha256_update(&s, a->b, 22);
        sha256_update(&s, in, n);
        sha256_final(&s, d);
    }
    memcpy(out, d, N);
}

/* ---------------------------------------- WOTS+, XMSS, hypertree (FIPS 205) */

static void wots_digits(uint8_t d[WLEN], const uint8_t m[N]) {
    unsigned csum = 0;
    for (int i = 0; i < N; i++) {
        d[2 * i] = m[i] >> 4;
        d[2 * i + 1] = m[i] & 15;
    }
    for (int i = 0; i < 2 * N; i++) csum += 15u - d[i];
    csum <<= 4; /* (8 - (len2 * lg_w mod 8)) mod 8 = 4 */
    d[32] = (csum >> 12) & 15;
    d[33] = (csum >> 8) & 15;
    d[34] = (csum >> 4) & 15;
}

static void wots_chain(const keys_t *k, uint8_t *x, unsigned start, unsigned steps, adrs_t *a) {
    for (unsigned j = start; j < start + steps; j++) {
        adrs_word(a, 2, j);
        thash(k, x, a, x, N);
    }
}

static void wots_secret(const keys_t *k, uint8_t *out, const adrs_t *base, uint32_t kp,
                        uint32_t i) {
    adrs_t a = *base;
    adrs_type(&a, T_WOTS_PRF);
    adrs_word(&a, 0, kp);
    adrs_word(&a, 1, i);
    thash(k, out, &a, k->sk_seed, N);
}

static void wots_pk_compress(const keys_t *k, uint8_t *pk, const uint8_t *ends, const adrs_t *base,
                             uint32_t kp) {
    adrs_t a = *base;
    adrs_type(&a, T_WOTS_PK);
    adrs_word(&a, 0, kp);
    thash(k, pk, &a, ends, WLEN * N);
}

static void wots_pkgen(const keys_t *k, uint8_t *pk, const adrs_t *base, uint32_t kp) {
    uint8_t tmp[WLEN * N];
    adrs_t a = *base;
    adrs_type(&a, T_WOTS_HASH);
    adrs_word(&a, 0, kp);
    for (uint32_t i = 0; i < WLEN; i++) wots_secret(k, tmp + i * N, base, kp, i);
    for (uint32_t j = 0; j < 15;
         j++) /* the chains advance together: neighbouring calls are independent */
        for (uint32_t i = 0; i < WLEN; i++) {
            adrs_word(&a, 1, i);
            adrs_word(&a, 2, j);
            thash(k, tmp + i * N, &a, tmp + i * N, N);
        }
    wots_pk_compress(k, pk, tmp, base, kp);
}

static void wots_sign(const keys_t *k, uint8_t *sig, const uint8_t m[N], const adrs_t *base,
                      uint32_t kp) {
    uint8_t d[WLEN];
    adrs_t a = *base;
    wots_digits(d, m);
    adrs_type(&a, T_WOTS_HASH);
    adrs_word(&a, 0, kp);
    for (uint32_t i = 0; i < WLEN; i++) {
        wots_secret(k, sig + i * N, base, kp, i);
        adrs_word(&a, 1, i);
        wots_chain(k, sig + i * N, 0, d[i], &a);
    }
}

static void wots_pk_from_sig(const keys_t *k, uint8_t *pk, const uint8_t *sig, const uint8_t m[N],
                             const adrs_t *base, uint32_t kp) {
    uint8_t d[WLEN], tmp[WLEN * N];
    adrs_t a = *base;
    wots_digits(d, m);
    adrs_type(&a, T_WOTS_HASH);
    adrs_word(&a, 0, kp);
    memcpy(tmp, sig, WLEN * N);
    for (uint32_t i = 0; i < WLEN; i++) {
        adrs_word(&a, 1, i);
        wots_chain(k, tmp + i * N, d[i], 15u - d[i], &a);
    }
    wots_pk_compress(k, pk, tmp, base, kp);
}

/* Root of one XMSS tree; if auth != NULL also the authentication path of leaf idx. */
static void xmss_tree(const keys_t *k, uint8_t *root, uint8_t *auth, uint32_t idx,
                      const adrs_t *base) {
    uint8_t nodes[(1 << HP) * N];
    adrs_t a = *base;
    for (uint32_t i = 0; i < (1u << HP); i++) wots_pkgen(k, nodes + i * N, base, i);
    adrs_type(&a, T_TREE);
    for (uint32_t z = 1; z <= HP; z++) {
        if (auth) memcpy(auth + (z - 1) * N, nodes + ((idx >> (z - 1)) ^ 1u) * N, N);
        adrs_word(&a, 1, z);
        for (uint32_t i = 0; i < (1u << (HP - z)); i++) {
            adrs_word(&a, 2, i);
            thash(k, nodes + i * N, &a, nodes + 2 * i * N, 2 * N);
        }
    }
    memcpy(root, nodes, N);
}

static void xmss_root_from_sig(const keys_t *k, uint8_t *root, uint32_t idx, const uint8_t *sig,
                               const uint8_t m[N], const adrs_t *base) {
    uint8_t cur[N], buf[2 * N];
    const uint8_t *auth = sig + WLEN * N;
    adrs_t a = *base;
    wots_pk_from_sig(k, cur, sig, m, base, idx);
    adrs_type(&a, T_TREE);
    for (uint32_t z = 0; z < HP; z++) {
        if (((idx >> z) & 1u) == 0) {
            memcpy(buf, cur, N);
            memcpy(buf + N, auth + z * N, N);
        } else {
            memcpy(buf, auth + z * N, N);
            memcpy(buf + N, cur, N);
        }
        adrs_word(&a, 1, z + 1);
        adrs_word(&a, 2, idx >> (z + 1));
        thash(k, cur, &a, buf, 2 * N);
    }
    memcpy(root, cur, N);
}

/* Hypertree signature on the n-byte value m at (idx_tree, idx_leaf). */
static void ht_sign(const keys_t *k, uint8_t *sig, const uint8_t m[N], uint64_t idx_tree,
                    uint32_t idx_leaf) {
    uint8_t root[N];
    memcpy(root, m, N);
    for (int j = 0; j < HT_D; j++) {
        adrs_t a;
        uint8_t *s = sig + j * (WLEN + HP) * N;
        adrs_init(&a, j, idx_tree);
        wots_sign(k, s, root, &a, idx_leaf);
        xmss_tree(k, root, s + WLEN * N, idx_leaf, &a);
        idx_leaf = (uint32_t)(idx_tree & ((1u << HP) - 1));
        idx_tree >>= HP;
    }
}

static int ht_verify(const keys_t *k, const uint8_t m[N], const uint8_t *sig, uint64_t idx_tree,
                     uint32_t idx_leaf) {
    uint8_t node[N];
    memcpy(node, m, N);
    for (int j = 0; j < HT_D; j++) {
        adrs_t a;
        adrs_init(&a, j, idx_tree);
        xmss_root_from_sig(k, node, idx_leaf, sig + j * (WLEN + HP) * N, node, &a);
        idx_leaf = (uint32_t)(idx_tree & ((1u << HP) - 1));
        idx_tree >>= HP;
    }
    return memcmp(node, k->pk_root, N) == 0;
}

/* Key generation of FIPS 205 (slh_keygen_internal): PK.root is the root of the top XMSS tree. */
static void keygen(uint8_t sk[SK_BYTES], uint8_t pk[PK_BYTES], const uint8_t sk_seed[N],
                   const uint8_t sk_prf[N], const uint8_t pk_seed[N]) {
    keys_t k;
    adrs_t a;
    memcpy(sk, sk_seed, N);
    memcpy(sk + N, sk_prf, N);
    memcpy(sk + 2 * N, pk_seed, N);
    memset(sk + 3 * N, 0, N);
    keys_set_secret(&k, sk);
    adrs_init(&a, HT_D - 1, 0);
    xmss_tree(&k, sk + 3 * N, NULL, 0, &a);
    memcpy(pk, sk + 2 * N, 2 * N);
}

/* ---------------------------------------- FORS (FIPS 205), the baseline FTS */

static void fors_indices(uint32_t idx[FORS_K], const uint8_t *md) {
    for (int i = 0; i < FORS_K; i++) { /* base_2b(md, 12, 14) */
        const uint8_t *p = md + (3 * i) / 2;
        idx[i] =
            (i & 1) ? (((uint32_t)p[0] & 15) << 8) | p[1] : ((uint32_t)p[0] << 4) | (p[1] >> 4);
    }
}

static void fors_sign(const keys_t *k, uint8_t *sig, uint8_t *pk, const uint8_t *md,
                      uint64_t idx_tree, uint32_t idx_leaf) {
    uint32_t idx[FORS_K];
    uint8_t roots[FORS_K * N];
    uint8_t *nodes = (uint8_t *)malloc((size_t)(1 << FORS_A) * N);
    adrs_t a, s;
    if (!nodes) {
        fprintf(stderr, "out of memory\n");
        exit(2);
    }
    fors_indices(idx, md);
    adrs_init(&a, 0, idx_tree);
    adrs_type(&a, T_FORS_TREE);
    adrs_word(&a, 0, idx_leaf);
    s = a;
    adrs_type(&s, T_FORS_PRF);
    adrs_word(&s, 0, idx_leaf);
    for (uint32_t i = 0; i < FORS_K; i++) {
        uint8_t *out = sig + i * (FORS_A + 1) * N;
        adrs_word(&a, 1, 0);
        for (uint32_t j = 0; j < (1u << FORS_A); j++) {
            uint32_t g = (i << FORS_A) + j;
            adrs_word(&s, 2, g);
            thash(k, nodes + j * N, &s, k->sk_seed, N);
            if (j == idx[i]) memcpy(out, nodes + j * N, N);
            adrs_word(&a, 2, g);
            thash(k, nodes + j * N, &a, nodes + j * N, N);
        }
        for (uint32_t z = 1; z <= FORS_A; z++) {
            memcpy(out + z * N, nodes + ((idx[i] >> (z - 1)) ^ 1u) * N, N);
            adrs_word(&a, 1, z);
            for (uint32_t j = 0; j < (1u << (FORS_A - z)); j++) {
                adrs_word(&a, 2, (i << (FORS_A - z)) + j);
                thash(k, nodes + j * N, &a, nodes + 2 * j * N, 2 * N);
            }
        }
        memcpy(roots + i * N, nodes, N);
    }
    free(nodes);
    adrs_type(&a, T_FORS_ROOTS);
    adrs_word(&a, 0, idx_leaf);
    thash(k, pk, &a, roots, FORS_K * N);
}

static void fors_pk_from_sig(const keys_t *k, uint8_t *pk, const uint8_t *sig, const uint8_t *md,
                             uint64_t idx_tree, uint32_t idx_leaf) {
    uint32_t idx[FORS_K];
    uint8_t roots[FORS_K * N], buf[2 * N];
    adrs_t a;
    fors_indices(idx, md);
    adrs_init(&a, 0, idx_tree);
    adrs_type(&a, T_FORS_TREE);
    adrs_word(&a, 0, idx_leaf);
    for (uint32_t i = 0; i < FORS_K; i++) {
        const uint8_t *in = sig + i * (FORS_A + 1) * N;
        uint8_t *cur = roots + i * N;
        uint32_t ti = (i << FORS_A) + idx[i];
        adrs_word(&a, 1, 0);
        adrs_word(&a, 2, ti);
        thash(k, cur, &a, in, N);
        for (uint32_t z = 0; z < FORS_A; z++) {
            const uint8_t *au = in + (z + 1) * N;
            if (((idx[i] >> z) & 1u) == 0) {
                memcpy(buf, cur, N);
                memcpy(buf + N, au, N);
            } else {
                memcpy(buf, au, N);
                memcpy(buf + N, cur, N);
            }
            ti >>= 1;
            adrs_word(&a, 1, z + 1);
            adrs_word(&a, 2, ti);
            thash(k, cur, &a, buf, 2 * N);
        }
    }
    adrs_type(&a, T_FORS_ROOTS);
    adrs_word(&a, 0, idx_leaf);
    thash(k, pk, &a, roots, FORS_K * N);
}

/* ---------------------------------------- circular-tree FTS: parameters */

typedef struct {
    /* chains top-down: chains[0] is just under the root */
    int L, owners, chains[5], guard, E, circular;
    /* leaves, code length, code size, ceil(log2 K), values per signature */
    int t, m, K, kbits, words;
    int cap[6];            /* chains, then the guard if there is one */
    uint8_t code[1207][6]; /* codewords in lexicographic order */
} cttree_t;

static cttree_t CT[CT_TREES]; /* CT[0] = start tree, CT[i + 1] = layer i */
static const int CT_PHI[16] = {2, 13, 11, 1, 3, 14, 5, 8, 10, 6, 15, 7, 4, 0, 12, 9};
#define CT_DELTA_L0 118147u   /* threshold of the mixed-radix encoder */
#define CT_DELTA_L1 19122680u /* threshold of the bit-field encoder */

/* 192-bit unsigned integer, little-endian limbs */
typedef struct {
    uint64_t v[3];
} u192;
static u192 CT_U, CT_ZLIMIT; /* number of paths; floor(2^161 / U) * U */

static int u192_cmp(const u192 *a, const u192 *b) {
    for (int i = 2; i >= 0; i--)
        if (a->v[i] != b->v[i]) return a->v[i] < b->v[i] ? -1 : 1;
    return 0;
}
static void u192_sub(u192 *a, const u192 *b) {
    unsigned borrow = 0;
    for (int i = 0; i < 3; i++) {
        unsigned __int128 d = (unsigned __int128)a->v[i] - b->v[i] - borrow;
        a->v[i] = (uint64_t)d;
        borrow = (unsigned)((d >> 64) & 1);
    }
}
static u192 u192_shl(u192 a, int s) {
    u192 r = a;
    if (s) {
        r.v[2] = (a.v[2] << s) | (a.v[1] >> (64 - s));
        r.v[1] = (a.v[1] << s) | (a.v[0] >> (64 - s));
        r.v[0] = a.v[0] << s;
    }
    return r;
}
static void u192_mul_small(u192 *a, uint64_t m) {
    unsigned __int128 carry = 0;
    for (int i = 0; i < 3; i++) {
        unsigned __int128 p = (unsigned __int128)a->v[i] * m + carry;
        a->v[i] = (uint64_t)p;
        carry = p >> 64;
    }
}
static uint32_t u192_divmod_small(u192 *a, uint32_t m) {
    unsigned __int128 rem = 0;
    for (int i = 2; i >= 0; i--) {
        unsigned __int128 cur = (rem << 64) | a->v[i];
        a->v[i] = (uint64_t)(cur / m);
        rem = cur % m;
    }
    return (uint32_t)rem;
}
/* z mod U for z < 2^161; U > 2^142, so the quotient has at most 19 bits. */
static void u192_mod_U(u192 *z) {
    for (int b = 20; b >= 0; b--) {
        u192 s = u192_shl(CT_U, b);
        if (u192_cmp(z, &s) >= 0) u192_sub(z, &s);
    }
}

static void ct_code_rec(cttree_t *T, int j, int rem, uint8_t *pre) {
    if (j == T->m) {
        if (rem == 0) memcpy(T->code[T->K++], pre, (size_t)T->m);
        return;
    }
    for (int v = 0; v <= T->cap[j] && v <= rem; v++) {
        pre[j] = (uint8_t)v;
        ct_code_rec(T, j + 1, rem - v, pre);
    }
}

static void ct_tree_init(cttree_t *T, int L, int owners, const int *chains, int guard, int E,
                         int circular) {
    uint8_t pre[6];
    memset(T, 0, sizeof *T);
    T->L = L;
    T->owners = owners;
    T->guard = guard;
    T->E = E;
    T->circular = circular;
    T->t = 1 << L;
    for (int i = 0; i < L; i++) T->chains[i] = T->cap[i] = chains[i];
    T->m = L;
    if (guard) T->cap[T->m++] = guard;
    T->words = T->m;
    ct_code_rec(T, 0, E, pre);
    while ((1 << T->kbits) < T->K) T->kbits++;
}

/* The 931-byte layout (Table 2 of the paper). */
static void ct_setup(void) {
    static const int cs[5] = {1, 2, 2, 3, 3}, c16[4] = {3, 4, 4, 4}, c32[5] = {3, 3, 3, 4, 4};
    static const int pattern[10] = {16, 16, 16, 16, 32, 16, 32, 16, 32, 16};
    u192 z = {{0, 0, 1ULL << 33}}, one = {{0, 0, 1ULL << 33}};
    if (CT[0].t) return;
    ct_tree_init(&CT[0], 5, 1, cs, 0, 6, 0);
    for (int i = 0; i < 10; i++) {
        if (pattern[i] == 16) ct_tree_init(&CT[i + 1], 4, 32, c16, 7, 8, i > 0);
        else ct_tree_init(&CT[i + 1], 5, 16, c32, 8, 10, 1);
    }
    CT_U = (u192){{1, 0, 0}};
    for (int i = 0; i < CT_TREES; i++) {
        u192_mul_small(&CT_U, (uint64_t)CT[i].t);
        u192_mul_small(&CT_U, (uint64_t)CT[i].K);
    }
    u192_mod_U(&z); /* 2^161 mod U */
    CT_ZLIMIT = one;
    u192_sub(&CT_ZLIMIT, &z);
}

static inline int ct_chain_len(const cttree_t *T, int level) { return T->chains[T->L - 1 - level]; }

/* Index arithmetic of circular trees (Section 3 of the paper).
 * An ordinary tree is the case rot = 0. */
static inline int ct_path_index(int t, int r, int x, int level) {
    return (r + ((((x - r) & (t - 1)) >> level) << level)) & (t - 1);
}
static inline int ct_sibling_index(int t, int r, int x, int level) {
    int parent = ct_path_index(t, r, x, level + 1), other = (parent + (1 << level)) & (t - 1);
    return parent == ct_path_index(t, r, x, level) ? other : parent;
}

/* Link from layer i (owner o, leaf x) to layer i + 1 (owner, rotation); Section 4 of the paper.
 * Layer i here is the tree T_{i+1} of the specification, so ct_link(i, ...) is Link_{i+1} there,
 * and the link out of the start tree (Link_0) is handled by the callers. */
static void ct_link(int i, int o, int x, int *o2, int *r2) {
    int t = CT[i + 1].t, tn = CT[i + 2].t;
    if (t == 16 && tn == 16) {
        *o2 = 16 * ((o >> 4) ^ (x & 1)) + (x ^ CT_PHI[o & 15]);
        *r2 = o & 15;
    } else if (t == 16) {
        *o2 = x ^ ((7 * o + 3) & 15);
        *r2 = o;
    } else {
        *o2 = x ^ ((11 * o + 5) & 31);
        *r2 = o;
    }
}

typedef struct {
    uint64_t I;
    int leaf[CT_TREES], code[CT_TREES], owner[CT_TREES], rot[CT_TREES];
} ctpath_t;

/* (owner, rotation) of the tree used in every layer. */
static void ct_route(ctpath_t *p) {
    p->owner[0] = 0;
    p->rot[0] = 0;
    p->owner[1] = p->leaf[0];
    p->rot[1] = 0;
    for (int i = 0; i < 9; i++)
        ct_link(i, p->owner[i + 1], p->leaf[i + 1], &p->owner[i + 2], &p->rot[i + 2]);
    for (int i = 0; i < CT_TREES; i++)
        if (!CT[i].circular) p->rot[i] = 0;
}

static inline uint32_t bits256(const uint64_t lim[4], int shift, int width) {
    int i = shift >> 6, off = shift & 63;
    uint64_t v = lim[i] >> off;
    if (off + width > 64) v |= lim[i + 1] << (64 - off);
    return (uint32_t)(v & ((1ULL << width) - 1));
}

/* Decode one 256-bit hash output w = y (32 bits) || I (63 bits) || z (161 bits).
 * Returns 1 iff the attempt is accepted. */
static int ct_decode(int scheme, const uint8_t w[32], ctpath_t *p) {
    uint64_t lim[4] = {rd64(w + 24), rd64(w + 16), rd64(w + 8), rd64(w)};
    uint32_t y = (uint32_t)(lim[3] >> 32);
    p->I = ((lim[3] & 0xffffffffULL) << 31) | (lim[2] >> 33);
    if (scheme == SCHEME_CT_L0) {
        u192 z = {{lim[0], lim[1], lim[2] & ((1ULL << 33) - 1)}};
        if (y >= CT_DELTA_L0 || u192_cmp(&z, &CT_ZLIMIT) >= 0) return 0;
        u192_mod_U(&z);
        for (int i = CT_TREES - 1; i >= 0; i--) {
            p->code[i] = (int)u192_divmod_small(&z, (uint32_t)CT[i].K);
            p->leaf[i] = (int)u192_divmod_small(&z, (uint32_t)CT[i].t);
        }
    } else {
        int shift = 161;
        if (y >= CT_DELTA_L1) return 0;
        for (int i = 0; i < CT_TREES; i++) {
            shift -= CT[i].L;
            p->leaf[i] = (int)bits256(lim, shift, CT[i].L);
            shift -= CT[i].kbits;
            p->code[i] = (int)bits256(lim, shift, CT[i].kbits);
            if (p->code[i] >= CT[i].K) return 0;
        }
    }
    ct_route(p);
    return 1;
}

/* ---------------------------------------- circular-tree FTS: hashing and trees */

static inline void ct_adrs(adrs_t *a, uint64_t I, int type, int tree, int owner, int level,
                           int node, int pos) {
    a->b[0] = 0;
    wr64(a->b + 1, I >> HP);
    a->b[9] = (uint8_t)type;
    wr32(a->b + 10, (uint32_t)(I & ((1u << HP) - 1)));
    a->b[14] = (uint8_t)tree;
    a->b[15] = (uint8_t)(owner >> 8);
    a->b[16] = (uint8_t)owner;
    a->b[17] = (uint8_t)level;
    a->b[18] = (uint8_t)(node >> 8);
    a->b[19] = (uint8_t)node;
    a->b[20] = (uint8_t)pos;
    a->b[21] = 0;
}

/* All values of one tree of one owner, sized for the largest tree:
 * 32 leaves, guard 8, chains up to 4. */
typedef struct {
    uint8_t guard[32 * 9 * N], chain[5][32 * 5 * N], root[32][N];
} ctbuilt_t;
#define CT_GV(B, T, x, p)    ((B)->guard + ((size_t)(x) * 9 + (size_t)(p)) * N)
#define CT_CV(B, T, l, s, p) ((B)->chain[l] + ((size_t)(s) * 5 + (size_t)(p)) * N)

/* BuildTree: rho is NULL (last layer) or t values of n bytes, the value hashed into each leaf.
 * Chains of different leaves or nodes advance together, so that neighbouring hash calls are
 * independent. */
static void ct_build(const keys_t *k, uint64_t I, const cttree_t *T, int tid, int owner,
                     ctbuilt_t *B, const uint8_t *rho) {
    adrs_t a;
    uint8_t in[2 * N];
    if (T->guard) {
        for (int x = 0; x < T->t; x++) {
            ct_adrs(&a, I, T_CT_PRF, tid, owner, 0, x, 0);
            thash(k, CT_GV(B, T, x, 0), &a, k->sk_seed, N);
        }
        for (int p = 1; p <= T->guard; p++)
            for (int x = 0; x < T->t; x++) {
                ct_adrs(&a, I, T_CT_GUARD, tid, owner, 0, x, p);
                thash(k, CT_GV(B, T, x, p), &a, CT_GV(B, T, x, p - 1), N);
            }
    }
    for (int x = 0; x < T->t; x++) {
        size_t n = 0;
        if (T->guard) {
            memcpy(in, CT_GV(B, T, x, T->guard), N);
            n = N;
        }
        if (rho) {
            memcpy(in + n, rho + (size_t)x * N, N);
            n += N;
        }
        ct_adrs(&a, I, T_CT_LEAF, tid, owner, 0, x, 0);
        thash(k, CT_CV(B, T, 0, x, 0), &a, in, n);
    }
    for (int level = 0; level <= T->L; level++) {
        int step = T->circular ? 1 : 1 << level;
        if (level > 0)
            for (int s = 0; s < T->t; s += step) {
                int s2 = (s + (1 << (level - 1))) & (T->t - 1), cb = ct_chain_len(T, level - 1);
                memcpy(in, CT_CV(B, T, level - 1, s, cb), N);
                memcpy(in + N, CT_CV(B, T, level - 1, s2, cb), N);
                ct_adrs(&a, I, T_CT_NODE, tid, owner, level, s, 0);
                thash(k, level == T->L ? B->root[s] : CT_CV(B, T, level, s, 0), &a, in, 2 * N);
            }
        if (level < T->L)
            for (int p = 1; p <= ct_chain_len(T, level); p++)
                for (int s = 0; s < T->t; s += step) {
                    ct_adrs(&a, I, T_CT_CHAIN, tid, owner, level, s, p);
                    thash(k, CT_CV(B, T, level, s, p), &a, CT_CV(B, T, level, s, p - 1), N);
                }
    }
}

/* OpenTree: the values of one tree that go into the signature
 * (siblings bottom-up, then the guard value). */
static void ct_open(const cttree_t *T, const ctbuilt_t *B, int rot, int x, const uint8_t *e,
                    uint8_t *words) {
    for (int level = 0; level < T->L; level++)
        memcpy(words + level * N,
               CT_CV(B, T, level, ct_sibling_index(T->t, rot, x, level),
                     ct_chain_len(T, level) - e[T->L - 1 - level]),
               N);
    if (T->guard) memcpy(words + T->L * N, CT_GV(B, T, x, T->guard - e[T->L]), N);
}

/* ClimbTree: the root of rotation rot recomputed from the signature values (public computation). */
static void ct_climb(const keys_t *k, uint64_t I, const cttree_t *T, int tid, int owner, int rot,
                     int x, const uint8_t *e, const uint8_t *words, const uint8_t *rho,
                     uint8_t *root) {
    adrs_t a;
    uint8_t val[N], sib[N], in[2 * N];
    size_t n = 0;
    if (T->guard) {
        memcpy(val, words + T->L * N, N);
        for (int p = T->guard - e[T->L] + 1; p <= T->guard; p++) {
            ct_adrs(&a, I, T_CT_GUARD, tid, owner, 0, x, p);
            thash(k, val, &a, val, N);
        }
        memcpy(in, val, N);
        n = N;
    }
    if (rho) {
        memcpy(in + n, rho, N);
        n += N;
    }
    ct_adrs(&a, I, T_CT_LEAF, tid, owner, 0, x, 0);
    thash(k, val, &a, in, n);
    for (int level = 0; level < T->L; level++) {
        int c = ct_chain_len(T, level), el = e[T->L - 1 - level];
        int s = ct_path_index(T->t, rot, x, level), sb = ct_sibling_index(T->t, rot, x, level);
        int parent = ct_path_index(T->t, rot, x, level + 1);
        for (int p = 1; p <= c; p++) {
            ct_adrs(&a, I, T_CT_CHAIN, tid, owner, level, s, p);
            thash(k, val, &a, val, N);
        }
        memcpy(sib, words + level * N, N);
        for (int p = c - el + 1; p <= c; p++) {
            ct_adrs(&a, I, T_CT_CHAIN, tid, owner, level, sb, p);
            thash(k, sib, &a, sib, N);
        }
        if (parent == s) {
            memcpy(in, val, N);
            memcpy(in + N, sib, N);
        } else {
            memcpy(in, sib, N);
            memcpy(in + N, val, N);
        }
        ct_adrs(&a, I, T_CT_NODE, tid, owner, level + 1, parent, 0);
        thash(k, val, &a, in, 2 * N);
    }
    memcpy(root, val, N);
}

/* Regenerate instance I and open the path: writes the 58 values and the start root P_I.
 * The path is known before regeneration, so every tree is built in the same buffer, the tree on
 * the path is opened at once, and only the roots of the layer below are kept (about 50 kB of
 * working memory). */
static void ct_fts_sign(const keys_t *k, const ctpath_t *p, uint8_t *words, uint8_t *PI) {
    ctbuilt_t B;
    uint8_t roots[2][32][32][N], rho[32 * N];
    size_t off[CT_TREES], total = 0;
    for (int i = 0; i < CT_TREES; i++) {
        off[i] = total;
        total += (size_t)CT[i].words * N;
    }
    for (int i = CT_TREES - 1; i >= 1; i--) { /* tree i is layer i - 1; bottom-up */
        const cttree_t *T = &CT[i];
        uint8_t (*cur)[32][N] = roots[i & 1], (*below)[32][N] = roots[(i + 1) & 1];
        for (int o = 0; o < T->owners; o++) {
            if (i < CT_TREES - 1)
                for (int x = 0; x < T->t; x++) {
                    int o2, r2;
                    ct_link(i - 1, o, x, &o2, &r2);
                    memcpy(rho + x * N, below[o2][CT[i + 1].circular ? r2 : 0], N);
                }
            ct_build(k, p->I, T, i, o, &B, i < CT_TREES - 1 ? rho : NULL);
            memcpy(cur[o], B.root, (size_t)(T->circular ? T->t : 1) * N);
            if (o == p->owner[i])
                ct_open(T, &B, p->rot[i], p->leaf[i], T->code[p->code[i]], words + off[i]);
        }
    }
    for (int x = 0; x < CT[0].t; x++) memcpy(rho + x * N, roots[1][x][0], N);
    ct_build(k, p->I, &CT[0], 0, 0, &B, rho);
    ct_open(&CT[0], &B, 0, p->leaf[0], CT[0].code[p->code[0]], words);
    memcpy(PI, B.root[0], N);
}

/* The start root implied by the 58 values and the path (public computation). */
static void ct_fts_root(const keys_t *k, const ctpath_t *p, const uint8_t *words, uint8_t *root) {
    const uint8_t *chunk[CT_TREES];
    uint8_t rho[N];
    for (int i = 0; i < CT_TREES; i++) {
        chunk[i] = words;
        words += CT[i].words * N;
    }
    for (int i = CT_TREES - 1; i >= 0; i--)
        ct_climb(k, p->I, &CT[i], i, p->owner[i], p->rot[i], p->leaf[i], CT[i].code[p->code[i]],
                 chunk[i], i == CT_TREES - 1 ? NULL : rho, rho);
    memcpy(root, rho, N);
}

/* ---------------------------------------- complete signatures */

typedef struct {
    uint64_t I;          /* instance address: idx_tree * 2^9 + idx_leaf */
    uint32_t kappa;      /* counter (CT schemes) */
    uint8_t fts_root[N]; /* value signed by the hypertree */
    ctpath_t path;
    /* seconds spent in the FTS part (message hashing included) and in the hypertree */
    double t_fts, t_ht;
    double t_search; /* part of t_fts spent in the counter search (CT schemes, signing) */
} ctinfo_t;

/* M' = 0x00 || |ctx| || ctx || M  (pure signing of FIPS 205). */
static uint8_t *message_prime(const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen,
                              size_t *outlen) {
    uint8_t *mp = (uint8_t *)malloc(2 + ctxlen + mlen);
    if (!mp) {
        fprintf(stderr, "out of memory\n");
        exit(2);
    }
    mp[0] = 0;
    mp[1] = (uint8_t)ctxlen;
    if (ctxlen) memcpy(mp + 2, ctx, ctxlen); /* ctx may be NULL when it is empty */
    if (mlen) memcpy(mp + 2 + ctxlen, m, mlen);
    *outlen = 2 + ctxlen + mlen;
    return mp;
}

static void msg_digest(uint8_t D[32], const keys_t *k, const uint8_t R[N], const uint8_t *mp,
                       size_t mplen) {
    sha256_t s;
    ct_calls[C_DIGEST]++;
    sha256_init(&s);
    sha256_update(&s, R, N);
    sha256_update(&s, k->pk_seed, N);
    sha256_update(&s, k->pk_root, N);
    sha256_update(&s, mp, mplen);
    sha256_final(&s, D);
}

/* SLH-DSA: H_msg and the split of its 30 output bytes. */
static void slh_hmsg(const keys_t *k, const uint8_t R[N], const uint8_t *mp, size_t mplen,
                     uint8_t md[21], uint64_t *idx_tree, uint32_t *idx_leaf) {
    uint8_t D[32], blk[N + N + 32 + 4] = {0}, out[32];
    msg_digest(D, k, R, mp, mplen);
    memcpy(blk, R, N);
    memcpy(blk + N, k->pk_seed, N);
    memcpy(blk + 2 * N, D, 32); /* MGF1 counter 0 */
    ct_calls[C_ATTEMPT]++;
    sha256(out, blk, sizeof blk);
    memcpy(md, out, 21);
    *idx_tree = (rd64(out + 20) & 0x00ffffffffffffffULL) & ((1ULL << 54) - 1);
    *idx_leaf = (((uint32_t)out[28] << 8) | out[29]) & ((1u << HP) - 1);
}

/* w_kappa = MGF1-SHA-256(R || PK.seed || D || kappa, 32 bytes):
 * one compression after the 64-byte prefix. */
static inline void ct_attempt(uint8_t w[32], const uint32_t mid[8], uint32_t kappa) {
    uint8_t tail[7] = {(uint8_t)(kappa >> 16), (uint8_t)(kappa >> 8), (uint8_t)kappa, 0, 0, 0, 0};
    ct_calls[C_ATTEMPT]++;
    sha256_tail1(w, mid, tail, 7);
}
static void ct_attempt_mid(uint32_t mid[8], const keys_t *k, const uint8_t R[N],
                           const uint8_t D[32]) {
    uint8_t blk[64];
    sha256_t s;
    memcpy(blk, R, N);
    memcpy(blk + N, k->pk_seed, N);
    memcpy(blk + 2 * N, D, 32);
    sha256_init(&s);
    sha256_compress(s.h, blk, 1);
    memcpy(mid, s.h, 32);
}

/* Sign.  opt_rand = NULL selects the deterministic variant (opt_rand = PK.seed).
 * Returns the signature length, or 0 if the counter is exhausted (probability below 2^-665 per
 * signature). */
static size_t sig_sign(int scheme, uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *ctx,
                       size_t ctxlen, const uint8_t sk[SK_BYTES], const uint8_t *opt_rand,
                       ctinfo_t *info) {
    keys_t k;
    ctinfo_t local;
    size_t mplen;
    uint8_t *mp, mac[32], *R = sig;
    double t0 = now_seconds(), t1;
    if (ctxlen > 255) return 0;
    if (!info) info = &local;
    memset(info, 0, sizeof *info);
    keys_set_secret(&k, sk);
    mp = message_prime(m, mlen, ctx, ctxlen, &mplen);
    ct_calls[C_RAND]++;
    hmac_sha256(mac, k.sk_prf, N, opt_rand ? opt_rand : k.pk_seed, N, mp, mplen);
    memcpy(R, mac, N);
    if (scheme == SCHEME_SLH) {
        uint8_t md[21];
        uint64_t idx_tree;
        uint32_t idx_leaf;
        slh_hmsg(&k, R, mp, mplen, md, &idx_tree, &idx_leaf);
        free(mp);
        info->I = (idx_tree << HP) | idx_leaf;
        fors_sign(&k, sig + N, info->fts_root, md, idx_tree, idx_leaf);
        t1 = now_seconds();
        ht_sign(&k, sig + N + FORS_BYTES, info->fts_root, idx_tree, idx_leaf);
        info->t_fts = t1 - t0;
        info->t_ht = now_seconds() - t1;
        return SLH_SIG_BYTES;
    } else {
        uint8_t D[32], w[32];
        uint32_t mid[8], kappa;
        ct_setup();
        msg_digest(D, &k, R, mp, mplen);
        free(mp);
        ct_attempt_mid(mid, &k, R, D);
        t1 = now_seconds();
        for (kappa = 0; kappa < (1u << 24); kappa++) {
            ct_attempt(w, mid, kappa);
            if (ct_decode(scheme, w, &info->path)) break;
        }
        if (kappa == (1u << 24)) return 0;
        info->t_search = now_seconds() - t1;
        info->kappa = kappa;
        info->I = info->path.I;
        ct_fts_sign(&k, &info->path, sig + N, info->fts_root);
        sig[N + CT_WORDS * N] = (uint8_t)(kappa >> 16);
        sig[N + CT_WORDS * N + 1] = (uint8_t)(kappa >> 8);
        sig[N + CT_WORDS * N + 2] = (uint8_t)kappa;
        t1 = now_seconds();
        ht_sign(&k, sig + N + CT_FTS_BYTES, info->fts_root, info->I >> HP,
                (uint32_t)(info->I & ((1u << HP) - 1)));
        info->t_fts = t1 - t0;
        info->t_ht = now_seconds() - t1;
        return CT_SIG_BYTES;
    }
}

/* Verify.  Returns 1 iff the signature is valid. */
static int sig_verify(int scheme, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen,
                      const uint8_t *sig, size_t siglen, const uint8_t pk[PK_BYTES],
                      ctinfo_t *info) {
    keys_t k;
    ctinfo_t local;
    size_t mplen;
    uint8_t *mp;
    const uint8_t *R = sig;
    double t0 = now_seconds(), t1;
    int ok;
    if (ctxlen > 255 ||
        siglen != (scheme == SCHEME_SLH ? (size_t)SLH_SIG_BYTES : (size_t)CT_SIG_BYTES))
        return 0;
    if (!info) info = &local;
    memset(info, 0, sizeof *info);
    keys_set_public(&k, pk);
    mp = message_prime(m, mlen, ctx, ctxlen, &mplen);
    if (scheme == SCHEME_SLH) {
        uint8_t md[21];
        uint64_t idx_tree;
        uint32_t idx_leaf;
        slh_hmsg(&k, R, mp, mplen, md, &idx_tree, &idx_leaf);
        free(mp);
        info->I = (idx_tree << HP) | idx_leaf;
        fors_pk_from_sig(&k, info->fts_root, sig + N, md, idx_tree, idx_leaf);
        t1 = now_seconds();
        ok = ht_verify(&k, info->fts_root, sig + N + FORS_BYTES, idx_tree, idx_leaf);
    } else {
        uint8_t D[32], w[32];
        uint32_t mid[8];
        const uint8_t *c = sig + N + CT_WORDS * N;
        ct_setup();
        msg_digest(D, &k, R, mp, mplen);
        free(mp);
        ct_attempt_mid(mid, &k, R, D);
        info->kappa = ((uint32_t)c[0] << 16) | ((uint32_t)c[1] << 8) | c[2];
        ct_attempt(w, mid, info->kappa);
        if (!ct_decode(scheme, w, &info->path)) return 0;
        info->I = info->path.I;
        ct_fts_root(&k, &info->path, sig + N, info->fts_root);
        t1 = now_seconds();
        ok = ht_verify(&k, info->fts_root, sig + N + CT_FTS_BYTES, info->I >> HP,
                       (uint32_t)(info->I & ((1u << HP) - 1)));
    }
    info->t_fts = t1 - t0;
    info->t_ht = now_seconds() - t1;
    return ok;
}

#endif
