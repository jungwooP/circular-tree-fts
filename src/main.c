/* Command-line front end: self-test, key generation, signing, verification, benchmark.
 *
 *   ctsig selftest
 *   ctsig keygen   <seed: 96 hex digits = SK.seed || SK.prf || PK.seed>
 *   ctsig sign     <scheme> <sk hex> <message file> <signature file> [ctx hex | -]
 *                  [opt_rand hex | det | rand]
 *                  Without the last argument, or with det, signing is deterministic
 *                  (opt_rand = PK.seed); rand gives the hedged signing of FIPS 205.
 *   ctsig verify   <scheme> <pk hex> <message file> <signature file> [ctx hex | -]
 *   ctsig bench    <messages> [seed] [signing keys] [csv file]
 *                  Every message is signed and verified by the three schemes; the csv file
 *                  receives the measurements of every message.
 *   ctsig attempts <scheme> <messages> [seed]
 *                  Counter search only; prints the number of attempts.
 *
 * <scheme> is  slh  (SLH-DSA-SHA2-128s),  ct-l0  or  ct-l1.
 */
#include <math.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/random.h>
#include "ctsig.h"

static const char *SCHEME_NAME[3] = {"slh", "ct-l0", "ct-l1"};

static int parse_scheme(const char *s) {
    for (int i = 0; i < 3; i++)
        if (!strcmp(s, SCHEME_NAME[i])) return i;
    fprintf(stderr, "unknown scheme %s\n", s);
    exit(2);
}
static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) {
        fprintf(stderr, "out of memory\n");
        exit(2);
    }
    return p;
}
static int hexdigit(char c) {
    return c >= '0' && c <= '9'   ? c - '0'
           : c >= 'a' && c <= 'f' ? c - 'a' + 10
           : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                  : -1;
}
static size_t unhex(uint8_t *out, size_t max,
                    const char *s) { /* hex digits only: no sign, no blanks */
    size_t n = strlen(s) / 2;
    if (strlen(s) % 2) {
        fprintf(stderr, "bad hex string\n");
        exit(2);
    }
    if (n > max) {
        fprintf(stderr, "hex string longer than %zu bytes\n", max);
        exit(2);
    }
    for (size_t i = 0; i < n; i++) {
        int hi = hexdigit(s[2 * i]), lo = hexdigit(s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            fprintf(stderr, "bad hex string\n");
            exit(2);
        }
        out[i] = (uint8_t)(16 * hi + lo);
    }
    return n;
}
static void hex(const char *label, const uint8_t *p, size_t n) {
    printf("%s", label);
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}
static uint8_t *read_file(const char *path, size_t *n) { /* also reads pipes: no seeking */
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        exit(2);
    }
    size_t cap = 1 << 16, len = 0, got;
    uint8_t *b = (uint8_t *)xmalloc(cap);
    while ((got = fread(b + len, 1, cap - len, f)) > 0) {
        len += got;
        if (len == cap) {
            if (cap > ((size_t)1 << 30)) {
                fprintf(stderr, "%s: file too large\n", path);
                exit(2);
            }
            cap *= 2;
            b = (uint8_t *)realloc(b, cap);
            if (!b) {
                fprintf(stderr, "out of memory\n");
                exit(2);
            }
        }
    }
    if (ferror(f)) {
        perror(path);
        exit(2);
    }
    fclose(f);
    *n = len;
    return b;
}
static uint64_t sum_calls(int lo, int hi) {
    uint64_t s = 0;
    for (int i = lo; i <= hi; i++) s += ct_calls[i];
    return s;
}
static uint64_t calls_ht(void) {
    return ct_calls[T_WOTS_HASH] + ct_calls[T_WOTS_PK] + ct_calls[T_TREE] + ct_calls[T_WOTS_PRF];
}
static uint64_t calls_fors(void) {
    return ct_calls[T_FORS_TREE] + ct_calls[T_FORS_ROOTS] + ct_calls[T_FORS_PRF];
}
static uint64_t calls_ct(void) { return sum_calls(T_CT_PRF, T_CT_NODE); }
static void reset_calls(void) { memset(ct_calls, 0, sizeof ct_calls); }

/* Deterministic byte stream for tests and benchmarks: SHA-256(seed || counter). */
static void stream(uint8_t *out, size_t n, uint64_t seed, uint64_t ctr) {
    uint8_t in[16], d[32];
    for (size_t off = 0; off < n; off += 32, ctr += 0x100000000ULL) {
        wr64(in, seed);
        wr64(in + 8, ctr);
        sha256(d, in, 16);
        memcpy(out + off, d, n - off < 32 ? n - off : 32);
    }
}

/* ---------------------------------------- self-test */

static int failures;
static void check(int ok, const char *what) {
    if (!ok) {
        failures++;
        printf("  FAIL  %s\n", what);
    }
}

static void test_sha256(void) {
    static const uint8_t abc[32] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
                                    0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                                    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                                    0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    static const uint8_t two[32] = {0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8,
                                    0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
                                    0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67,
                                    0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1};
    static const uint8_t mac[32] = {0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
                                    0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
                                    0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
                                    0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43};
    uint8_t d[32], buf[64 * 5];
    sha256(d, "abc", 3);
    check(!memcmp(d, abc, 32), "SHA-256(\"abc\")");
    sha256(d, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56);
    check(!memcmp(d, two, 32), "SHA-256 two-block vector");
    hmac_sha256(d, (const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want ", 16,
                (const uint8_t *)"for nothing?", 12);
    check(!memcmp(d, mac, 32), "HMAC-SHA-256 (RFC 4231, case 2)");
    for (int t = 0; t < 200; t++) { /* accelerated vs portable compression */
        uint32_t a[8], b[8];
        stream(buf, sizeof buf, 1, (uint64_t)t);
        stream((uint8_t *)a, 32, 2, (uint64_t)t);
        memcpy(b, a, 32);
        sha256_compress(a, buf, 5);
        sha256_compress_portable(b, buf, 5);
        check(!memcmp(a, b, 32), "compression function: active implementation = portable C");
    }
    for (size_t n = 0; n <= 55; n++) { /* midstate helper vs streaming */
        uint8_t e[32];
        sha256_t s;
        stream(buf, 64 + n, 3, n);
        sha256(e, buf, 64 + n);
        sha256_init(&s);
        sha256_compress(s.h, buf, 1);
        sha256_tail1(d, s.h, buf + 64, n);
        check(!memcmp(d, e, 32), "one-compression tail = streaming hash");
    }
}

static void test_scheme(int scheme) {
    uint8_t seed[3 * N], sk[SK_BYTES], pk[PK_BYTES], pk2[PK_BYTES], msg[101], ctx[8] = "context",
                                                                              rnd[N];
    uint8_t *sig = (uint8_t *)xmalloc(SLH_SIG_BYTES), *bad = (uint8_t *)xmalloc(SLH_SIG_BYTES + 1);
    size_t expect = scheme == SCHEME_SLH ? SLH_SIG_BYTES : CT_SIG_BYTES, n;
    ctinfo_t si, vi;
    printf("scheme %s\n", SCHEME_NAME[scheme]);
    stream(seed, sizeof seed, 10, (uint64_t)scheme);
    reset_calls();
    keygen(sk, pk, seed, seed + N, seed + 2 * N);
    printf("  key generation: %llu calls\n", (unsigned long long)calls_ht());
    check(calls_ht() == 287743, "key generation costs 287,743 calls");
    for (int t = 0; t < 6; t++) {
        size_t mlen = (size_t[]){0, 1, 32, 33, 64, 100}[t], ctxlen = (t & 1) ? 7 : 0;
        stream(msg, sizeof msg, 11, (uint64_t)t);
        stream(rnd, N, 12, (uint64_t)t);
        reset_calls();
        n = sig_sign(scheme, sig, msg, mlen, ctx, ctxlen, sk, (t & 2) ? rnd : NULL, &si);
        uint64_t s_fts = scheme == SCHEME_SLH ? calls_fors() : calls_ct(),
                 s_att = ct_calls[C_ATTEMPT], s_ht = calls_ht();
        check(n == expect, "signature length");
        reset_calls();
        int ok = sig_verify(scheme, msg, mlen, ctx, ctxlen, sig, n, pk, &vi);
        uint64_t v_fts = scheme == SCHEME_SLH
                             ? calls_fors()
                             : calls_ct() + ct_calls[C_DIGEST] + ct_calls[C_ATTEMPT],
                 v_ht = calls_ht();
        check(ok, "valid signature accepted");
        check(si.I == vi.I && !memcmp(si.fts_root, vi.fts_root, N),
              "verifier recomputes the signer's FTS root and address");
        if (scheme == SCHEME_SLH) {
            check(s_fts == 172019, "FORS signing costs 172,018 calls + 1 (root compression)");
            check(v_fts == 183, "FORS verification costs 183 calls");
        } else {
            check(s_fts == 144265, "regeneration costs 144,265 calls");
            check(s_att == (uint64_t)si.kappa + 1, "one hash call per counter value");
            check(v_fts == 320, "FTS verification costs 320 calls");
        }
        if (t == 0)
            printf("  sign: FTS %llu + attempts %llu + hypertree %llu calls;  verify: FTS %llu + "
                   "hypertree %llu calls\n",
                   (unsigned long long)s_fts, (unsigned long long)s_att, (unsigned long long)s_ht,
                   (unsigned long long)v_fts, (unsigned long long)v_ht);
        /* every byte of the signature, one bit flipped */
        int rejected = 0;
        memcpy(bad, sig, n);
        for (size_t i = 0; i < n; i++) {
            bad[i] ^= (uint8_t)(1u << (i & 7));
            rejected += !sig_verify(scheme, msg, mlen, ctx, ctxlen, bad, n, pk, NULL);
            bad[i] = sig[i];
        }
        check(rejected == (int)n, "every single-bit change of the signature is rejected");
        if (mlen) {
            msg[mlen / 2] ^= 1;
            check(!sig_verify(scheme, msg, mlen, ctx, ctxlen, sig, n, pk, NULL),
                  "changed message rejected");
            msg[mlen / 2] ^= 1;
        }
        check(!sig_verify(scheme, msg, mlen, ctx, ctxlen ? ctxlen - 1 : 3, sig, n, pk, NULL),
              "changed context rejected");
        check(!sig_verify(scheme, msg, mlen + 1, ctx, ctxlen, sig, n, pk, NULL),
              "extended message rejected");
        for (int i = 0; i < PK_BYTES; i++) {
            memcpy(pk2, pk, PK_BYTES);
            pk2[i] ^= 0x80;
            check(!sig_verify(scheme, msg, mlen, ctx, ctxlen, sig, n, pk2, NULL),
                  "changed public key rejected");
        }
        check(!sig_verify(scheme, msg, mlen, ctx, ctxlen, sig, n - 1, pk, NULL),
              "truncated signature rejected");
        memcpy(bad, sig, n);
        bad[n] = 0;
        check(!sig_verify(scheme, msg, mlen, ctx, ctxlen, bad, n + 1, pk, NULL),
              "extended signature rejected");
        for (int other = 0; other < 3; other++)
            if (other != scheme)
                check(!sig_verify(other, msg, mlen, ctx, ctxlen, sig, n, pk, NULL),
                      "signature of another scheme rejected");
        /* deterministic signing repeats, randomized signing differs */
        size_t n2 = sig_sign(scheme, bad, msg, mlen, ctx, ctxlen, sk, (t & 2) ? rnd : NULL, NULL);
        check(n2 == n && !memcmp(bad, sig, n),
              "signing is a function of (key, message, context, opt_rand)");
    }
    free(sig);
    free(bad);
}

static void test_structure(void) {
    ct_setup();
    check(CT[0].K == 53 && CT[1].K == 319 && CT[5].K == 1207, "code sizes 53 / 319 / 1,207");
    int words = 0;
    for (int i = 0; i < CT_TREES; i++) words += CT[i].words;
    check(words == CT_WORDS, "58 values per FTS signature");
    for (int i = 0; i < 9; i++) { /* every link is a bijection */
        int seen[512] = {0}, ok = 1;
        for (int o = 0; o < CT[i + 1].owners; o++)
            for (int x = 0; x < CT[i + 1].t; x++) {
                int o2, r2;
                ct_link(i, o, x, &o2, &r2);
                ok &= o2 >= 0 && o2 < CT[i + 2].owners && r2 >= 0 && r2 < CT[i + 2].t;
                seen[(o2 * CT[i + 2].t + r2) & 511]++;
            }
        for (int j = 0; j < 512; j++) ok &= seen[j] == 1;
        check(ok, "link is a bijection onto (owner, rotation)");
    }
    printf("structure: U has %d bits\n", CT_U.v[2] ? 128 + 64 - __builtin_clzll(CT_U.v[2]) : 0);
}

/* ---------------------------------------- benchmark */

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
static void stats(const char *name, double *v, int n, const char *end) {
    double sum = 0, sq = 0;
    qsort(v, (size_t)n, sizeof *v, cmp_double);
    for (int i = 0; i < n; i++) sum += v[i];
    double mean = sum / n;
    for (int i = 0; i < n; i++) sq += (v[i] - mean) * (v[i] - mean);
    printf("  \"%s\": {\"n\": %d, \"median\": %.9f, \"mean\": %.9f, \"sd\": %.9f, \"min\": %.9f, "
           "\"q1\": %.9f, \"q3\": %.9f, \"max\": %.9f}%s\n",
           name, n, n & 1 ? v[n / 2] : 0.5 * (v[n / 2 - 1] + v[n / 2]), mean,
           n > 1 ? sqrt(sq / (n - 1)) : 0.0, v[0], v[n / 4], v[(3 * n) / 4], v[n - 1], end);
}

enum { M_SIGN, M_SIGN_FTS, M_SIGN_SEARCH, M_SIGN_HT, M_VERIFY, M_VERIFY_FTS, M_VERIFY_HT, NMETRIC };
static const char *METRIC[NMETRIC] = {
    "sign_seconds",   "sign_fts_seconds",   "sign_search_seconds",     "sign_hypertree_seconds",
    "verify_seconds", "verify_fts_seconds", "verify_hypertree_seconds"};

/* nsig messages under nsk signing keys (equal blocks of consecutive messages).  For every message
 * the three schemes sign and verify in turn, so that slow drifts of the machine affect them alike,
 * and the scheme that goes first rotates with the message.  FTS times include the message hashing;
 * verification is timed over `reps` runs.  If rawpath is given, the measurements of every message
 * are also written there as CSV. */
static void bench(int nsig, uint64_t seed, int nsk, const char *rawpath) {
    if (nsig < 1 || nsig > 10000000) {
        fprintf(stderr, "bench: the number of signatures must be in 1..10000000\n");
        exit(2);
    }
    int nkey = nsig < 50 ? nsig : 50, reps = 50, cur = -1;
    if (nsk < 1 || nsk > nkey) {
        fprintf(stderr, "bench: the number of signing keys must be in 1..%d\n", nkey);
        exit(2);
    }
    uint32_t *att[3];
    double *tk = (double *)xmalloc(sizeof(double) * (size_t)nkey), *t[3][NMETRIC];
    uint64_t c_key, cs_fts[3] = {0}, cs_att[3] = {0}, cs_ht[3] = {0}, cv_fts[3] = {0},
                    cv_msg[3] = {0}, cv_ht[3] = {0}, v_max[3] = {0}, att_max[3] = {0};
    size_t n[3] = {0};
    uint8_t *sig = (uint8_t *)xmalloc(SLH_SIG_BYTES), seeds[3 * N], sk[SK_BYTES], pk[PK_BYTES],
            msg[32];
    ctinfo_t si;
    for (int s = 0; s < 3; s++)
        for (int m = 0; m < NMETRIC; m++)
            t[s][m] = (double *)xmalloc(sizeof(double) * (size_t)nsig);
    for (int s = 0; s < 3; s++) att[s] = (uint32_t *)xmalloc(sizeof(uint32_t) * (size_t)nsig);
    for (int i = 0; i < nkey; i++) {
        stream(seeds, sizeof seeds, seed, (uint64_t)i);
        double t0 = now_seconds();
        keygen(sk, pk, seeds, seeds + N, seeds + 2 * N);
        tk[i] = now_seconds() - t0;
    }
    reset_calls();
    keygen(sk, pk, seeds, seeds + N, seeds + 2 * N);
    c_key = calls_ht();
    for (int i = 0; i < nsig; i++) {
        int key = (int)((long long)i * nsk /
                        nsig); /* signing key number `key` is key generation number `key` */
        if (key != cur) {
            stream(seeds, sizeof seeds, seed, (uint64_t)key);
            keygen(sk, pk, seeds, seeds + N, seeds + 2 * N);
            cur = key;
        }
        stream(msg, sizeof msg, seed + 1, (uint64_t)i);
        for (int turn = 0; turn < 3; turn++) {
            int s = (i + turn) % 3; /* the first scheme rotates with the message */
            reset_calls();
            double t0 = now_seconds();
            n[s] = sig_sign(s, sig, msg, sizeof msg, NULL, 0, sk, NULL, &si);
            t[s][M_SIGN][i] = now_seconds() - t0;
            t[s][M_SIGN_FTS][i] = si.t_fts;
            t[s][M_SIGN_SEARCH][i] = si.t_search;
            t[s][M_SIGN_HT][i] = si.t_ht;
            cs_fts[s] += s == SCHEME_SLH ? calls_fors() : calls_ct();
            cs_att[s] += ct_calls[C_ATTEMPT];
            cs_ht[s] += calls_ht();
            if (ct_calls[C_ATTEMPT] > att_max[s]) att_max[s] = ct_calls[C_ATTEMPT];
            att[s][i] = (uint32_t)ct_calls[C_ATTEMPT];
            reset_calls();
            int ok = sig_verify(s, msg, sizeof msg, NULL, 0, sig, n[s], pk, &si);
            uint64_t vf = s == SCHEME_SLH ? calls_fors() : calls_ct(),
                     vm = ct_calls[C_DIGEST] + ct_calls[C_ATTEMPT], vh = calls_ht();
            cv_fts[s] += vf;
            cv_msg[s] += vm;
            cv_ht[s] += vh;
            if (vf + vm + vh > v_max[s]) v_max[s] = vf + vm + vh;
            if (!ok) {
                fprintf(stderr, "benchmark: verification failed\n");
                exit(1);
            }
            double f = 0, h = 0;
            t0 = now_seconds();
            for (int r = 0; r < reps; r++) {
                ok &= sig_verify(s, msg, sizeof msg, NULL, 0, sig, n[s], pk, &si);
                f += si.t_fts;
                h += si.t_ht;
            }
            t[s][M_VERIFY][i] = (now_seconds() - t0) / reps;
            t[s][M_VERIFY_FTS][i] = f / reps;
            t[s][M_VERIFY_HT][i] = h / reps;
            if (!ok) {
                fprintf(stderr, "benchmark: verification failed\n");
                exit(1);
            }
        }
    }
    if (rawpath) { /* before stats(), which sorts the arrays */
        FILE *f = fopen(rawpath, "w");
        if (!f) {
            perror(rawpath);
            exit(2);
        }
        fprintf(f, "message,key,scheme,attempts");
        for (int m = 0; m < NMETRIC; m++) fprintf(f, ",%s", METRIC[m]);
        fprintf(f, "\n");
        for (int i = 0; i < nsig; i++)
            for (int s = 0; s < 3; s++) {
                fprintf(f, "%d,%d,%s,%u", i, (int)((long long)i * nsk / nsig), SCHEME_NAME[s],
                        att[s][i]);
                for (int m = 0; m < NMETRIC; m++) fprintf(f, ",%.9f", t[s][m][i]);
                fprintf(f, "\n");
            }
        if (fclose(f)) {
            perror(rawpath);
            exit(2);
        }
    }
    printf("{\n \"sha256\": \"%s\", \"signatures\": %d, \"signing_keys\": %d, \"keys\": %d, "
           "\"seed\": %llu, \"message_bytes\": %zu, \"verify_repetitions\": %d,\n"
           " \"order\": \"the three schemes in turn for every message; the scheme that goes first "
           "rotates with the message\",\n",
           CT_SHA256_IMPL, nsig, nsk, nkey, (unsigned long long)seed, sizeof msg, reps);
    printf(" \"keygen\": {\n  \"calls\": %llu,\n", (unsigned long long)c_key);
    stats("seconds", tk, nkey, "\n },");
    for (int s = 0; s < 3; s++) {
        printf(" \"%s\": {\n  \"signature_bytes\": %zu,\n", SCHEME_NAME[s], n[s]);
        printf("  \"calls\": {\"sign_fts_mean\": %.3f, \"sign_attempts_mean\": %.3f, "
               "\"sign_attempts_max\": %llu, \"sign_hypertree_mean\": %.3f, "
               "\"verify_fts_mean\": %.3f, \"verify_message_hash_mean\": %.3f, "
               "\"verify_hypertree_mean\": %.3f, \"verify_total_max\": %llu},\n",
               (double)cs_fts[s] / nsig, (double)cs_att[s] / nsig, (unsigned long long)att_max[s],
               (double)cs_ht[s] / nsig, (double)cv_fts[s] / nsig, (double)cv_msg[s] / nsig,
               (double)cv_ht[s] / nsig, (unsigned long long)v_max[s]);
        for (int m = 0; m < NMETRIC; m++)
            stats(METRIC[m], t[s][m], nsig, m < NMETRIC - 1 ? "," : "");
        printf(" }%s\n", s < 2 ? "," : "");
    }
    printf("}\n");
}

/* ---------------------------------------- main */

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc >= 2 && !strcmp(argv[1], "selftest")) {
        printf("SHA-256 compression: %s\n", CT_SHA256_IMPL);
        test_sha256();
        test_structure();
        for (int s = 0; s < 3; s++) test_scheme(s);
        printf(failures ? "%d FAILURES\n" : "ALL OK\n", failures);
        return failures != 0;
    }
    if (argc == 3 && !strcmp(argv[1], "keygen")) {
        uint8_t seed[3 * N], sk[SK_BYTES], pk[PK_BYTES];
        if (unhex(seed, sizeof seed, argv[2]) != 3 * N) {
            fprintf(stderr, "seed must be 48 bytes\n");
            return 2;
        }
        keygen(sk, pk, seed, seed + N, seed + 2 * N);
        hex("sk ", sk, SK_BYTES);
        hex("pk ", pk, PK_BYTES);
        return 0;
    }
    if (argc >= 6 && !strcmp(argv[1], "sign")) {
        int scheme = parse_scheme(argv[2]);
        uint8_t sk[SK_BYTES], ctx[255], rnd[N], *msg, *sig = (uint8_t *)xmalloc(SLH_SIG_BYTES),
                                                      *opt = NULL;
        size_t mlen, ctxlen = 0, n;
        ctinfo_t si;
        if (unhex(sk, SK_BYTES, argv[3]) != SK_BYTES) {
            fprintf(stderr, "secret key must be 64 bytes\n");
            return 2;
        }
        msg = read_file(argv[4], &mlen);
        if (argc >= 7 && strcmp(argv[6], "-")) ctxlen = unhex(ctx, sizeof ctx, argv[6]);
        if (argc >= 8 && !strcmp(argv[7], "rand")) {
            if (getentropy(rnd, N)) {
                perror("getentropy");
                return 2;
            }
            opt = rnd;
        } else if (argc >= 8 && strcmp(argv[7], "det")) {
            if (unhex(rnd, N, argv[7]) != N) {
                fprintf(stderr, "opt_rand must be 16 bytes\n");
                return 2;
            }
            opt = rnd;
        }
        reset_calls();
        n = sig_sign(scheme, sig, msg, mlen, ctx, ctxlen, sk, opt, &si);
        if (!n) {
            fprintf(stderr, "signing failed\n");
            return 1;
        }
        FILE *f = fopen(argv[5], "wb");
        if (!f || fwrite(sig, 1, n, f) != n) {
            perror(argv[5]);
            return 2;
        }
        fclose(f);
        printf("bytes %zu\n", n);
        hex("R ", sig, N);
        printf("I %llu\nkappa %u\nattempts %llu\n", (unsigned long long)si.I, si.kappa,
               (unsigned long long)ct_calls[C_ATTEMPT]);
        hex("fts_root ", si.fts_root, N);
        if (scheme != SCHEME_SLH) {
            printf("path");
            for (int i = 0; i < CT_TREES; i++) printf(" %d:%d", si.path.leaf[i], si.path.code[i]);
            printf("\nfts_calls %llu\n", (unsigned long long)calls_ct());
        }
        return 0;
    }
    if (argc >= 6 && !strcmp(argv[1], "verify")) {
        int scheme = parse_scheme(argv[2]);
        uint8_t pk[PK_BYTES], ctx[255], *msg, *sig;
        size_t mlen, slen, ctxlen = 0;
        if (unhex(pk, PK_BYTES, argv[3]) != PK_BYTES) {
            fprintf(stderr, "public key must be 32 bytes\n");
            return 2;
        }
        msg = read_file(argv[4], &mlen);
        sig = read_file(argv[5], &slen);
        if (argc >= 7 && strcmp(argv[6], "-")) ctxlen = unhex(ctx, sizeof ctx, argv[6]);
        int ok = sig_verify(scheme, msg, mlen, ctx, ctxlen, sig, slen, pk, NULL);
        printf(ok ? "valid\n" : "invalid\n");
        return !ok;
    }
    if (argc >= 4 && !strcmp(argv[1], "attempts")) { /* counter search only: attempts per message */
        int scheme = parse_scheme(argv[2]), n = atoi(argv[3]);
        uint64_t seed = argc >= 5 ? strtoull(argv[4], NULL, 10) : 1;
        uint8_t seeds[3 * N], sk[SK_BYTES], msg[32], R[N], D[32], w[32];
        if (scheme == SCHEME_SLH) {
            fprintf(stderr, "attempts: the scheme must be ct-l0 or ct-l1\n");
            return 2;
        }
        uint32_t mid[8];
        keys_t k;
        ctpath_t path;
        ct_setup();
        stream(seeds, sizeof seeds, seed, 0);
        memcpy(sk, seeds, 3 * N);
        stream(sk + 3 * N, N, seed, 1);
        keys_set_secret(&k, sk);
        for (int i = 0; i < n; i++) {
            uint32_t kappa = 0;
            stream(msg, sizeof msg, seed + 1, (uint64_t)i);
            stream(R, N, seed + 2, (uint64_t)i);
            msg_digest(D, &k, R, msg, sizeof msg);
            ct_attempt_mid(mid, &k, R, D);
            for (;; kappa++) {
                ct_attempt(w, mid, kappa);
                if (ct_decode(scheme, w, &path)) break;
            }
            printf("%u\n", kappa + 1);
        }
        return 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "bench")) {
        bench(atoi(argv[2]), argc >= 4 ? strtoull(argv[3], NULL, 10) : 1,
              argc >= 5 ? atoi(argv[4]) : 1, argc >= 6 ? argv[5] : NULL);
        return 0;
    }
    fprintf(stderr, "usage: ctsig selftest | keygen <seed hex> | sign <scheme> <sk hex> <msg> "
                    "<sig> [ctx hex|-] [opt_rand hex|det|rand]\n"
                    "       | verify <scheme> <pk hex> <msg> <sig> [ctx hex|-]\n"
                    "       | bench <messages> [seed] [signing keys] [csv file for the per-message "
                    "measurements]\n"
                    "       | attempts <ct-l0|ct-l1> <messages> [seed]\n");
    return 2;
}
