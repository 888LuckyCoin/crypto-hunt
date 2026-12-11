/* Standalone validation of the PHPCoinAddress mt_rand byte stream.
 * Compile: python -m ziglang cc php_test.c -o php_test.exe
 * Usage:
 *   php_test <seed> <n> <old|new>          stream of n bytes
 *   php_test <seed> <n> <old|new> <off>    one 32-byte key at output offset
 *   php_test <seed> multi <old|new> <K>    K keys at offsets 0,32,...,32*(K-1)
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static void mt_init(uint32_t *mt, uint32_t s) {
    mt[0] = s;
    for (int i = 1; i < 624; i++) mt[i] = 1812433253u * (mt[i-1] ^ (mt[i-1] >> 30)) + i;
}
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
static void php_s1_stream(uint32_t seed, uint32_t *out, int n, int old) {
    uint32_t mt[624]; mt_init(mt, seed); php_reload(mt, old);
    for (int i = 0; i < n; i++) {
        if (i && i % 624 == 0) php_reload(mt, old);
        out[i] = mt_temper(mt[i % 624]);
    }
}
static inline unsigned char php_map_byte(uint32_t s1, int special, int old) {
    if (old) {
        uint32_t v = s1 >> 1;
        return (unsigned char)(special ? (((uint64_t)v * 255u) >> 31) : (v >> 23));
    }
    return (unsigned char)(special ? (s1 % 255u) : (s1 & 0xFFu));
}
static void php_key_at(uint32_t seed, int off, unsigned char *out, int old) {
    uint32_t s1[512];
    if (off < 0 || off + 32 > 512) { memset(out, 0, 32); return; }
    php_s1_stream(seed, s1, off + 32, old);
    for (int j = 0; j < 32; j++) out[j] = php_map_byte(s1[off + j], j == 0, old);
}
int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: %s seed n old|new [off|multi K]\n", argv[0]); return 1; }
    uint32_t seed = (uint32_t)strtoul(argv[1], 0, 0);
    int old = strcmp(argv[3], "old") == 0;
    if (strcmp(argv[2], "multi") == 0) {
        int K = atoi(argv[4]);
        for (int k = 0; k < K; k++) {
            unsigned char b[32];
            php_key_at(seed, k * 32, b, old);
            for (int i = 0; i < 32; i++) printf("%02x", b[i]);
            printf("\n");
        }
        return 0;
    }
    int n = atoi(argv[2]);
    if (argc > 4) {
        unsigned char b[32];
        php_key_at(seed, atoi(argv[4]), b, old);
        for (int i = 0; i < 32; i++) printf("%02x", b[i]);
        printf("\n");
        return 0;
    }
    uint32_t *s1 = malloc(sizeof(uint32_t) * n);
    php_s1_stream(seed, s1, n, old);
    for (int i = 0; i < n; i++) printf("%02x", php_map_byte(s1[i], i == 0, old));
    printf("\n");
    return 0;
}
