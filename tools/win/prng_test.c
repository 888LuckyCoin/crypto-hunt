/* Standalone check of msvc_bytes / net_bytes.  Prints raw InternalSample
 * values for .NET (to compare against known System.Random output) and the
 * derived byte streams. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

static void msvc_bytes(uint32_t seed, unsigned char *out, int n) {
    uint32_t st = seed;
    for (int i = 0; i < n; i++) {
        st = st * 214013u + 2531011u;
        out[i] = (unsigned char)((st >> 16) & 0xFF);
    }
}

static void net_bytes(uint32_t seed, unsigned char *out, int n) {
    int32_t r[56];
    int32_t mj, mk;
    int32_t s = (int32_t)seed;
    int32_t sub = (s == (int32_t)0x80000000) ? 0x7fffffff : (s < 0 ? -s : s);
    mj = 161803398 - sub;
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
        if (j < 4) printf("s%d ", ret);
    }
    printf("\n");
}

int main(int argc, char **argv) {
    uint32_t seed = (uint32_t)strtoul(argv[1], 0, 0);
    int n = argc > 2 ? atoi(argv[2]) : 32;
    unsigned char a[64], b[64];
    if (n > 64) n = 64;
    msvc_bytes(seed, a, n);
    net_bytes(seed, b, n);
    printf("msvc ");
    for (int i = 0; i < n; i++) printf("%02x", a[i]);
    printf("\nnet  ");
    for (int i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
    return 0;
}
