#!/usr/bin/env python3
"""Exact port of PHP 7.1 ext/standard/mt_rand.c for PHPCoinAddress.
Usage: php_ref.py <seed> <nbytes> <old|new>
"""
import sys

N = 624
M = 397
MATRIX_A = 0x9908B0DF
UPPER = 0x80000000
LOWER = 0x7FFFFFFF


def init(seed):
    mt = [0] * N
    mt[0] = seed & 0xFFFFFFFF
    for i in range(1, N):
        mt[i] = (1812433253 * (mt[i - 1] ^ (mt[i - 1] >> 30)) + i) & 0xFFFFFFFF
    return mt


def reload(mt, old):
    p = 0
    for _ in range(N - M):
        m, u, v = mt[p + M], mt[p], mt[(p + 1) % N]
        mag = (0xFFFFFFFF if (u & 1) else 0) if old else (0xFFFFFFFF if (v & 1) else 0)
        mt[p] = m ^ (((u & UPPER) | (v & LOWER)) >> 1) ^ (mag & MATRIX_A)
        p += 1
    for _ in range(M - 1):
        m = mt[(p + M - N) % N]
        u, v = mt[p], mt[(p + 1) % N]
        mag = (0xFFFFFFFF if (u & 1) else 0) if old else (0xFFFFFFFF if (v & 1) else 0)
        mt[p] = m ^ (((u & UPPER) | (v & LOWER)) >> 1) ^ (mag & MATRIX_A)
        p += 1
    m = mt[(p + M - N) % N]
    u, v = mt[p], mt[0]
    mag = (0xFFFFFFFF if (u & 1) else 0) if old else (0xFFFFFFFF if (v & 1) else 0)
    mt[p] = m ^ (((u & UPPER) | (v & LOWER)) >> 1) ^ (mag & MATRIX_A)
    return mt


def temper(y):
    y ^= y >> 11
    y = (y ^ ((y << 7) & 0x9D2C5680)) & 0xFFFFFFFF
    y = (y ^ ((y << 15) & 0xEFC60000)) & 0xFFFFFFFF
    y ^= y >> 18
    return y & 0xFFFFFFFF


def stream(seed, n, old):
    mt = reload(init(seed), old)
    out = bytearray()
    for i in range(n):
        if i and i % N == 0:
            mt = reload(mt, old)
        s1 = temper(mt[i % N])
        if old:
            v = s1 >> 1
            if i == 0:
                b = (v * 255) >> 31
            else:
                b = v >> 23
        else:
            b = (s1 % 255) if i == 0 else (s1 & 0xFF)
        out.append(b & 0xFF)
    return bytes(out)


def s1_stream(seed, n, old):
    mt = reload(init(seed), old)
    out = []
    for i in range(n):
        if i and i % N == 0:
            mt = reload(mt, old)
        out.append(temper(mt[i % N]))
    return out


def map_byte(s1, special, old):
    if old:
        v = s1 >> 1
        return (((v * 255) >> 31) if special else (v >> 23)) & 0xFF
    return ((s1 % 255) if special else (s1 & 0xFF)) & 0xFF


def key_at(seed, off, old):
    s1 = s1_stream(seed, off + 32, old)
    return bytes(map_byte(s1[off + j], j == 0, old) for j in range(32))


if __name__ == "__main__":
    seed = int(sys.argv[1], 0)
    if sys.argv[2] == "multi":
        old = sys.argv[3] == "old"
        k = int(sys.argv[4])
        for i in range(k):
            print(key_at(seed, i * 32, old).hex())
    elif len(sys.argv) > 4:
        old = sys.argv[3] == "old"
        print(key_at(seed, int(sys.argv[4]), old).hex())
    else:
        n = int(sys.argv[2])
        old = sys.argv[3] == "old"
        print(stream(seed, n, old).hex())
