"""Validate the C mt_init_py/mt_next port against CPython's random module."""
import random

M32 = 0xFFFFFFFF

class MT:
    def __init__(self, s):
        self.mt = [0] * 624
        self.mt[0] = s & M32
        for i in range(1, 624):
            self.mt[i] = (1812433253 * (self.mt[i-1] ^ (self.mt[i-1] >> 30)) + i) & M32
        # CPython random.seed(int): key = abs(n).to_bytes(...) little endian
        n = abs(int(s))
        key = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "little")
        key = [int.from_bytes(key[i:i+4], "little") for i in range(0, len(key), 4)]
        # init_by_array
        mt = self.mt
        mt[0] = 19650218
        for i in range(1, 624):
            mt[i] = (1812433253 * (mt[i-1] ^ (mt[i-1] >> 30)) + i) & M32
        i, j = 1, 0
        for _ in range(max(624, len(key))):
            mt[i] = ((mt[i] ^ ((mt[i-1] ^ (mt[i-1] >> 30)) * 1664525)) + key[j] + j) & M32
            i += 1; j += 1
            if i >= 624:
                mt[0] = mt[623]; i = 1
            if j >= len(key):
                j = 0
        for _ in range(623):
            mt[i] = ((mt[i] ^ ((mt[i-1] ^ (mt[i-1] >> 30)) * 1566083941)) - i) & M32
            i += 1
            if i >= 624:
                mt[0] = mt[623]; i = 1
        mt[0] = 0x80000000
        self.i = 624

    def next(self):
        if self.i >= 624:
            mt = self.mt
            for i in range(624):
                y = (mt[i] & 0x80000000) | (mt[(i+1) % 624] & 0x7FFFFFFF)
                mt[i] = mt[(i+397) % 624] ^ (y >> 1) ^ (0x9908B0DF if (y & 1) else 0)
            self.i = 0
        y = self.mt[self.i]; self.i += 1
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
        return y & M32


def words(seed):
    m = MT(seed)
    out = bytearray()
    for _ in range(8):
        v = m.next()
        out += bytes([v & 0xFF, (v >> 8) & 0xFF, (v >> 16) & 0xFF, (v >> 24) & 0xFF])
    return bytes(out)


def randbytes(seed):
    m = MT(seed)
    return bytes(m.next() >> 24 for _ in range(32))


def randint(seed):
    m = MT(seed)
    out = bytearray()
    for _ in range(32):
        while True:
            r = m.next() >> 23
            if r < 256:
                out.append(r); break
    return bytes(out)


def pyrandom(seed):
    m = MT(seed)
    out = bytearray()
    for _ in range(32):
        a = m.next() >> 5
        b = m.next() >> 6
        x = (a * 67108864.0 + b) / 9007199254740992.0
        out.append(int(x * 256.0))
    return bytes(out)


bad = 0
for seed in [0, 1, 17, 255, 256, 1000000, 1234567890, 1365000000, 1700000000, 2147483647]:
    r = random.Random(seed)
    got = r.getrandbits(256).to_bytes(32, "little")
    if got != words(seed):
        bad += 1; print("words MISMATCH", seed, got.hex(), words(seed).hex())
    r = random.Random(seed)
    got = r.randbytes(32)
    if got != randbytes(seed):
        bad += 1; print("randbytes MISMATCH", seed, got.hex(), randbytes(seed).hex())
    r = random.Random(seed)
    got = bytes(r.randint(0, 255) for _ in range(32))
    if got != randint(seed):
        bad += 1; print("randint MISMATCH", seed, got.hex(), randint(seed).hex())
    r = random.Random(seed)
    got = bytes(int(r.random() * 256) for _ in range(32))
    if got != pyrandom(seed):
        bad += 1; print("random MISMATCH", seed, got.hex(), pyrandom(seed).hex())
print("bad =", bad)
