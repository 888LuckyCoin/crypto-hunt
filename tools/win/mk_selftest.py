#!/usr/bin/env python3
"""Build a tiny self-test target from keys the scanner must reproduce.

Covers phpco (old/new) and the MSVC/.NET PRNG modes.  If a dispatched run
with this pfx prints a match, the whole derive -> hash160 -> target path is
verified for that mode.
"""
import hashlib, os, sys
import ecdsa
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import php_ref

ROOT = r"C:\opt\crypto\gh\crypto-hunt"


def h160_of(k):
    vk = ecdsa.SigningKey.from_string(k, curve=ecdsa.SECP256k1).get_verifying_key()
    ser = vk.to_string("compressed")
    return hashlib.new("ripemd160", hashlib.sha256(ser).digest()).digest()


def msvc(seed, n):
    st = seed & 0xFFFFFFFF
    out = bytearray()
    for _ in range(n):
        st = (st * 214013 + 2531011) & 0xFFFFFFFF
        out.append((st >> 16) & 0xFF)
    return bytes(out)


MBIG = 0x7FFFFFFF


def net(seed, n):
    s = seed if seed < 0x80000000 else seed - 0x100000000
    if s == -0x80000000:
        s = MBIG
    sub = abs(s)
    mj = 161803398 - sub
    r = [0] * 56
    r[55] = mj
    mk = 1
    for i in range(1, 55):
        ii = (21 * i) % 55
        r[ii] = mk
        mk = mj - mk
        if mk < 0:
            mk += MBIG
        mj = r[ii]
    for _ in range(4):
        for i in range(1, 56):
            r[i] -= r[1 + (i + 30) % 55]
            if r[i] < 0:
                r[i] += MBIG
    inext, inextp = 0, 21
    out = bytearray()
    for _ in range(n):
        inext += 1
        if inext >= 56:
            inext = 1
        inextp += 1
        if inextp >= 56:
            inextp = 1
        ret = r[inext] - r[inextp]
        if ret == MBIG:
            ret -= 1
        if ret < 0:
            ret += MBIG
        r[inext] = ret
        out.append(ret & 0xFF)
    return bytes(out)


def main():
    seed = 42
    items = {
        "phpco_old": php_ref.key_at(seed, 0, True),
        "phpco_new": php_ref.key_at(seed, 0, False),
        "msvc": msvc(seed, 32),
        "net": net(seed, 32),
    }
    rows = []
    for name, k in items.items():
        h = h160_of(k)
        rows.append((h[:8], name, k.hex(), h.hex()))
        print(name, "key=" + k.hex(), "h160=" + h.hex())
    rows.sort()
    out = os.path.join(ROOT, "targets", "selftest.pfx8")
    with open(out, "wb") as f:
        for pfx, _n, _k, _h in rows:
            f.write(pfx)
    print("wrote", out, len(rows), "prefixes")


if __name__ == "__main__":
    main()
