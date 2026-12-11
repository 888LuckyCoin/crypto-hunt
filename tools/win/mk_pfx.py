#!/usr/bin/env python3
"""Build 8-byte-prefix target files for the funded milksad fork-coin addresses.

The scan bloom is built from these prefixes and every candidate hash160 is
compared against the sorted prefix array, so a tiny file turns a full
2^32 x offset sweep into a cache-resident target check.
"""
import json, os, hashlib

BASE = r"C:\opt\crypto\hunt\win\milksad_x"
OUT = r"C:\opt\crypto\gh\crypto-hunt\targets"
AL = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58d(s):
    n = 0
    for ch in s:
        n = n * 58 + AL.index(ch)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + b


def h160(addr):
    a = addr.strip()
    low = a.lower()
    if low.startswith("bc1") or low.startswith("btg1"):
        # not expected in the funded set; decode via bech32 helper
        import bip_utils as b
        hrp = "bc" if low.startswith("bc1") else "btg"
        _ver, prog = b.SegwitBech32Decoder.Decode(hrp, a)
        return prog
    raw = b58d(a)
    body = raw[:-4]
    if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != raw[-4:]:
        raise ValueError("bad checksum " + a)
    return body[1:]


def write(name, addrs):
    pref = sorted({h160(a)[:8] for a in addrs})
    path = os.path.join(OUT, name)
    with open(path, "wb") as f:
        for p in pref:
            f.write(p)
    print("%-28s %6d prefixes" % (name, len(pref)))
    return len(pref)


def main():
    d = json.load(open(os.path.join(BASE, "funded_located.json")))
    groups = {"phpold": [], "phpnew": [], "tw": [], "bx": [], "minstd": [], "other": []}
    for a, v in d.items():
        srcs = " ".join(v.get("src") or [])
        if "MT_RAND_PHP__PHPCoinAddress" in srcs:
            groups["phpold"].append(a)
        elif "MT19937__PHPCoinAddress" in srcs:
            groups["phpnew"].append(a)
        elif "trust_wallet" in srcs:
            groups["tw"].append(a)
        elif "MT19937__bx_pattern" in srcs:
            groups["bx"].append(a)
        elif "MINSTD" in srcs or "minstd" in srcs:
            groups["minstd"].append(a)
        else:
            groups["other"].append(a)
    total = []
    for g, addrs in groups.items():
        total += addrs
        write("funded_%s.pfx8" % g, addrs)
    write("funded_all.pfx8", total)
    print("groups:", {k: len(v) for k, v in groups.items()})


if __name__ == "__main__":
    main()
