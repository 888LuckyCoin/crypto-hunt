#!/usr/bin/env python3
"""Extract candidate private keys from the downloaded GitHub code corpus
(hunt/leak/codemine) and write them to hunt/win/codemine_keys.txt.

Sources: 64-hex strings, WIF (5/K/L...), xprv/xpub extended keys.
Deduplicates; skips obviously out-of-range secp256k1 values.
"""
import os, re, sys

ROOT = r"C:\opt\crypto"
SRC = os.path.join(ROOT, "hunt", "leak", "codemine")
OUT = os.path.join(ROOT, "hunt", "win", "codemine_keys.txt")

HEX = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
WIF = re.compile(r"(?<![1-9A-HJ-NP-Za-km-z])[5KL][1-9A-HJ-NP-Za-km-z]{50,51}(?![1-9A-HJ-NP-Za-km-z])")
XPRV = re.compile(r"[xyz][pt]rv[1-9A-HJ-NP-Za-km-z]{100,120}")
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + b


def main():
    keys = {}   # hex -> source tag
    xprvs = {}
    files = 0
    for name in os.listdir(SRC):
        p = os.path.join(SRC, name)
        if not os.path.isfile(p):
            continue
        try:
            text = open(p, "r", errors="replace").read()
        except Exception:
            continue
        files += 1
        for m in HEX.finditer(text):
            h = m.group(0).lower()
            try:
                v = int(h, 16)
            except ValueError:
                continue
            if 0 < v < N and h not in keys:
                keys[h] = name
        for m in WIF.finditer(text):
            try:
                raw = b58decode(m.group(0))
            except Exception:
                continue
            pl = raw[1:-4]
            if pl and pl[0] == 0x80:
                pl = pl[1:]
            if len(pl) == 33:
                pl = pl[:32]
            if len(pl) == 32:
                h = pl.hex()
                if 0 < int(h, 16) < N and h not in keys:
                    keys[h] = name
        for m in XPRV.finditer(text):
            xprvs.setdefault(m.group(0), name)
    with open(OUT, "w", encoding="utf-8") as f:
        for h in keys:
            f.write(h + "\n")
    print("files", files, "hex/wif keys", len(keys), "xprv", len(xprvs), flush=True)
    with open(OUT + ".xprv", "w", encoding="utf-8") as f:
        for x in xprvs:
            f.write(x + "\n")
    print("wrote", OUT, flush=True)


if __name__ == "__main__":
    main()
