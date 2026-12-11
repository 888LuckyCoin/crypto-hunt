#!/usr/bin/env python3
"""Emit per-coin P2PKH address lists (both compressions) for every key in
hunt/win/bw_matches.tsv, so we can bulk-check fork balances.

Writes hunt/win/bw_addr_<coin>.txt
"""
import os, sys

ROOT = r"C:\opt\crypto"
sys.path.insert(0, os.path.join(ROOT, "tools"))
import coinlib  # noqa

WIN = os.path.join(ROOT, "hunt", "win")
MATCH = os.path.join(WIN, "bw_matches.tsv")
COINS = ("btc", "bch", "bsv", "btg", "doge")


def main():
    keys = set()
    for ln in open(MATCH, encoding="utf-8", errors="replace"):
        p = ln.rstrip("\n").split("\t")
        if len(p) >= 2 and len(p[1]) == 64:
            keys.add(p[1].lower())
    print("keys", len(keys), file=sys.stderr)
    files = {c: open(os.path.join(WIN, "bw_addr_%s.txt" % c), "w") for c in COINS}
    n = 0
    for kh in sorted(keys):
        try:
            priv = coinlib.priv_from_bytes(bytes.fromhex(kh))
            pc, pu = coinlib.pubkeys(priv)
        except Exception:
            continue
        for comp, pub in ((True, pc), (False, pu)):
            for c in COINS:
                try:
                    files[c].write(coinlib.p2pkh(pub, c, comp) + "\n")
                except Exception:
                    pass
        n += 1
    for f in files.values():
        f.close()
    print("keys written", n, file=sys.stderr)


if __name__ == "__main__":
    main()
