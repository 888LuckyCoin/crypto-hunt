#!/usr/bin/env python3
"""Derive keys + P2PKH addresses (both compressions) for EVERY phrase in the
brainwallet wordlists, not just the victim subset.

Outputs:
  hunt/win/bw_all_words.tsv   word <TAB> keyhex
  hunt/win/bw_all_<coin>.txt  all derived addresses for that coin

Then bulk-check current balances (live BTC / BCH / DOGE) to catch funded
brainwallets that the published victim lists may have missed.
"""
import hashlib, os, sys

ROOT = r"C:\opt\crypto"
sys.path.insert(0, os.path.join(ROOT, "tools"))
import coinlib  # noqa
from coincurve import PublicKey  # noqa

WIN = os.path.join(ROOT, "hunt", "win")
WLS = [os.path.join(ROOT, "wordlists", f) for f in
       ("brainwallet_20k.txt", "brainwallet_394k.txt")]
COINS = ("btc", "bch", "doge")


def main():
    coins = sys.argv[1:] or list(COINS)
    seen = set()
    fw = open(os.path.join(WIN, "bw_all_words.tsv"), "w", encoding="utf-8")
    fa = {c: open(os.path.join(WIN, "bw_all_%s.txt" % c), "w") for c in coins}
    n = 0
    for wl in WLS:
        if not os.path.exists(wl):
            print("missing", wl, file=sys.stderr)
            continue
        for line in open(wl, errors="replace"):
            w = line.rstrip("\n").rstrip("\r")
            if not w or w in seen:
                continue
            seen.add(w)
            h = hashlib.sha256(w.encode("utf-8", "replace")).digest()
            if not (1 <= int.from_bytes(h, "big") < 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141):
                continue
            try:
                pk = PublicKey.from_valid_secret(h)
            except Exception:
                continue
            fw.write("%s\t%s\n" % (w, h.hex()))
            for comp in (True, False):
                pub = pk.format(compressed=comp)
                for c in coins:
                    fa[c].write(coinlib.p2pkh(pub, c, comp) + "\n")
            n += 1
            if n % 100000 == 0:
                print("  %d words" % n, file=sys.stderr)
    fw.close()
    for f in fa.values():
        f.close()
    print("derived", n, "words", file=sys.stderr)


if __name__ == "__main__":
    main()
