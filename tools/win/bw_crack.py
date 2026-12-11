#!/usr/bin/env python3
"""Brainwallet cracker: SHA256(word) -> key -> hash160, matched against the
Milk Sad brainwallet victim address sets (BTC + BCH).

A hit gives us the key for an address that *held* funds.  The BTC was likely
swept years ago, but the BCH/BSV/BTG/DOGE fork balances are frequently left
behind -- that is the value we are after.

Usage:
  bw_crack.py [--iter N] [--targets btc,bch] wordlist [wordlist ...]
  bw_crack.py --all   # run the standard wordlist sweep (1 and 2 iterations)

Writes matches to hunt/win/bw_matches.tsv:
  word <TAB> keyhex <TAB> hash160 <TAB> iters <TAB> coinhint
"""
import argparse, hashlib, os, sys

ROOT = r"C:\opt\crypto"
SRC = os.path.join(ROOT, "milksad-data", "brainwallet")
WIN = os.path.join(ROOT, "hunt", "win")
OUT = os.path.join(WIN, "bw_matches.tsv")
AL = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

from coincurve import PublicKey  # noqa

BW = {
    "btc1": ("direct_sha256_1_iteration",
             "brainwallet_victim_addr_bitcoin_1_sha256_iteration_bloom2026_08_12__direct_key_sorted_collection2.txt", 1, "btc"),
    "bch1": ("direct_sha256_1_iteration",
             "brainwallet_victim_addr_bch_1_sha256_iteration_bloom2026_08_14__direct_key_sorted_collection_2.txt", 1, "bch"),
    "btc2": ("direct_sha256_2_iterations",
             "brainwallet_victim_addr_bitcoin_2_sha256_iterations_bloom2025_06_11__direct_key_sorted_collection.txt", 2, "btc"),
    "bch2": ("direct_sha256_2_iterations",
             "brainwallet_victim_addr_bch_2_sha256_iterations_bloom2025_09_10__direct_key_sorted_collection.txt", 2, "bch"),
}


def b58d(s):
    n = 0
    for ch in s:
        n = n * 58 + AL.index(ch)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + b


def addr_h160(a):
    a = a.strip()
    low = a.lower()
    try:
        if low.startswith(("bc1", "btg1")):
            import bip_utils as b
            hrp = "bc" if low.startswith("bc1") else "btg"
            _v, prog = b.SegwitBech32Decoder.Decode(hrp, a)
            return prog if len(prog) == 20 else None
        if ":" in low or (not low.startswith(("1", "3", "m", "n", "2", "G", "D", "L")) and len(low) > 40):
            import bip_utils as b
            full = a if ":" in a else "bitcoincash:" + a
            try:
                return b.BchP2PKHAddrDecoder.DecodeAddr(full, hrp="bitcoincash", net_ver=b"\x00")
            except Exception:
                return b.BchP2SHAddrDecoder.DecodeAddr(full, hrp="bitcoincash", net_ver=b"\x05")
        raw = b58d(a)
        body = raw[:-4]
        if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != raw[-4:]:
            return None
        return body[1:21]
    except Exception:
        return None


def load_targets(names):
    """Return dict hash160 -> coinhint for the requested sets."""
    tgt = {}
    for nm in names:
        d, fn, it, coin = BW[nm]
        p = os.path.join(SRC, d, fn)
        if not os.path.exists(p):
            print("missing", p, file=sys.stderr)
            continue
        n = 0
        for line in open(p, errors="replace"):
            h = addr_h160(line)
            if h and len(h) == 20:
                tgt.setdefault(h, (it, coin))
                n += 1
        print("target %-5s %6d addrs" % (nm, n), file=sys.stderr)
    return tgt


def h160(pub):
    return hashlib.new("ripemd160", hashlib.sha256(pub).digest()).digest()


def crack(wordlists, iters, tgt, out):
    seen = 0
    hits = 0
    for wl in wordlists:
        if not os.path.exists(wl):
            print("missing wordlist", wl, file=sys.stderr)
            continue
        print("scan", wl, file=sys.stderr)
        for line in open(wl, errors="replace"):
            w = line.rstrip("\n").rstrip("\r")
            if not w:
                continue
            seen += 1
            h = hashlib.sha256(w.encode("utf-8", "replace")).digest()
            for _ in range(iters - 1):
                h = hashlib.sha256(h).digest()
            if not (1 <= int.from_bytes(h, "big") < 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141):
                continue
            try:
                pk = PublicKey.from_valid_secret(h)
            except Exception:
                continue
            for comp in (True, False):
                hh = h160(pk.format(compressed=comp))
                t = tgt.get(hh)
                if t:
                    it_t, coin = t
                    if it_t == iters:
                        hits += 1
                        out.write("%s\t%s\t%s\t%d\t%s\n" % (w, h.hex(), hh.hex(), iters, coin))
                        out.flush()
                        print("HIT it=%d %s %s key=%s" % (iters, coin, hh.hex(), h.hex()), file=sys.stderr)
            if seen % 100000 == 0:
                print("  %d words, %d hits" % (seen, hits), file=sys.stderr)
    return seen, hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iter", type=int, action="append", default=[])
    ap.add_argument("--targets", default="btc1,bch1,btc2,bch2")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("wordlists", nargs="*")
    a = ap.parse_args()

    names = a.targets.split(",")
    tgt = load_targets(names)
    print("total target hash160:", len(tgt), file=sys.stderr)

    wls = a.wordlists
    if a.all or not wls:
        wlroot = os.path.join(ROOT, "wordlists")
        wls = [os.path.join(wlroot, f) for f in
               ("brainwallet_20k.txt", "brainwallet_394k.txt")]

    iters = a.iter or sorted({t[0] for t in tgt.values()})
    os.makedirs(WIN, exist_ok=True)
    mode = "a" if os.path.exists(OUT) else "w"
    with open(OUT, mode, encoding="utf-8") as out:
        for it in iters:
            seen, hits = crack(wls, it, tgt, out)
            print("iter %d: %d words, %d hits" % (it, seen, hits), file=sys.stderr)
    print("wrote", OUT, file=sys.stderr)


if __name__ == "__main__":
    main()
