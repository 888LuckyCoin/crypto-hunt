#!/usr/bin/env python3
"""For each funded BSV/BTG/DOGE/BCH address found by the cross-coin scan,
locate the milksad-data source file(s) that contain the same hash160.

Prints a pattern tally so we know which PRNG mode to scan for the keys.
"""
import json, os, sys, collections
ROOT = r"C:\opt\crypto"
sys.path.insert(0, os.path.join(ROOT, "tools"))
import coinlib  # noqa: E402
import bip_utils as b  # noqa: E402

SRC = os.path.join(ROOT, "milksad-data")
BASE = os.path.join(ROOT, "hunt", "win", "milksad_x")


def b58(ver, h):
    return b.Base58Encoder.CheckEncode(ver + h)


def main():
    funded = {}
    for coin in ("bsv", "btg", "doge", "bch"):
        f = os.path.join(BASE, coin + "_bal.json")
        if not os.path.exists(f):
            continue
        d = json.load(open(f))
        for a, v in d.items():
            if v > 0:
                funded.setdefault(a, []).append((coin, v))
    print("funded addresses", len(funded), flush=True)

    # map every legacy BTC form of the funded hash160 -> funded address
    targets = {}
    for a in funded:
        try:
            kind, payload, _ = coinlib.decode_address(a)
        except Exception:
            continue
        if kind in ("p2pkh", "p2sh") and len(payload) == 20:
            targets[b58(b"\x00" if kind == "p2pkh" else b"\x05", payload)] = a
            targets[b58(b"\x26" if kind == "p2pkh" else b"\x17", payload)] = a
    print("target strings", len(targets), flush=True)

    hit = collections.defaultdict(set)
    tally = collections.Counter()
    for dirpath, _dirs, names in os.walk(SRC):
        if ".git" in dirpath:
            continue
        for name in names:
            p = os.path.join(dirpath, name)
            if not os.path.isfile(p) or os.path.getsize(p) > 40_000_000:
                continue
            rel = os.path.relpath(p, SRC)
            try:
                with open(p, "r", errors="replace") as fh:
                    for line in fh:
                        s = line.strip()
                        if s in targets:
                            hit[targets[s]].add(rel)
                            tally[rel] += 1
            except Exception:
                continue
    print("--- located ---")
    for a, srcs in sorted(hit.items(), key=lambda kv: -sum(v for c, v in funded[kv[0]])):
        bal = funded[a]
        print(a, bal, "|", "; ".join(sorted(srcs)))
    print("--- pattern tally ---")
    for k, v in tally.most_common():
        print("%6d %s" % (v, k))
    with open(os.path.join(BASE, "funded_located.json"), "w") as f:
        json.dump({a: {"bal": funded[a], "src": sorted(hit.get(a, []))} for a in funded}, f, indent=1)


if __name__ == "__main__":
    main()
