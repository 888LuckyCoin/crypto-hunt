#!/usr/bin/env python3
"""Crack large wordlists against union_full.pfx8.bin = the set of *currently
funded* address prefixes (~80.4M).  A match means the derived address holds
coins right now, so the key is live money.

For each phrase: key = SHA256^iters(phrase); derive P2PKH hash160 for both
compressions (and the nested P2SH-P2WPKH hash160); match the first 8 bytes
against the sorted prefix set using BATCHED searchsorted (single calls are
pathologically slow in numpy 2.x).

Usage:
  bigcrack.py <wordlist> [wordlist ...]
  bigcrack.py --iters 1,2 <wordlist>
Writes hunt/win/bigcrack_hits.tsv  (word, keyhex, hash160, iters, kind)
"""
import hashlib, os, sys, time

import numpy as np
from coincurve import PublicKey

ROOT = r"C:\opt\crypto"
PFX = os.path.join(ROOT, "rich", "union_full.pfx8.bin")
WIN = os.path.join(ROOT, "hunt", "win")
OUT = os.path.join(WIN, "bigcrack_hits.tsv")
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
CHUNK = 20000


def load_pfx():
    # BIGCRACK_PFX overrides the target (used by the self-test).
    env = os.environ.get("BIGCRACK_PFX")
    if env:
        pfx = np.fromfile(env, dtype=np.uint64)
        print("prefixes", len(pfx), file=sys.stderr, flush=True)
        return pfx
    # A pre-converted native-endian copy (mk_native_pfx.py) lets us load with
    # a single 640MB allocation instead of fromfile().astype()'s 1.3GB peak,
    # which matters when several crackers share an 8GB box.
    native = os.path.join(ROOT, "rich", "union_full.pfx8.native.bin")
    if os.path.exists(native):
        pfx = np.fromfile(native, dtype=np.uint64)
    else:
        pfx = np.fromfile(PFX, dtype=">u8").astype(np.uint64)
    print("prefixes", len(pfx), file=sys.stderr, flush=True)
    return pfx


def h160(pub):
    return hashlib.new("ripemd160", hashlib.sha256(pub).digest()).digest()


def main():
    iters = [1]
    shard, nshard = 0, 1
    outp = OUT
    args = sys.argv[1:]
    while args and args[0].startswith("--"):
        if args[0] == "--iters":
            iters = [int(x) for x in args[1].split(",")]
            args = args[2:]
        elif args[0] == "--shard":
            shard, nshard = (int(x) for x in args[1].split("/"))
            args = args[2:]
        elif args[0] == "--out":
            outp = args[1]
            args = args[2:]
        else:
            break
    pfx = load_pfx()
    out = open(outp, "a", encoding="utf-8")
    seen = 0
    hits = 0
    t0 = time.time()
    batch = []          # (word, keyhex, h160hex, it, kind, pfxint)
    pfxints = []

    def flush_batch():
        nonlocal hits
        if not batch:
            return
        arr = np.array(pfxints, dtype=">u8")
        idx = np.searchsorted(pfx, arr)
        for j, (word, kh, hh, it, kind, pv) in enumerate(batch):
            i = int(idx[j])
            if i < len(pfx) and int(pfx[i]) == pv:
                hits += 1
                out.write("%s\t%s\t%s\t%d\t%s\n" % (word, kh, hh, it, kind))
                out.flush()
                print("HIT it=%d %s %s key=%s" % (it, kind, hh, kh), file=sys.stderr, flush=True)
        batch.clear()
        pfxints.clear()

    for wl in args:
        if not os.path.exists(wl):
            print("missing", wl, file=sys.stderr)
            continue
        print("scan", wl, file=sys.stderr, flush=True)
        for li, line in enumerate(open(wl, errors="replace")):
            if li % nshard != shard:
                continue
            w = line.rstrip("\n").rstrip("\r")
            if not w:
                continue
            seen += 1
            base = hashlib.sha256(w.encode("utf-8", "replace")).digest()
            for it in iters:
                hh = base
                for _ in range(it - 1):
                    hh = hashlib.sha256(hh).digest()
                if not (1 <= int.from_bytes(hh, "big") < ORDER):
                    continue
                try:
                    pk = PublicKey.from_valid_secret(hh)
                except Exception:
                    continue
                for comp in (True, False):
                    pub = pk.format(compressed=comp)
                    h = h160(pub)
                    batch.append((w, hh.hex(), h.hex(), it, "p2pkh" if comp else "p2pkh-u", int.from_bytes(h[:8], "big")))
                    pfxints.append(int.from_bytes(h[:8], "big"))
                # nested P2SH-P2WPKH of the compressed key
                nested = h160(b"\x00\x14" + h160(pk.format(compressed=True)))
                batch.append((w, hh.hex(), nested.hex(), it, "p2sh-p2wpkh", int.from_bytes(nested[:8], "big")))
                pfxints.append(int.from_bytes(nested[:8], "big"))
            if len(batch) >= CHUNK:
                flush_batch()
            if seen % 200000 == 0:
                dt = time.time() - t0
                print("  %d words %.0f/s hits=%d" % (seen, seen / dt, hits), file=sys.stderr, flush=True)
    flush_batch()
    out.close()
    print("done %d words %d hits %.0fs" % (seen, hits, time.time() - t0), file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
